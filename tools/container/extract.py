#!/usr/bin/env python3
# FreeDVR - carve the kernel (uImage/zImage) and ramdisk (LZMA->ext2) out of
# a Hikvision digicap.dav. Does NOT touch the encrypted proprietary app part.
# Usage: python3 extract.py [path/to/digicap.dav] [output_dir]
import sys, os, struct, zlib, lzma, binascii

DAV = sys.argv[1] if len(sys.argv) > 1 else "digicap.dav"
OUT = sys.argv[2] if len(sys.argv) > 2 else "_extracted"
os.makedirs(OUT, exist_ok=True)

data = open(DAV, "rb").read()
print(f"[i] dav size = {len(data)} (0x{len(data):x})")

def find_all(hay, needle, start=0, limit=50):
    out=[]; i=start
    while True:
        j=hay.find(needle,i)
        if j<0 or len(out)>=limit: break
        out.append(j); i=j+1
    return out

# ---- uImage parsing ----
UIMG="\x27\x05\x19\x56"
UIMG=b"\x27\x05\x19\x56"
OS={2:"NetBSD",3:"Linux",4:"...",5:"Linux"}
ARCH={2:"ARM"}
ITYPE={1:"standalone",2:"kernel",3:"ramdisk",4:"multi",5:"firmware",6:"script",7:"fs"}
COMP={0:"none",1:"gzip",2:"bzip2",3:"lzma",4:"lzo"}

def parse_uimage(off):
    h=data[off:off+64]
    magic,hcrc,t,size,load,ep,dcrc=struct.unpack(">IIIIIII",h[:28])
    osb,arch,typ,comp=h[28],h[29],h[30],h[31]
    name=h[32:64].split(b"\x00")[0].decode("latin1")
    print(f"\n[uImage @0x{off:x}] name={name!r}")
    print(f"    size={size} (0x{size:x})  load=0x{load:x} entry=0x{ep:x}")
    print(f"    os={osb}({OS.get(osb,'?')}) arch={arch}({ARCH.get(arch,'?')}) "
          f"type={typ}({ITYPE.get(typ,'?')}) comp={comp}({COMP.get(comp,'?')})")
    return dict(off=off,size=size,comp=comp,typ=typ,name=name,datastart=off+64)

ks=find_all(data,UIMG,0,10)
print(f"[i] uImage magics at: {[hex(x) for x in ks]}")
imgs=[parse_uimage(o) for o in ks]

# ---- extract kernel (gzip piggy inside) ----
for im in imgs:
    if im["typ"]==2:  # kernel
        blob=data[im["datastart"]:im["datastart"]+im["size"]]
        open(os.path.join(OUT,"kernel.uImage.data"),"wb").write(blob)
        gz=blob.find(b"\x1f\x8b\x08")
        print(f"\n[kernel] gzip piggy at +0x{gz:x} within kernel data" if gz>=0 else "[kernel] no gzip piggy")
        if gz>=0:
            d=zlib.decompressobj(31)
            try:
                raw=d.decompress(blob[gz:]) + d.flush()
                open(os.path.join(OUT,"vmlinux.bin"),"wb").write(raw)
                print(f"[kernel] vmlinux.bin = {len(raw)} bytes")
                m=__import__("re").search(rb"Linux version [0-9][^\x00\n]{0,160}",raw)
                if m: print("   ", m.group().decode("latin1"))
            except Exception as e:
                print("[kernel] gunzip error:",e)

# ---- extract ramdisk (LZMA) ----
def try_lzma(buf):
    for fmt,filt in [(lzma.FORMAT_ALONE,None),(lzma.FORMAT_AUTO,None)]:
        try:
            d=lzma.LZMADecompressor(format=fmt)
            out=d.decompress(buf)
            return out
        except Exception as e:
            last=e
    # try raw with explicit alone filter ignoring size field
    raise last

for im in imgs:
    if im["typ"]==3:  # ramdisk
        blob=data[im["datastart"]:im["datastart"]+im["size"]]
        open(os.path.join(OUT,"ramdisk.lzma"),"wb").write(blob)
        print(f"\n[ramdisk] lzma blob {len(blob)} bytes, first16={binascii.hexlify(blob[:16]).decode()}")
        try:
            raw=try_lzma(blob)
        except Exception as e:
            print("[ramdisk] lzma decompress failed:",e); raw=b""
        if raw:
            open(os.path.join(OUT,"ramdisk.img"),"wb").write(raw)
            print(f"[ramdisk] ramdisk.img = {len(raw)} bytes  first32={binascii.hexlify(raw[:32]).decode()}")
            # identify fs
            tag="unknown"
            if raw[:4]==b"\x45\x3d\xcd\x28" or raw[:4]==b"\x28\xcd\x3d\x45": tag="cramfs"
            elif raw[:8]==b"-rom1fs-": tag="romfs"
            elif len(raw)>0x440 and raw[0x438:0x43a]==b"\x53\xef": tag="ext2/3/4"
            elif raw[:4] in (b"hsqs",b"sqsh"): tag="squashfs"
            elif raw[:6]==b"070701" or raw[:6]==b"070707": tag="cpio"
            print(f"[ramdisk] filesystem looks like: {tag}")
            open(os.path.join(OUT,"ramdisk.fs_type.txt"),"w").write(tag)

print("\n[done] outputs in:", OUT)
