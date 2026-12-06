import lzma, re, os, sys
OUT = sys.argv[1] if len(sys.argv) > 1 else "_extracted"
blob=open(os.path.join(OUT,"kernel.uImage.data"),"rb").read()
off=0x299C
raw=blob[off:]
print("lzma stream first 16:", raw[:16].hex())
# LZMA alone: 1 byte props, 4 bytes dict size, 8 bytes uncompressed size (0xff..=unknown)
dec=lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
out=b""
try:
    out=dec.decompress(raw)
except lzma.LZMAError as e:
    print("note:",e)
print("decompressed kernel size:", len(out))
open(os.path.join(OUT,"vmlinux.bin"),"wb").write(out)

def show(pat, n=6, label=None):
    hits=[]
    for m in re.finditer(pat,out):
        s=m.group().decode('latin1','replace')
        if s not in hits: hits.append(s)
        if len(hits)>=n: break
    print(f"\n[{label or pat}]")
    for h in hits: print("   ",h)

show(rb"Linux version [0-9][^\x00\n]{0,180}",2,"Linux version")
show(rb"hikded[^\x00\n]{0,60}",8,"hikded")
show(rb"[A-Za-z0-9_./-]*hik[A-Za-z0-9_./-]*",30,"*hik*")
show(rb"Hi35[0-9][0-9][^\x00\n]{0,30}",6,"Hi35xx SoC")
show(rb"[a-z_]*crypt[a-z_]*",20,"crypt")
show(rb"[a-z_]*(aes|des|xtea|tea|cipher)[a-z_]*",20,"cipher")
show(rb"/dev/[A-Za-z0-9_]+",40,"/dev nodes")
