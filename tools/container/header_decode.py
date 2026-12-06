#!/usr/bin/env python3
# FreeDVR - recover the XOR key of a Hikvision digicap.dav SWKH header.
# Usage: python3 header_decode.py [path/to/digicap.dav]
import struct, collections, sys
DAV = sys.argv[1] if len(sys.argv) > 1 else "digicap.dav"
data=open(DAV,"rb").read()
KERNEL=0x5b8f60; RAMDISK=0x7953a0

H=data[:0x1000]

def recover_key(region, P):
    key=bytearray(P)
    for c in range(P):
        col=region[c::P]
        key[c]=collections.Counter(col).most_common(1)[0][0]
    return bytes(key)

def score(region,key):
    P=len(key); ok=0
    for i,b in enumerate(region):
        d=b^key[i%P]
        if d==0 or 0x20<=d<0x7e: ok+=1
    return ok/len(region)

print("period  keyhex(first16)                         score")
best=None
for P in range(2,65):
    k=recover_key(H,P)
    s=score(H,k)
    if best is None or s>best[1]: best=(P,s,k)
    if P<=24 or s>0.6:
        print(f"{P:3}    {k[:16].hex():34}  {s:.3f}")
P,s,k=best
print(f"\nBEST period={P} score={s:.3f} key={k.hex()}")

# decode full header with best key
dec=bytes(b^k[i%P] for i,b in enumerate(H))
# also try: find the LE offsets of known files anywhere in first 0x2000 after decode with this key
full=data[:0x2000]
decfull=bytes(b^k[i%len(k)] for i,b in enumerate(full))
for label,val in [("kernel",KERNEL),("ramdisk",RAMDISK)]:
    needle=struct.pack("<I",val)
    idx=decfull.find(needle)
    print(f"  LE offset of {label} (0x{val:x}) found in decoded header at: {hex(idx) if idx>=0 else 'NOT FOUND'}")

print("\n=== decoded header hexdump (first 0x200) ===")
for off in range(0,0x200,16):
    row=dec[off:off+16]
    hx=' '.join(f'{b:02x}' for b in row)
    asc=''.join(chr(b) if 0x20<=b<0x7f else '.' for b in row)
    print(f"{off:04x}  {hx}  {asc}")

print("\n=== ascii strings in decoded first 0x1000 ===")
import re
for m in re.finditer(rb"[\x20-\x7e]{3,}", dec):
    print("  0x%03x %s"%(m.start(), m.group().decode('latin1')))
