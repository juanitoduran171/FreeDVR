import re, struct
from collections import Counter
from capstone import *
H="./work/app/hicore"
b=open(H,"rb").read()

# source file paths -> module tree
paths=set()
for m in re.finditer(rb"[A-Za-z0-9_./]+\.(c|cpp|cc)\b",b):
    s=m.group().decode('latin1')
    if 4<len(s)<60 and '/' in s: paths.add(s)
tops=Counter(p.split('/')[0] for p in paths)
print(f"=== source files leaked: {len(paths)} ; top-level modules ===")
for mod,c in tops.most_common(30):
    print(f"  {mod:28} {c} files")
print("\n=== sample source paths per top module ===")
for mod,_ in tops.most_common(12):
    ex=sorted(p for p in paths if p.split('/')[0]==mod)[:4]
    print(f"  [{mod}]")
    for e in ex: print("      ",e)

# entry -> main (ARM): entry calls __libc_start_main with main in r0 (loaded via ldr)
md=Cs(CS_ARCH_ARM,CS_MODE_ARM); md.detail=False
# load program headers to map vaddr->file; .text vaddr 0x120b0 at file 0xa0b0 => delta 0x8000? entry 0x120b0
# entry file offset: 0x120b0 is a vaddr; for EXEC, text seg vaddr 0x10000 at file 0x8000 (from sections .plt v0x10710 f0x8710 => delta 0x8000)
DELTA=0x8000
def f(va): return va-DELTA
print("\n=== entry 0x120b0 disasm ===")
for ins in md.disasm(b[f(0x120b0):f(0x120b0)+0x60], 0x120b0):
    ann=""
    mm=re.search(r"\[pc, #(\-?(?:0x[0-9a-fA-F]+|\d+))\]",ins.op_str)
    if ins.mnemonic.startswith("ldr") and mm:
        pc=ins.address+8; lit=(pc&~3)+int(mm.group(1),0)
        try: val=struct.unpack("<I",b[f(lit):f(lit)+4])[0]; ann=f"  ; =0x{val:x}"
        except: pass
    print(f"  0x{ins.address:08x}: {ins.mnemonic:8} {ins.op_str}{ann}")
