import struct, re
from capstone import *
P="./firmware"
V=open(P,"rb").read(); N=len(V)
BASE=0xc0008000
def f2v(o): return BASE+o
def v2f(a):
    o=a-BASE
    return o if 0<=o<N else None

md=Cs(CS_ARCH_ARM, CS_MODE_ARM); md.detail=True

def strat(va):
    o=v2f(va)
    if o is None: return None
    m=re.match(rb"[\x20-\x7e]{2,}",V[o:o+80])
    return m.group().decode('latin1') if m else None

def disasm(fstart,flen,title):
    print(f"\n===== {title}  (file 0x{fstart:x}, va 0x{f2v(fstart):x}) =====")
    code=V[fstart:fstart+flen]
    for ins in md.disasm(code, f2v(fstart)):
        ann=""
        # resolve PC-relative ldr literal: "ldr rX, [pc, #imm]" capstone shows target as [pc, #...]
        if ins.mnemonic.startswith("ldr") and "[pc" in ins.op_str:
            # compute literal addr: (pc&~3)+8+imm ; capstone sometimes gives #0x.. as absolute in op_str
            m=re.search(r"#(0x[0-9a-fA-F]+|\-?\d+)",ins.op_str)
            # capstone for arm resolves pc-rel to actual address in comment sometimes; recompute:
            pc=ins.address+8
            mm=re.search(r"\[pc, #(\-?\d+)\]",ins.op_str) or re.search(r"\[pc, #(0x[0-9a-fA-F]+)\]",ins.op_str)
            if mm:
                imm=int(mm.group(1),0)
                litva=(pc & ~3)+imm
                lo=v2f(litva)
                if lo is not None and lo+4<=N:
                    val=struct.unpack("<I",V[lo:lo+4])[0]
                    s=strat(val)
                    ann=f"  ; *0x{litva:x}=0x{val:x}"+(f' -> "{s}"' if s else "")
        print(f"  0x{ins.address:08x}: {ins.mnemonic:8} {ins.op_str}{ann}")

# disassemble windows before each hik_ded xref literal pool
for ref in (0x488fc8,0x48909c):
    disasm(ref-0xa0, 0xb0, f"code before literal@0x{ref:x}")

# dump the likely platform_driver / struct area around 0x48915c as pointers+strings
print("\n===== struct dump around 0x48915c (va 0x%x) ====="%f2v(0x48915c))
for o in range(0x489140,0x4891c0,4):
    val=struct.unpack("<I",V[o:o+4])[0]
    s=strat(val)
    fo=v2f(val)
    tag=""
    if s: tag=f'-> "{s}"'
    elif fo is not None: tag=f'-> code/data @file 0x{fo:x}'
    print(f"  0x{f2v(o):08x} (file 0x{o:x}): 0x{val:08x} {tag}")
