import struct, re, sys
from capstone import *
from capstone.arm import *

H="./work/app/hicore"
b=open(H,"rb").read()

# ---- ELF parse ----
assert b[:4]==b"\x7fELF"
(e_phoff,)=struct.unpack("<I",b[28:32])
(e_shoff,)=struct.unpack("<I",b[32:36])
e_phentsize,e_phnum=struct.unpack("<HH",b[42:46])
e_shentsize,e_shnum,e_shstrndx=struct.unpack("<HHH",b[46:52])

# program headers: build vaddr<->offset (PT_LOAD=1)
loads=[]
for i in range(e_phnum):
    o=e_phoff+i*e_phentsize
    p_type,p_offset,p_vaddr,p_paddr,p_filesz,p_memsz,p_flags,p_align=struct.unpack("<IIIIIIII",b[o:o+32])
    if p_type==1: loads.append((p_vaddr,p_offset,p_filesz,p_memsz))
def v2f(va):
    for vaddr,off,fsz,msz in loads:
        if vaddr<=va<vaddr+fsz: return off+(va-vaddr)
    return None
def rd(va,n):
    f=v2f(va); return b[f:f+n] if f is not None else None

# section headers
secs={}
sh=[]
for i in range(e_shnum):
    o=e_shoff+i*e_shentsize
    (s_name,s_type,s_flags,s_addr,s_off,s_size,s_link,s_info,s_align,s_entsz)=struct.unpack("<IIIIIIIIII",b[o:o+40])
    sh.append((s_name,s_type,s_addr,s_off,s_size,s_link,s_info,s_entsz))
shstr_off=sh[e_shstrndx][3]
def shname(n):
    e=b.index(b"\0",shstr_off+n); return b[shstr_off+n:e].decode('latin1')
for s in sh:
    secs[shname(s[0])]=s

def sec(name):
    return secs.get(name)

# dynsym + dynstr
ds=sec(".dynsym"); dstr=sec(".dynstr")
dsym_off,dsym_size,dsym_ent=ds[3],ds[4],ds[7] or 16
dstr_off,dstr_size=dstr[3],dstr[4]
def dynname(idx):
    o=dsym_off+idx*dsym_ent
    (st_name,)=struct.unpack("<I",b[o:o+4])
    e=b.index(b"\0",dstr_off+st_name); return b[dstr_off+st_name:e].decode('latin1')

# .rel.plt -> JUMP_SLOT in order ; map plt stub addr -> name
relplt=sec(".rel.plt")
plt=sec(".plt")
plt_addr=plt[2]
pltmap={}  # bl target vaddr -> import name
if relplt:
    r_off,r_size,r_ent=relplt[3],relplt[4],relplt[7] or 8
    n=r_size//r_ent
    for i in range(n):
        o=r_off+i*r_ent
        r_offset,r_info=struct.unpack("<II",b[o:o+8])
        symidx=r_info>>8
        name=dynname(symidx)
        # ARM PLT0 = 20 bytes, each entry 12 bytes
        stub=plt_addr+20+i*12
        pltmap[stub]=name

print(f"PLT stubs mapped: {len(pltmap)}  (.plt @0x{plt_addr:x})")

# ---- string helper ----
def getstr(va,maxlen=80):
    f=v2f(va)
    if f is None: return None
    e=f
    while e<len(b) and b[e]!=0 and (e-f)<maxlen and 0x20<=b[e]<0x7f: e+=1
    if e==f: return None
    s=b[f:e].decode('latin1')
    return s if len(s)>=3 and all(0x20<=ord(c)<0x7f for c in s) else None

# ---- disassemble a function, annotate ----
md=Cs(CS_ARCH_ARM,CS_MODE_ARM); md.detail=True
def disasm_func(start, size=0x900, label=""):
    print(f"\n{'='*60}\n=== {label} 0x{start:08x} ===\n{'='*60}")
    f=v2f(start); code=b[f:f+size]
    reg_const={}  # reg -> (value, is_str)
    calls=[]
    for ins in md.disasm(code,start):
        line=f"  0x{ins.address:08x}: {ins.mnemonic:7} {ins.op_str}"
        ann=""
        # literal pool ldr
        if ins.id==ARM_INS_LDR and len(ins.operands)==2:
            op0,op1=ins.operands
            if op1.type==ARM_OP_MEM and op1.mem.base==ARM_REG_PC:
                lit=(ins.address+8 & ~3)+op1.mem.disp
                v=rd(lit,4)
                if v:
                    val=struct.unpack("<I",v)[0]
                    reg_const[op0.reg]=val
                    s=getstr(val)
                    ann=f"  ; =0x{val:x}" + (f"  \"{s}\"" if s else "")
        # movw/movt reconstruction
        if ins.id==ARM_INS_MOVW and len(ins.operands)==2:
            reg_const[ins.operands[0].reg]=ins.operands[1].imm & 0xffff
        if ins.id==ARM_INS_MOVT and len(ins.operands)==2:
            r=ins.operands[0].reg
            reg_const[r]=(reg_const.get(r,0)&0xffff)|((ins.operands[1].imm&0xffff)<<16)
            val=reg_const[r]; s=getstr(val)
            if s: ann=f"  ; =0x{val:x}  \"{s}\""
        # bl / blx targets
        if ins.id in (ARM_INS_BL,ARM_INS_BLX) and ins.operands and ins.operands[0].type==ARM_OP_IMM:
            tgt=ins.operands[0].imm
            if tgt in pltmap:
                ann=f"  -> {pltmap[tgt]}()"
                calls.append((ins.address,pltmap[tgt],dict(reg_const)))
            else:
                ann=f"  -> sub_{tgt:x}()"
                calls.append((ins.address,f"sub_{tgt:x}",dict(reg_const)))
        print(line+ann)
        # stop at function epilogue (pop {..,pc} or bx lr)
        if ins.id==ARM_INS_POP and 'pc' in ins.op_str: break
        if ins.id==ARM_INS_BX and ins.op_str=='lr': break
    return calls

calls=disasm_func(0xc64e4, 0xa00, "main")
