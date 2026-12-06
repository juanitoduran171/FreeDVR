import os, struct, sys

import sys
IMG = sys.argv[1] if len(sys.argv) > 1 else "_extracted/ramdisk.img"
DST = sys.argv[2] if len(sys.argv) > 2 else "_extracted/rootfs"

data = open(IMG, "rb").read()

# superblock @1024
sb = data[1024:1024+1024]
(s_inodes_count, s_blocks_count) = struct.unpack("<II", sb[0:8])
s_log_block_size = struct.unpack("<I", sb[24:28])[0]
block_size = 1024 << s_log_block_size
s_blocks_per_group = struct.unpack("<I", sb[32:36])[0]
s_inodes_per_group = struct.unpack("<I", sb[40:44])[0]
s_rev = struct.unpack("<I", sb[76:80])[0]
s_inode_size = struct.unpack("<H", sb[88:90])[0] if s_rev >= 1 else 128
s_first_ino = struct.unpack("<I", sb[84:88])[0] if s_rev >= 1 else 11
feat_incompat = struct.unpack("<I", sb[96:100])[0] if s_rev>=1 else 0
print(f"block_size={block_size} inodes={s_inodes_count} blocks={s_blocks_count} "
      f"ipg={s_inodes_per_group} bpg={s_blocks_per_group} inode_size={s_inode_size} "
      f"rev={s_rev} incompat=0x{feat_incompat:x} (0x40=extents)")

def block(n):
    return data[n*block_size:(n+1)*block_size]

# block group descriptor table starts at block (block_size==1024?2:1)
bgdt_block = 2 if block_size == 1024 else 1
n_groups = (s_blocks_count + s_blocks_per_group - 1)//s_blocks_per_group
groups=[]
gd = data[bgdt_block*block_size:]
for g in range(n_groups):
    off = g*32
    bg_inode_table = struct.unpack("<I", gd[off+8:off+12])[0]
    groups.append(bg_inode_table)

def read_inode(ino):
    g = (ino-1)//s_inodes_per_group
    idx = (ino-1)%s_inodes_per_group
    itable = groups[g]
    off = itable*block_size + idx*s_inode_size
    raw = data[off:off+s_inode_size]
    mode, = struct.unpack("<H", raw[0:2])
    size, = struct.unpack("<I", raw[4:8])
    i_block = struct.unpack("<15I", raw[40:40+60])
    size_high, = struct.unpack("<I", raw[108:112])
    return mode, size, i_block, raw

def iter_data_blocks(i_block):
    # direct 0..11, single 12, double 13, triple 14
    for b in i_block[:12]:
        if b: yield b
    def indirect(blk, level):
        if not blk: return
        ptrs = struct.unpack("<%dI"%(block_size//4), block(blk))
        for p in ptrs:
            if not p: continue
            if level==1: yield p
            else:
                yield from indirect(p, level-1)
    yield from indirect(i_block[12],1)
    yield from indirect(i_block[13],2)
    yield from indirect(i_block[14],3)

def read_file(mode, size, i_block):
    out=bytearray()
    for b in iter_data_blocks(i_block):
        out += block(b)
        if len(out)>=size: break
    return bytes(out[:size])

S_IFMT=0o170000; S_IFDIR=0o040000; S_IFREG=0o100000; S_IFLNK=0o120000
counts={"dir":0,"file":0,"link":0,"other":0}
manifest=[]

def extract_dir(ino, path):
    mode,size,i_block,raw = read_inode(ino)
    buf=b""
    for b in iter_data_blocks(i_block):
        buf+=block(b)
    pos=0; entries=[]
    while pos < len(buf):
        if pos+8>len(buf): break
        e_ino, rec_len, name_len, ftype = struct.unpack("<IHBB", buf[pos:pos+8])
        if rec_len<8: break
        name = buf[pos+8:pos+8+name_len].decode("latin1")
        pos += rec_len
        if e_ino==0 or name in (".",".."): continue
        entries.append((e_ino,name,ftype))
    for e_ino,name,ftype in entries:
        cmode,csize,cib,craw = read_inode(e_ino)
        rel = path+"/"+name
        full = os.path.join(DST, rel.lstrip("/").replace("/",os.sep))
        typ = cmode & S_IFMT
        if typ==S_IFDIR:
            counts["dir"]+=1; os.makedirs(full, exist_ok=True)
            manifest.append(("d",rel,0))
            extract_dir(e_ino, rel)
        elif typ==S_IFREG:
            counts["file"]+=1
            os.makedirs(os.path.dirname(full), exist_ok=True)
            open(full,"wb").write(read_file(cmode,csize,cib))
            manifest.append(("f",rel,csize))
        elif typ==S_IFLNK:
            counts["link"]+=1
            # fast symlink: target stored in i_block if size<60
            if csize < 60:
                target = struct.pack("<15I",*cib)[:csize].decode("latin1")
            else:
                target = read_file(cmode,csize,cib).decode("latin1")
            manifest.append(("l",rel+" -> "+target,csize))
        else:
            counts["other"]+=1
            manifest.append(("o",rel+f" (mode=0o{cmode:o})",0))

os.makedirs(DST, exist_ok=True)
if feat_incompat & 0x40:
    print("!! image uses EXTENTS (ext4) - this classic reader won't work")
else:
    extract_dir(2, "")
    print("extracted:", counts)
    man = os.path.join(os.path.dirname(DST),"rootfs_manifest.txt")
    with open(man,"w",encoding="utf-8") as f:
        for t,p,s in manifest:
            f.write(f"{t}\t{s}\t{p}\n")
    print("manifest:", man, "entries:", len(manifest))
