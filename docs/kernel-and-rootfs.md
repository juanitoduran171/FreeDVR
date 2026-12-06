# Kernel and root filesystem

Both are standard, GPL-covered components and come out with open tools.

## Kernel

The kernel partition is a U-Boot `uImage` (`name = "Linux-3.0.8"`) wrapping a
self-decompressing `zImage`. Inside the zImage the real kernel is an **LZMA**
piggy.

```bash
python3 tools/container/extract.py digicap.dav _extracted   # writes kernel.uImage.data
python3 tools/kernel/kernel_decompress.py _extracted        # writes vmlinux.bin
```

Facts for this build:
- Linux **3.0.8**, ARM, HiSilicon `mach-godarm` (Hi35xx SoC).
- vaddr base `0xC0008000` (PAGE_OFFSET `0xC0000000` + TEXT_OFFSET `0x8000`).
- `vmlinux.bin` is also what the DES harness emulates (see `app-decryption.md`).

## Ramdisk / rootfs

The ramdisk partition is a `uImage` (`name = "ramdisk_1.00.24_VIGI-CentOS6"`)
whose payload is **LZMA → ext2**. `extract.py` already writes `ramdisk.img`
(the ext2 image). Unpack it with the pure-Python ext2 reader:

```bash
python3 tools/kernel/ext2extract.py _extracted/ramdisk.img _extracted/rootfs
```

The rootfs is a small embedded Linux: **uClibc + BusyBox**, init scripts, and
the glue that mounts things and launches `/home/app/hicore` (the app partition
is mounted separately at runtime). Symlinks in ext2 are recreated by the
extractor; if your tool recorded them in a manifest instead, `fixlinks.sh`
rebuilds them.

## Running the rootfs under QEMU

`hicore` itself will not fully run here (it needs the SoC video/DSP and
`/dev/hikio`), but the rootfs and ordinary userspace binaries do, which is
useful for poking at the init flow and cross-compiled helpers.

```bash
# needs: qemu-user-static + binfmt_misc (the F flag), run as root
bash tools/rootfs/run-dvr-rootfs.sh     # registers binfmt, mounts /proc /sys /dev, chroots in
# or the minimal chroot launcher:
bash tools/rootfs/chroot-run.sh
```

Notes:
- `qemu-arm-static` must be copied into the rootfs (or registered with the
  `F` binfmt flag so the kernel keeps the interpreter open across chroot).
- Expect hardware-touching services to fail; that's normal under emulation.
