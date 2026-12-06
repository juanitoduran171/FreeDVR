#!/usr/bin/env python3
"""
FreeDVR - decrypt the Hikvision digicap.dav app partition by EMULATING the
real kernel DES routine (the "hikded" driver) with Unicorn, instead of
re-implementing the cipher.

Why emulate instead of port? The app part is encrypted with a *modified*
12-round DES. Rather than re-implement it (and risk subtle bugs in the key
schedule / S-boxes), we load the device's own decompressed kernel
(vmlinux.bin) into an ARM emulator and call its decrypt function directly.
The key schedule and S-box table live *inside* that kernel image, so mapping
it at the right base address is all that is needed -- NO key bytes are stored
in this repository.

You supply (all from YOUR OWN firmware):
  * vmlinux.bin : from tools/kernel/kernel_decompress.py
  * app blob    : "file0", carved from your digicap.dav after the SWKH header

The addresses below are for firmware V3.1.6 build170613. For another build,
locate the decrypt routine with tools/analysis/disasm.py and update DEC_ADDR
(see docs/app-decryption.md).

Requires: pip install unicorn
"""
import sys
from unicorn import *
from unicorn.arm_const import *

# --- addresses specific to V3.1.6 build170613 (see docs/app-decryption.md) ---
KBASE    = 0xC0000000      # PAGE_OFFSET
KLOAD    = 0xC0008000      # where vmlinux.bin maps (PAGE_OFFSET + TEXT_OFFSET)
DEC_ADDR = 0xC004EE0C      # hikded decrypt(in, out, len)
ENC_ADDR = 0xC0051128      # hikded encrypt(in, out, len)  -- for repacking
RET_ADDR = 0xC0000000      # a mapped addr used as the return trap (lr)

MAP_SIZE = 0x00600000      # covers .text + the key schedule/table
STACK    = 0xB0000000
STACK_SZ = 0x00010000


def _run(vmlinux: bytes, blob: bytes, func_addr: int) -> bytes:
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.mem_map(KBASE, MAP_SIZE)
    uc.mem_write(KLOAD, vmlinux[: MAP_SIZE - (KLOAD - KBASE)])
    uc.mem_map(STACK, STACK_SZ)

    n = len(blob) & ~7                 # DES operates on 8-byte blocks
    IN, OUT = 0xA0000000, 0xA0800000
    span = (n + 0xFFF) & ~0xFFF
    uc.mem_map(IN, span)
    uc.mem_map(OUT, span)
    uc.mem_write(IN, blob[:n])

    uc.reg_write(UC_REG_R0, IN)
    uc.reg_write(UC_REG_R1, OUT)
    uc.reg_write(UC_REG_R2, n)
    uc.reg_write(UC_REG_SP, STACK + STACK_SZ - 0x100)
    uc.reg_write(UC_REG_LR, RET_ADDR)
    uc.emu_start(func_addr, RET_ADDR)
    return bytes(uc.mem_read(OUT, n)) + blob[n:]


def decrypt(vmlinux: bytes, blob: bytes) -> bytes:
    return _run(vmlinux, blob, DEC_ADDR)


def encrypt(vmlinux: bytes, blob: bytes) -> bytes:
    return _run(vmlinux, blob, ENC_ADDR)


def selftest(vmlinux: bytes) -> bool:
    """encrypt(x) then decrypt() should round-trip."""
    import os
    x = os.urandom(64)
    return decrypt(vmlinux, encrypt(vmlinux, x)) == x


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit("usage: des_unicorn_harness.py <vmlinux.bin> <app_blob> [out]\n"
                 "       des_unicorn_harness.py <vmlinux.bin> --selftest")
    vm = open(sys.argv[1], "rb").read()
    if sys.argv[2] == "--selftest":
        print("round-trip:", selftest(vm))
        sys.exit(0)
    bl = open(sys.argv[2], "rb").read()
    out = decrypt(vm, bl)
    dst = sys.argv[3] if len(sys.argv) > 3 else "app.dec"
    open(dst, "wb").write(out)
    tag = " -> LZMA (props 0x5d)" if out[:1] == b"\x5d" else ""
    print("first 8 bytes:", out[:8].hex(), tag)
    print("wrote", len(out), "bytes to", dst)
