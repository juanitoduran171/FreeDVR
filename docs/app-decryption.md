# Decrypting the app partition

The first payload (`file0`) is the proprietary DVR application. It is:

```
file0  ==  DES(12-round, modified)  ->  LZMA (FORMAT_ALONE, props 0x5d)  ->  tar  ->  hicore
```

> No keys or decrypted binaries are shipped in this repo. The method below
> recovers everything it needs from **your own** kernel at runtime.

## Where the cipher lives

The decryption is **not** in `hicore`; it is in the **kernel**, in a Hikvision
driver referred to internally as `hikded`. That is deliberate: the app can only
be decrypted by a kernel that holds the key schedule, which is baked into the
kernel image.

It is a **modified DES**: the classic libdes/Eric-Young structure (the
`PERM_OP` constants `0xaaaaaaaa / 0xcccccccc / 0xf0f0f0f0`, the `0x3f3f3f3f`
6-bit masks, an `SPtrans`-style S-box table) but run for **12 rounds** with a
custom 96-byte key schedule and a custom S-box table.

For V3.1.6 build170613 (addresses in `vmlinux.bin`, PAGE_OFFSET `0xC0000000`):

| item | virtual address |
|------|-----------------|
| decrypt `dec(in, out, len)` | `0xC004EE0C` |
| encrypt `enc(in, out, len)` | `0xC0051128` |
| custom `SPtrans` table | `0xC0392AD4` |
| key schedule (96 bytes, 12 rounds) | `0xC0490F44` |

Find these on another build with `tools/analysis/disasm.py` (look for the
`PERM_OP` constants and the table base register loads).

## The trick: emulate, don't re-implement

Porting a *modified* DES by hand is error-prone. Instead we load the real
decompressed kernel into Unicorn and **call its own decrypt function**. Because
the key schedule and S-box table are at fixed addresses inside the kernel image,
mapping `vmlinux.bin` at `0xC0008000` makes them available automatically — we
never extract or store a key.

```bash
# 1) get your vmlinux.bin
python3 tools/kernel/kernel_decompress.py _extracted

# 2) sanity-check the harness round-trips on your kernel
python3 tools/app/des_unicorn_harness.py _extracted/vmlinux.bin --selftest
#    -> round-trip: True

# 3) decrypt the carved app blob (file0)
python3 tools/app/des_unicorn_harness.py _extracted/vmlinux.bin file0 app.lzma
#    -> first 8 bytes: 5d000080... -> LZMA (props 0x5d)
```

The `--selftest` encrypts a random buffer with `enc()` then decrypts with
`dec()` and checks the round-trip; a `True` here validates the whole emulation
path before you trust the real decryption.

## Finishing the unpack

```bash
python3 -c "import lzma,sys; open('app.tar','wb').write(lzma.LZMADecompressor(format=lzma.FORMAT_ALONE).decompress(open('app.lzma','rb').read()))"
bash tools/app/untar.sh        # -> app/hicore and friends
```

`hicore` is then analyzed in `hicore-architecture.md` and `boot-sequence.md`.

The same harness exposes `encrypt()`, which is what you would use to re-encrypt a
modified app partition when repacking (`firmware-format.md`).
