# The `digicap.dav` container (SWKH)

`digicap.dav` is a flat concatenation of files preceded by a small, XOR-obfuscated
header. Total size for V3.1.6 build170613 is `0xB8F27C` (~11.4 MB).

## Header

```
offset 0x000 .. 0x2A8   (680 bytes)   XOR-obfuscated header
```

After de-obfuscation the header begins with the ASCII magic **`SWKH`**
(`0x484B5753` little-endian) followed by a table of file entries (offset, size,
checksum per file). This build lists **14 files**.

### The obfuscation

The header is XOR'd with a repeating **16-byte key** applied as `key[i % 16]`.
The key is trivially recovered because large runs of the plaintext header are
zero (padding), so the ciphertext there *is* the key. `header_decode.py`
recovers it from your own image by column-frequency analysis and prints the
decoded header:

```bash
python3 tools/container/header_decode.py digicap.dav
```

This is light obfuscation, not encryption — it only hides the file table, not the
payloads. (The kernel and ramdisk payloads sit in the clear; only the app
partition is actually encrypted — see `app-decryption.md`.)

## Partitions (this build)

| region | offset | contents |
|--------|--------|----------|
| header | `0x000000` | SWKH file table (XOR) |
| file0 / app | `0x0002A8` | DES(12r)+LZMA → tar → `hicore` **[proprietary]** |
| kernel | `0x5B8F60` | uImage `Linux-3.0.8`, zImage+LZMA (clear) |
| ramdisk | `0x7953A0` | uImage `ramdisk_1.00.24_VIGI-CentOS6`, LZMA → ext2 |

The kernel and ramdisk are standard U-Boot `uImage` objects (magic
`0x27051956`). Carve them with:

```bash
python3 tools/container/extract.py digicap.dav _extracted
```

which writes `kernel.uImage.data`, `vmlinux.bin`, `ramdisk.lzma` and
`ramdisk.img` into `_extracted/`.

## Repacking

To rebuild a `digicap.dav` you must:
1. re-encrypt + recompress the app partition (see `app-decryption.md`, the
   harness also exposes `encrypt()`),
2. rebuild the SWKH table with corrected offsets/sizes/checksums,
3. re-apply the 16-byte XOR over the header.

Repacking is understood end-to-end, but flashing a bad image can brick the
device — see the TFTP/brick-risk note in the top-level README.
