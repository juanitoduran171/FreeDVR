# FreeDVR

Reverse-engineering notes and tooling for Hikvision-based DVRs, built around a
**DS-7208HWI-SH** (firmware `DVR_KN32_EUROPEAN-ML_STD_V3.1.6_build170613`).

The goal is to understand how the firmware is built and how the device boots, so
the hardware can be experimented with and eventually repurposed — all on a device
the owner physically possesses.

> **Scope / legal note.** This repository contains **only original tooling and
> written analysis**. It does **not** redistribute any Hikvision firmware image,
> decrypted application binary, extracted key material, or other copyrighted
> vendor content. The scripts operate on files **you already own** (your own
> `digicap.dav`). Nothing here is a product or a bypass you can run against a
> device that is not yours. Do your own research on your own equipment.

---

## What the firmware looks like

`digicap.dav` is a three-layer onion:

```
digicap.dav
├── SWKH header            XOR-obfuscated file table (magic "SWKH")
├── app partition          DES(12-round, custom) + LZMA  -> tar -> hicore   [PROPRIETARY]
├── kernel  (uImage)       zImage + LZMA  -> Linux 3.0.8 ARM (HiSilicon)    [GPL]
└── ramdisk (uImage)       LZMA -> ext2 rootfs (uClibc/BusyBox)             [mostly GPL]
```

- **Container** — a trivial XOR obfuscation over a small header, documented in
  [`docs/firmware-format.md`](docs/firmware-format.md).
- **Kernel + rootfs** — standard U-Boot/Linux/ext2; extractable with open tools
  and runnable under QEMU. See [`docs/kernel-and-rootfs.md`](docs/kernel-and-rootfs.md).
- **App partition** — the proprietary part. It is encrypted with a modified
  12-round DES whose key schedule lives *inside the kernel* (the `hikded`
  driver). The method to recover it from **your own** kernel is in
  [`docs/app-decryption.md`](docs/app-decryption.md). No keys are shipped here.
- **`hicore`** — the ~9 MB stripped ARM C++ monolith that *is* the DVR
  application: web/API server (ISAPI/PSIA/ONVIF), SDK network service, RTSP,
  storage, DDNS/cloud, user auth, local GUI. Architecture in
  [`docs/hicore-architecture.md`](docs/hicore-architecture.md); its `main()`
  boot sequence and thread tree in [`docs/boot-sequence.md`](docs/boot-sequence.md).

## Tooling (`tools/`)

| Path | What it does |
|------|--------------|
| `container/header_decode.py` | Recover the SWKH header XOR key from your `digicap.dav` |
| `container/extract.py` | Carve the kernel (uImage/zImage) and ramdisk (LZMA→ext2) |
| `kernel/kernel_decompress.py` | Decompress the zImage LZMA piggy into `vmlinux.bin` |
| `kernel/ext2extract.py` | Pure-Python ext2 reader → unpack the rootfs |
| `app/des_unicorn_harness.py` | Decrypt the app part by **emulating the real kernel DES code** with Unicorn (reads the key schedule from *your* `vmlinux.bin`; embeds no keys) |
| `app/untar.sh` | Unpack the decrypted app tar |
| `rootfs/run-dvr-rootfs.sh`, `chroot-run.sh`, `fixlinks.sh` | Run the extracted rootfs under qemu-user + chroot |
| `analysis/*` | ELF triage, string buckets, module tree, `main()` disassembly (Capstone) |

All scripts take paths as arguments and default to `./digicap.dav` /
`./_extracted`. Run anything that touches firmware with `python3 -I`.

Dependencies: Python 3, `capstone`, `unicorn`, `lzma` (stdlib), and
`qemu-user-static` + `binfmt_misc` for the rootfs runner.

## Roadmap / experiments

Feasibility as currently assessed (see docs for details):

1. **Run the GUI under QEMU** — ❌ not practical. The local UI (MiniGUI
   `newgal`/`newgdi`) needs the SoC video output, `/dev/hikio` and the HiSilicon
   MPP; qemu-user doesn't emulate them and there is no ready QEMU machine for the
   Hi35xx. Only non-hardware logic runs.
2. **Add RetroArch to the device** — ⚠️ hard / partial. Cross-compiling for the
   old ARM/uClibc is possible and launching it standalone on the device
   (framebuffer) is plausible but fragile; *integrating it into hicore's menu* is
   not feasible without source (binary is stripped). QEMU can't validate the
   graphics path.
3. **Maximize NVR (IP) channels** — ⚠️ partial. The software cap is patchable,
   but the real ceiling is the SoC's decode/encode bandwidth; don't expect many
   1080p IP streams on a 7208. Logic is inspectable in QEMU; real behavior needs
   the device.

**Repack + TFTP flash** — repacking is feasible (all three layers understood).
TFTP recovery flashing is a known Hikvision path but carries real **brick risk**:
back up the current firmware first and locate the board's **UART** for recovery.

## License

Original tooling and docs: MIT (see [`LICENSE`](LICENSE)). Vendor firmware and
binaries are **not** part of this repository and remain the property of their
owner.
