# `hicore` — the DVR application

`hicore` **is** the DVR. It is not one service among many — it is the monolith
that implements almost the entire user-space firmware.

## Essentials

- **ELF32 ARM, little-endian, EXEC**, dynamically linked against the same uClibc
  + libstdc++ as the ramdisk (`libm, libcrypt, libpthread, libdl, libstdc++,
  librt, libgcc_s`).
- **~9 MB of `.text`** (`0x8A5EA8`), **stripped** (no `.symtab`), 522 imported
  functions. One huge C++ binary.
- **entry `0x120B0`** → `main` at **`0x000C64E4`** (`_start` loads main into r0
  and branches to `__uClibc_main`). Dated **2017-06-13**.
- **Multi-model**: it embeds tables for DS-7204/7208/7216 HF/HI-SH, DS-73xx,
  DS-79xx… one `hicore` serves the whole family; at boot it identifies itself by
  chip-id / devType.

Triage it yourself:

```bash
bash   tools/analysis/hicore_elf.sh          # ELF header, DT_NEEDED, sections, imports
python3 tools/analysis/hicore_info.py  work/app/hicore
python3 tools/analysis/hicore_strings.py      # categorized string buckets
python3 tools/analysis/hicore_modules.py      # leaked source-file module tree
```

## Module tree (leaked by the compiler)

The build did **not** strip the `__FILE__` strings, so it leaked **335 source
file paths** — effectively a map of the codebase:

| module | what it is |
|--------|------------|
| `http/` + `rest_comm/` + `isapi/` + `psia/` + `ixml/` | Web/API server: ISAPI, PSIA, REST, XML. Endpoints `/ISAPI/...`, `/PSIA/Streaming/...`, `/onvif/device_service`, `index.asp`, `sdk.post` |
| `net/` (+ `net/ipc/ipcService`, `sadpSvc/mdns`) | Network stack: SDK login, SADP discovery, DDNS, mDNS, IP cameras |
| `ipc/hik/*.cpp` | Hikvision IP-camera protocol |
| `system/` | `init/dvr.c` (boot), params, clock, abilities |
| `dataApplication/` + `dataManagement/` + `storage/` | Recording, backup, MJPEG, images, logs, iSCSI/storage |
| `event/alarmCtrl/vca/` | Alarms and video content analytics (VCA) |
| `interface/dsp/hi3531/` | HiSilicon DSP layer (HW encode/decode) |
| `control/` + `newgal/` + `newgdi/` + `font/` | The local on-screen GUI (MiniGUI): widgets, fonts (incl. Chinese HZK16) |
| `interface/.../mpp/...platform_h3` | HiSilicon Media Processing Platform linked in |

## Capabilities (imports + strings)

- **Network/servers**: sockets, bind/listen/accept, RTSP
  (`rtsp://localhost/PSIA/...`), ONVIF (via POSIX mq `/alarm2onvif-mq`), NTP,
  SMTP, PPPoE, FTP, UPnP/SADP.
- **Cloud**: DDNS to `dev.hik-connect.com`, `www.hiddns.com`, EZVIZ/`shipin7`,
  Oray — the Hik-Connect client.
- **Auth**: `verifyUserPasswd`, `userLogin`, `sys_passwd_update`, and the
  "Default password of 'admin' restored" factory-reset logic
  (`system/user/securityCtrl.c`).
- **Crypto**: MD5 (HTTP digest), base64, AES playback (`setPlayBackAesPara`,
  "decrypt key %s"), OpenSSL EVP (`EVP_CipherInit_ex`), embedded RSA public keys,
  HMAC against chip-id.
- **System control**: can spawn `telnetd &`, `insmod /home/hik/musb_hdrc.ko`
  (USB), `reboot`, `fork`/`system`/`setuid`, `dlopen`.

## How it fits

`hicore` lives at `/home/app/` and is launched by the ramdisk's init. Being
linked against the ramdisk libs, it's analyzable statically (Ghidra/objdump —
`main` already located) and *partially* runnable under qemu-user with the rootfs
libs; the hard dependency is `/dev/hikio` + the HiSilicon MPP/DSP, which QEMU
does not provide.

See `boot-sequence.md` for the ordered startup of every subsystem.
