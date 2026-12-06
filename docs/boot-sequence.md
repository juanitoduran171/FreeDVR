# `main()` — DVR boot sequence

`main` is `system/init/dvr.c::main` at `0x000C64E4`. It reads cleanly because
the binary kept the file/function name strings and, crucially, because every
thread is created through a common wrapper (`createTask`-style,
`r3 = entry fn, r2 = stack size, r1 = priority`) immediately followed by a
`"<task> fail, errno=%d(%s)"` string that names it.

Reproduce the annotated disassembly:

```bash
python3 tools/analysis/boot_main.py      # resolves PLT -> import names and string refs
```

## Phase 1 — process core (before any thread)

```
time()  -> store devBootTime ; range-check ("devBootTime(%d) out of range")
signal(SIGPIPE/SIGTTIN/SIGTTOU, SIG_IGN)
getpid() -> store global PID
initGlobalErrorLib()
<init>  -> retVal must be 0 (assert)
open64("/dev/hikio", O_RDWR); ioctl(0x40014830, ...)   # the HiSilicon HW driver
```

`/dev/hikio` + that `ioctl` is the bridge to the SoC's proprietary driver (same
family as `hikded`). This is where user-space talks to the hardware — and the
main reason a full `hicore` run under QEMU fails.

## Phase 2 — platform libs

```
initPanelLib()                      # front panel / buttons (first task)
portpool_init(0xf230, 0xfde8)       # network port pool
"civil service" start               # (conditional) base service
per-channel init -> pthreadMutexInit x2, initZeroChanEncodeChan
```

Channel count comes from `sub_ca370`, **capped at 32** (`cmp r0,#0x20;
movgt r0,#0x20`) — this is a global array bound, not the licensed count.

## Phase 3 — the thread tree (exact order)

Each row is a pthread that stays alive serving the DVR:

| # | task (from its error string) | role |
|---|------------------------------|------|
| 1 | `adjustTimeTask` | clock adjust/drift |
| 2 | `exceptionCtrlTask` | fault/exception control |
| 3 | `ptzLibInit` | PTZ (motorized cameras) |
| 4 | `alarmInCtrlTask` | alarm inputs |
| 5 | `processMotDetDetailInfo` | motion-detection detail |
| 6 | `ipDADTask` (stack 0x4000) | IP-camera management |
| 7 | **`dvrNetServer`** (0x4000) | **Hikvision SDK network server** (proprietary, port 8000) |
| 8 | `net_start_ddns_client` | DDNS / Hik-Connect (conditional) |
| 9 | `startSntpClient` | NTP client |
| — | *per-channel loop* | decode/preview, streams, OSD |
| 10 | `motDetCtrlTask` | motion-detection control |
| 11 | `vqdCtrlTask` | video-quality diagnostics |
| 12 | `smdCtrlTask` (conditional) | smart motion detection |
| 13 | `fd_ctrl_task` (conditional) | face detection |
| 14 | **`initMenuMain`** (0x20000) | **local on-screen GUI** (VGA/HDMI) |
| 15 | `cmd_server` | command server (console/serial) |
| 16 | **`startHttpServer`** (0x20000→0x40000) | **web server**: ISAPI / PSIA / ONVIF |
| 17 | `watchdogTask` | watchdog |
| 18 | `sys_recordSysStatInfo` | system stats recorder |
| 19 | `paramCtrlTask` | parameter/config control |
| 20 | `sys_firm_backup` (conditional) | firmware backup |

…and more tasks of the same shape follow `sys_firm_backup`.

## What this tells you

- Two network attack/experiment surfaces start separately and late: the
  **proprietary SDK** (`dvrNetServer`, #7) and the **web ISAPI/ONVIF server**
  (`startHttpServer`, #16).
- **`telnetd` is NOT spawned here.** It exists in the strings but behind a
  condition (config / factory service), so on a stock unit telnet is closed
  unless something enables it.
- Order matters: the local GUI (#14) and HTTP (#16) come up *after* the SDK and
  IP cameras. If something fails earlier (the `0xC004E…`-era init assert, or
  `/dev/hikio`), the box never even reaches the network stage.
- `/dev/hikio` + `ioctl` is the hard hardware dependency: running all of
  `hicore` under QEMU fails there unless that driver is stubbed.
