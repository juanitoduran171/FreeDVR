#!/bin/bash
# Launch the Hikvision DVR ARM rootfs under QEMU (qemu-user + chroot).
# Run as root:  wsl -u root -e bash ./work/run.sh
set -e
RF="./work/rootfs"
Q=/usr/bin/qemu-arm-static

# 1) register ARM binfmt handler (F flag => works inside chroot), idempotent
if [ ! -e /proc/sys/fs/binfmt_misc/qemu-arm-hik ]; then
  [ -e /proc/sys/fs/binfmt_misc/register ] || mount -t binfmt_misc none /proc/sys/fs/binfmt_misc 2>/dev/null || true
  M='\x7f\x45\x4c\x46\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x28\x00'
  K='\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff'
  echo ":qemu-arm-hik:M::${M}:${K}:${Q}:F" > /proc/sys/fs/binfmt_misc/register 2>/dev/null || true
fi

# 2) mount virtual filesystems so ps/top/mount/dmesg behave
mkdir -p "$RF/proc" "$RF/sys" "$RF/dev"
mountpoint -q "$RF/proc" || mount -t proc  proc  "$RF/proc"
mountpoint -q "$RF/sys"  || mount -t sysfs sysfs "$RF/sys"
mountpoint -q "$RF/dev"  || mount -o bind /dev   "$RF/dev"

echo "[+] Entering Hikvision DVR ARM rootfs (BusyBox 1.16.1). Type 'exit' to leave."
HOME=/root TERM=xterm PATH=/bin:/sbin:/usr/bin:/usr/sbin chroot "$RF" /bin/sh
RC=$?

# 3) cleanup mounts on exit
umount "$RF/proc" 2>/dev/null || true
umount "$RF/sys"  2>/dev/null || true
umount "$RF/dev"  2>/dev/null || true
exit $RC
