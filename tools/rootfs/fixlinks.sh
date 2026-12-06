#!/bin/bash
export LC_ALL=C
SRC="./firmware"
RF="./work/rootfs"

# normalize manifest to LF
sed 's/\r$//' "$SRC/rootfs_manifest.txt" > /tmp/manifest.lf

created=0; bad=0
while IFS= read -r line; do
  case "$line" in
    l$'\t'*)
      rest="${line#l$'\t'}"
      pathtarget="${rest#*$'\t'}"
      lpath="${pathtarget%% -> *}"
      tgt="${pathtarget##* -> }"
      lpath="${lpath%$'\r'}"; tgt="${tgt%$'\r'}"
      full="$RF$lpath"
      mkdir -p "$(dirname "$full")"
      rm -f "$full"
      ln -s "$tgt" "$full"
      if [ -e "$full" ]; then created=$((created+1)); else bad=$((bad+1)); echo "DANGLING: $lpath -> $tgt"; fi
      ;;
  esac
done < /tmp/manifest.lf
echo "symlinks ok: $created  dangling: $bad"

echo "=== verify loader resolves ==="
ls -lL "$RF/lib/ld-uClibc.so.0" 2>&1 | head -1
ls -lL "$RF/lib/libc.so.0" 2>&1 | head -1

echo "=== RUN busybox in chroot ==="
chroot "$RF" /qemu-arm-static /bin/busybox echo "OK: ARM DVR busybox alive"
echo "applets:"; chroot "$RF" /qemu-arm-static /bin/busybox --list 2>/dev/null | wc -l
echo "--- id ---"; chroot "$RF" /qemu-arm-static /bin/busybox id
echo "--- ls / ---"; chroot "$RF" /qemu-arm-static /bin/busybox ls / 2>&1 | tr '\n' ' '; echo
echo "--- busybox version line ---"; chroot "$RF" /qemu-arm-static /bin/busybox 2>&1 | head -1
echo "--- btools (Hikvision tool) ---"; chroot "$RF" /qemu-arm-static /bin/btools 2>&1 | head -5
