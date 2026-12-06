#!/bin/bash
export LC_ALL=C
cd ./work
rm -rf app; mkdir app
tar -xf app.img -C app 2>&1 | head -5
echo "=== top-level entries ==="
ls -la app | head -50
echo ""
echo "=== total files/dirs ==="
echo "files: $(find app -type f | wc -l)   dirs: $(find app -type d | wc -l)"
echo ""
echo "=== ELF binaries ==="
find app -type f | while read f; do
  if [ "$(head -c4 "$f" | tr -d '\0')" = $'\x7fELF' ] || head -c4 "$f" | grep -qa ELF; then
    echo "$(stat -c %s "$f" | numfmt --to=iec 2>/dev/null || stat -c %s "$f")  ${f#app/}"
  fi
done | head -40
echo ""
echo "=== web / config / script files ==="
find app -type f \( -name '*.sh' -o -name '*.htm*' -o -name '*.xml' -o -name '*.conf' -o -name '*.cfg' -o -name '*.js' -o -name '*.txt' \) | sed 's#^app/##' | head -40
echo ""
echo "=== copy extracted app back to Windows _extracted/app ==="
EX="./firmware"
rm -rf "$EX/app"; cp -a app "$EX/app" && echo "copied to _extracted/app"
