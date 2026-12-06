#!/bin/bash
export LC_ALL=C
H=./work/app/hicore
echo "===== ELF header ====="
readelf -h "$H" 2>/dev/null | sed -n '1,20p'
echo ""
echo "===== DT_NEEDED (shared libs) + SONAME + RPATH ====="
readelf -d "$H" 2>/dev/null | grep -E "NEEDED|SONAME|RPATH|RUNPATH|INIT|FINI"
echo ""
echo "===== sections (sizes) ====="
readelf -S "$H" 2>/dev/null | grep -E "\.text|\.data|\.rodata|\.bss|\.symtab|\.dynsym|\.dynstr|\.got|\.plt" | head
echo ""
echo "===== symtab present? (stripped check) ====="
readelf -S "$H" 2>/dev/null | grep -q "\.symtab" && echo "HAS .symtab (not stripped)" || echo "NO .symtab (stripped)"
echo ""
echo "===== dynamic symbols: UNDEFINED (imported) count + sample ====="
readelf --dyn-syms "$H" 2>/dev/null | awk '$4=="FUNC" && $7=="UND"{print $8}' | sort -u > /tmp/imports.txt
echo "imported functions: $(wc -l < /tmp/imports.txt)"
head -60 /tmp/imports.txt | tr '\n' ' '
echo ""
echo ""
echo "===== capability-revealing imports ====="
grep -iE "crypt|aes|des|md5|sha|ssl|rsa|rand|sql|sqlite|db_|mysql|json|xml|curl|http|socket|bind|listen|accept|recv|send|pthread|fork|exec|system|popen|setuid|chroot|mmap|ioctl|dlopen" /tmp/imports.txt | sort -u | tr '\n' ' '
echo ""
