#!/bin/bash
set -u
OUT="$PWD/out"; rm -rf "$OUT"; mkdir -p "$OUT"
clang -O1 -Wno-implicit-function-declaration -Wno-unused-result -o /tmp/probe2 probe2.c || exit 1
D=$OUT/p2.dmg; M=/tmp/mnt-p2
hdiutil create -size 600m -fs APFS -volname p2 -type UDIF "$D" || exit 1
hdiutil attach "$D" -mountpoint $M -nobrowse || exit 1
mkdir $M/t
sudo /tmp/probe2 $M/t > "$OUT/probe2.txt" 2>&1
wc -l "$OUT/probe2.txt"
ls $M/t | wc -l
sync; sleep 2
ls -leO@ $M/t > "$OUT/p2-ls.txt" 2>&1
hdiutil detach $M || hdiutil detach -force $M
hdiutil convert "$D" -format UDTO -o "$OUT/p2" && mv "$OUT/p2.cdr" "$OUT/p2.raw" && gzip -1 "$OUT/p2.raw"
rm -f "$D"
