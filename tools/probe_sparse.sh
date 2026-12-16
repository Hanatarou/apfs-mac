#!/bin/bash
# How a .sparseimage grows past 1008 bands: fills one with 1.6 GB and keeps
# the first 64 KiB, the size, and an `hdiutil imageinfo`.
set -u
W="$PWD/work"; OUT="$PWD/out"; rm -rf "$W" "$OUT"; mkdir -p "$W" "$OUT"
hdiutil create -size 4g -fs HFS+ -type SPARSE -volname BIG -ov "$W/big" || exit 1
mnt="$W/mnt"; mkdir -p "$mnt"
hdiutil attach -mountpoint "$mnt" "$W/big.sparseimage" >/dev/null
dd if=/dev/urandom of="$mnt/r1" bs=1m count=1700 2>&1 | tail -1
sync
hdiutil detach "$mnt" -force >/dev/null
ls -l "$W/big.sparseimage" | tee "$OUT/size.txt"
head -c 65536 "$W/big.sparseimage" > "$OUT/head.bin"
hdiutil imageinfo "$W/big.sparseimage" > "$OUT/imageinfo.txt" 2>&1
# a second one with 8 KiB bands (sparse-band-size=16) to see the table limit
hdiutil create -size 64m -fs HFS+ -type SPARSE -imagekey sparse-band-size=16 -volname SM -ov "$W/sm" >/dev/null 2>&1
hdiutil attach -mountpoint "$mnt" "$W/sm.sparseimage" >/dev/null
dd if=/dev/urandom of="$mnt/r1" bs=1m count=30 2>&1 | tail -1
sync
hdiutil detach "$mnt" -force >/dev/null
ls -l "$W/sm.sparseimage" | tee -a "$OUT/size.txt"
head -c 65536 "$W/sm.sparseimage" > "$OUT/sm-head.bin"
