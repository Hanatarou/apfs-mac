#!/bin/bash
# Volumes with a role (Preboot, Recovery, VM...) on a disk image: do files there get the pinned flags?
set -u
. ./snaplib.sh
hdiutil create -size 3g -fs APFS -volname base -type UDIF "$D" >/dev/null || exit 1
dev=$(hdiutil attach "$D" -nomount | grep -i "Apple_APFS" | head -1 | awk '{print $1}'); echo "attached: $dev"
hdiutil attach "$D" -nomount | head; diskutil list | tail -15
cont=$(diskutil list $(basename ${dev%s1}) | grep -o "Container disk[0-9]*" | awk '{print $2}' | head -1); echo "container=$cont"
for r in B R V; do
  echo "== role $r"; sudo diskutil apfs addVolume $cont APFS role$r -role $r 2>&1 | tail -3
done
diskutil apfs list | grep -E "Name:|Role|Volume disk" | head -40
for v in /Volumes/role*; do
  [ -d "$v" ] || continue
  echo "-- $v"; sudo sh -c "head -c 30000 /dev/urandom > '$v/f1'; mkdir '$v/d'; head -c 9000 /dev/urandom > '$v/d/f2'" 2>&1
  ls -leO@ "$v" 2>&1 | head -5
done
sync; sleep 2
diskutil unmountDisk $cont 2>&1 | tail -1
d2=$(hdiutil info | grep -B30 "$(basename $D)" | grep "^/dev/disk" | head -1 | awk '{print $1}')
hdiutil detach "$dev" >/dev/null 2>&1 || hdiutil detach -force "$dev" >/dev/null 2>&1
hdiutil convert "$D" -format UDTO -o "$OUT/x-pin" >/dev/null && mv "$OUT/x-pin.cdr" "$OUT/x-pin.raw" && gzip -9 "$OUT/x-pin.raw"
ls -la $OUT
