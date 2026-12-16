#!/bin/bash
OUT="$PWD/out"; rm -rf "$OUT"; mkdir -p "$OUT"
exec > >(tee "$OUT/probe.txt") 2>&1
R=/System/Library/Filesystems/apfs.fs/Contents/Resources
D=$OUT/p.dmg; M=/tmp/mnt-p
hdiutil create -size 32m -fs APFS -volname probe -type UDIF "$D" >/dev/null || exit 1
hdiutil attach "$D" -mountpoint $M -nobrowse >/dev/null
echo hello > $M/a.txt
echo "--- apfs_systemsnapshot"; sudo $R/apfs_systemsnapshot 2>&1 | head -30
strings $R/apfs_systemsnapshot | grep -i -E "usage|snapshot|-[a-z] " | head -30
echo "--- try"
sudo $R/apfs_systemsnapshot -s s1 $M 2>&1 | head; sudo $R/apfs_systemsnapshot -s s1 -v $M 2>&1 | head
diskutil apfs listSnapshots $M
echo "--- asr"; sudo asr 2>&1 | head -30; strings /usr/sbin/asr | grep -i snapshot | head -20
echo "--- bless"; strings /usr/sbin/bless | grep -i snapshot | head
hdiutil detach $M >/dev/null; rm -f "$D"
