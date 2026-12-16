#!/bin/bash
OUT="$PWD/out"; rm -rf "$OUT"; mkdir -p "$OUT"
exec > >(tee "$OUT/probe.txt") 2>&1
D=$OUT/p.dmg; M=/tmp/mnt-p
hdiutil create -size 32m -fs APFS -volname probe -type UDIF "$D" >/dev/null || exit 1
hdiutil attach "$D" -mountpoint $M >/dev/null
echo hello > $M/a.txt
echo "--- bless"; sudo bless --help 2>&1 | head -40
sudo bless --mount $M --create-snapshot 2>&1 | head
sudo bless --mount $M --create-snapshot --snapshotname s1 2>&1 | head
sudo bless --folder $M --create-snapshot 2>&1 | head
diskutil apfs listSnapshots $M
echo "--- asr snapshot"; strings /usr/sbin/asr | grep -i -E "^--|snapshot" | head -40
echo "--- fileproviderctl"; fileproviderctl 2>&1 | grep -i snap | head
echo "--- storagekitd"; strings /usr/libexec/storagekitd | grep -i snapshot | head
echo "--- mount_apfs"; mount_apfs 2>&1 | head -20
hdiutil detach $M >/dev/null; rm -f "$D"
