#!/bin/bash
OUT="$PWD/out"; rm -rf "$OUT"; mkdir -p "$OUT"
exec > >(tee "$OUT/probe.txt") 2>&1
sw_vers; uname -m
echo "--- binaries with the snapshot entitlement"
for d in /usr/bin /usr/sbin /usr/libexec /sbin /bin /System/Library/Filesystems /System/Library/CoreServices /System/Library/PrivateFrameworks /System/Library/Frameworks; do
  find "$d" -maxdepth 4 -type f -perm +111 2>/dev/null | head -4000 | while read -r f; do
    e=$(codesign -d --entitlements :- "$f" 2>/dev/null | grep -a -c -E "vfs.snapshot|snapshot")
    [ "$e" != "0" ] && echo "$f ($e)"
  done
done 2>/dev/null | head -60
echo "--- tmutil entitlements"; codesign -d --entitlements :- /usr/bin/tmutil 2>&1 | head -40
echo "--- apfs.util usage"; /System/Library/Filesystems/apfs.fs/Contents/Resources/apfs.util 2>&1 | head -40
ls /System/Library/Filesystems/apfs.fs/Contents/Resources/ | head -40
echo "--- lldb"; which lldb; csrutil status
