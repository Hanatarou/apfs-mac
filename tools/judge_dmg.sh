#!/bin/bash
# Judges images RawFSManager WROTE (judge-dmg/written.tar.gz: sparse bundle,
# sparse image, raw dmg, each with NAME.files.sha256 = what the program saw
# after its writes): hdiutil verify, fsck_hfs on the volume, the files read
# by the Mac against the program's hashes. Output: ./out/judge.txt
set -u
W="$PWD/work"; OUT="$PWD/out"; rm -rf "$W" "$OUT"; mkdir -p "$W" "$OUT"
tar -xzf judge-dmg/written.tar.gz -C "$W" 2>/dev/null
J="$OUT/judge.txt"; : > "$J"
for f in "$W"/*; do
  case "$f" in *.sha256) continue;; esac
  b=$(basename "$f"); n="${b%%.*}"
  echo "=== $b" | tee -a "$J"
  hdiutil verify "$f" >> "$J" 2>&1; echo "verify exit $?" | tee -a "$J"
  out=$(hdiutil attach -nomount -readonly -noverify "$f")
  echo "$out" >> "$J"
  dev=$(echo "$out" | head -1 | awk '{print $1}')
  part=$(echo "$out" | grep -E "Apple_HFS" | head -1 | awk '{print $1}')
  if [ -n "$part" ]; then
    sudo fsck_hfs -n "$part" >> "$J" 2>&1; echo "fsck_hfs exit $?" | tee -a "$J"
  fi
  apart=$(echo "$out" | grep -E "Apple_APFS" | head -1 | awk '{print $1}')
  if [ -n "$apart" ]; then
    sudo fsck_apfs -n "$apart" >> "$J" 2>&1; echo "fsck_apfs exit $?" | tee -a "$J"
  fi
  hdiutil detach "$dev" -force >/dev/null 2>&1
  mnt="$W/mnt-$n"; mkdir -p "$mnt"
  hdiutil attach -readonly -noverify -mountpoint "$mnt" "$f" >/dev/null 2>&1
  (cd "$mnt" && find . -type f -not -path './.*' -print0 | sort -z | xargs -0 shasum -a 256) > "$W/$n.mac.sha256"
  hdiutil detach "$mnt" -force >/dev/null 2>&1
  sort -k2 "$W/$n.files.sha256" > "$W/$n.a"; sort -k2 "$W/$n.mac.sha256" > "$W/$n.b"
  if diff -q "$W/$n.a" "$W/$n.b" >/dev/null; then echo "files: identical" | tee -a "$J"; else echo "files: DIFFER" | tee -a "$J"; diff "$W/$n.a" "$W/$n.b" | head -20 >> "$J"; fi
done
