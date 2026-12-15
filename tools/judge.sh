#!/bin/bash
# Runs Apple's fsck_apfs -n on every container image in judge/*.bin.gz.
OUT=${OUT:-out}; mkdir -p "$OUT"; : > "$OUT/judge.txt"
sw_vers >> "$OUT/judge.txt"
for gz in judge/*.bin.gz; do
  n=$(basename "$gz" .bin.gz)
  gunzip -c "$gz" > /tmp/$n.bin
  echo "=== $n" >> "$OUT/judge.txt"
  before=$(diskutil list | grep -o '^/dev/disk[0-9]*' | sort -u)
  hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage /tmp/$n.bin > /tmp/$n.attach 2>&1
  cat /tmp/$n.attach >> "$OUT/judge.txt"
  sleep 3
  for d in $(grep -o '/dev/disk[0-9]*[a-z0-9]*' /tmp/$n.attach | sort -u); do
    echo "--- fsck_apfs -n $d" >> "$OUT/judge.txt"
    sudo fsck_apfs -n $d >> "$OUT/judge.txt" 2>&1; echo "exit=$?" >> "$OUT/judge.txt"
  done
  diskutil list >> "$OUT/judge.txt" 2>&1
  for d in $(grep -o '^/dev/disk[0-9]*' /tmp/$n.attach | sort -u); do hdiutil detach $d -force >/dev/null 2>&1; done
done
