#!/bin/bash
# Mounts images the engine wrote and asks macOS what it thinks of the purgeable files:
# fsck_apfs, apfs.util -Z per file, -G statistics, then a real purge.
set -u
APFSU=/System/Library/Filesystems/apfs.fs/Contents/Resources/apfs.util
OUT="$PWD/out"; rm -rf "$OUT"; mkdir -p "$OUT"; R=$OUT/result.txt
sw_vers > $R
for n in pc; do
  echo "######## $n" >> $R
  gunzip -c $n-written.bin.gz > /tmp/$n.bin
  hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage /tmp/$n.bin > /tmp/$n.attach 2>&1
  sleep 6; cat /tmp/$n.attach >> $R
  vol=$(grep -o '/dev/disk[0-9]*s[0-9]*' /tmp/$n.attach | sort -u | head -1)
  echo "-- fsck $vol" >> $R; sudo fsck_apfs -n $vol >> $R 2>&1
  M=/tmp/mnt-$n; sudo mkdir -p $M
  sudo mount_apfs -o nobrowse $vol $M >> $R 2>&1
  cd $M
  echo "-- files" >> $R; sudo find . -type f | sort >> $R
  echo "-- -Z" >> $R
  for f in $(sudo find . -type f | sort); do printf "%s: " $f >> $R; sudo $APFSU -Z $f >> $R 2>&1; done
  echo "-- -G" >> $R; sudo $APFSU -G $M >> $R 2>&1; sudo $APFSU -G -low $M >> $R 2>&1; sudo $APFSU -G -high $M >> $R 2>&1
  echo "-- purge -low" >> $R; sudo $APFSU -P -low $M >> $R 2>&1; echo "rc=$?" >> $R
  echo "-- files after purge -low" >> $R; sudo find . -type f | sort >> $R
  echo "-- purge -high" >> $R; sudo $APFSU -P -high $M >> $R 2>&1
  echo "-- files after purge -high" >> $R; sudo find . -type f | sort >> $R
  cd /; sudo diskutil unmountDisk force $(grep -o '/dev/disk[0-9]*' /tmp/$n.attach | head -1) >> $R 2>&1
done
cat $R
