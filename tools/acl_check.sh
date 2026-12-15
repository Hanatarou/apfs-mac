#!/bin/bash
# Mounts a container written by the engine and shows how macOS reads its ACLs:
# `ls -le`, and real access as the user daemon (uid 1), which the ACLs name.
# Expected (engine side): w1 daemon rwx; w2 daemon r only; w3 daemon rw;
# wd: files made in it inherit group 20 ... see tests/all/apfs_macos_misc.rs
set -u
OUT="$PWD/out"; rm -rf "$OUT"; mkdir -p "$OUT"; R=$OUT/result.txt
sw_vers > $R
gunzip -c acl-written.bin.gz > /tmp/acl.bin
hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage /tmp/acl.bin > /tmp/acl.attach 2>&1; cat /tmp/acl.attach >> $R
sleep 3
for d in $(grep -o '/dev/disk[0-9]*s[0-9]*' /tmp/acl.attach | sort -u); do echo "-- fsck $d" >> $R; sudo fsck_apfs -n $d >> $R 2>&1; done
diskutil apfs list >> $R 2>&1
vol=$(grep -o '/dev/disk[0-9]*s[0-9]*' /tmp/acl.attach | sort -u | head -1)
echo "volume: $vol" >> $R
M=/tmp/mnt-acl; sudo mkdir -p $M
sudo diskutil mount -mountPoint $M $vol >> $R 2>&1 || { sudo mount_apfs -o nobrowse $vol $M >> $R 2>&1; sudo mount_apfs -o nobrowse,rdonly $vol $M >> $R 2>&1; }; mount | grep mnt-acl >> $R; log show --last 1m --predicate 'process == "apfs_boot_mount" OR eventMessage CONTAINS "apfs"' 2>/dev/null | tail -20 >> $R
echo "== ls -le" >> $R
cd $M && sudo ls -leOd w1 w2 w3 wd; sudo ls -leO $M >> $R 2>&1
for f in w1 w2 w3; do
  for t in r w x; do
    sudo -u daemon test -$t $M/$f 2>/dev/null && echo "daemon $f $t: yes" >> $R || echo "daemon $f $t: no" >> $R
  done
done
echo "== mkdir/touch inside wd as root, inherited ACL" >> $R
sudo touch $M/wd/new; sudo mkdir $M/wd/newdir
sudo ls -leOd $M/wd/new $M/wd/newdir >> $R 2>&1
for t in r w x; do sudo -u daemon test -$t $M/wd/new 2>/dev/null && echo "daemon wd/new $t: yes" >> $R || echo "daemon wd/new $t: no" >> $R; done
cd /; sudo diskutil unmountDisk force $(grep -o '/dev/disk[0-9]*' /tmp/acl.attach | head -1) >> $R 2>&1
cat $R
