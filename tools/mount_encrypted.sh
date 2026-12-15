#!/bin/bash
# Can this runner unlock and mount a real macOS-encrypted APFS volume?
# (fsck_apfs fails here with "failed to enable crypto I/O mode".)
set -u
OUT="$PWD/out"; mkdir -p "$OUT"; W=/tmp/mnt-test; mkdir -p $W
cp out/macos-encrypted.bin.gz $W/enc.raw.gz 2>/dev/null || cp "$PWD/out/macos-encrypted.bin.gz" $W/enc.raw.gz || exit 1
gunzip -f $W/enc.raw.gz
sw_vers; uname -m
echo "== attach raw"
hdiutil attach -imagekey diskimage-class=CRawDiskImage -nomount $W/enc.raw 2>&1 | tee $W/att.txt
diskutil list 2>&1 | head -40
diskutil apfs list > $W/apfs.txt 2>&1; vol=$(diskutil list | awk '/APFS Volume enc/ {print $NF}' | head -1)
echo "volume=$vol"
echo "== unlock"
diskutil apfs unlockVolume "$vol" -passphrase rawfs-test-1 2>&1; echo "unlock rc=$?"
echo "== mount"
diskutil mount "$vol" 2>&1; echo "mount rc=$?"
mp=$(diskutil info -plist "$vol" 2>/dev/null | plutil -extract MountPoint raw -o - - 2>/dev/null)
echo "mountpoint=$mp"
ls -la "$mp" 2>&1; cat "$mp/secret.txt" 2>&1; shasum -a 256 "$mp/random.bin" 2>&1
echo "== fsck on the unlocked device"
fsck_apfs -n "/dev/$vol" 2>&1 | tail -8; echo "fsck rc=$?"; fsck_apfs -n "/dev/r$vol" 2>&1 | tail -4
cp $W/apfs.txt $OUT/apfs.txt 2>/dev/null
echo "== fsck live (-l) on the container"
cont=${vol%s*}
fsck_apfs -n -l "/dev/$cont" 2>&1 | tail -8; echo "fsck -l rc=${PIPESTATUS[0]}"
fsck_apfs -n -l "/dev/r$cont" 2>&1 | tail -8; echo "fsck -l raw rc=${PIPESTATUS[0]}"
echo "== unmount then fsck"
diskutil unmount "$vol" 2>&1; fsck_apfs -n "/dev/r$cont" 2>&1 | tail -6; echo "fsck after unmount rc=${PIPESTATUS[0]}"
