#!/bin/bash
# Apple's judge for an encrypted APFS image the engine wrote
# (`RAWFS_JUDGE_OUT=DIR cargo test --test all apfs_encrypted_volume_is_written`
# leaves apfs_enc_written.img.gz and apfs_enc_written.sums in DIR; copy both to
# ./out/). The volume is unlocked with rawfs-test-1, mounted, every file is
# compared with the SHA-256 in the .sums file and fsck_apfs -n -l must say
# "appears to be OK" for the volume and the container.
set -u
W=/tmp/judge-enc; rm -rf $W; mkdir -p $W
gunzip -c out/apfs_enc_written.img.gz > $W/enc.raw || exit 1
hdiutil attach -imagekey diskimage-class=CRawDiskImage -nomount $W/enc.raw 2>&1 | tee $W/att.txt
vol=$(diskutil list | awk '/APFS Volume enc/ {print $NF}' | head -1); echo "volume=$vol"
diskutil apfs unlockVolume "$vol" -passphrase rawfs-test-1; echo "unlock rc=$?"
diskutil mount "$vol"; echo "mount rc=$?"
mp=$(diskutil info -plist "$vol" | plutil -extract MountPoint raw -o - -)
echo "mountpoint=$mp"
bad=0
while IFS= read -r line; do
  want=${line%%  *}; path=${line#*  }
  got=$(shasum -a 256 "$mp$path" 2>/dev/null | awk '{print $1}')
  [ "$want" = "$got" ] || { echo "DIFFERENT: $path ($got)"; bad=1; }
done < out/apfs_enc_written.sums
echo "files compared, bad=$bad"
cont=${vol%s*}
fsck_apfs -n -l "/dev/$cont" 2>&1 | tail -12; echo "fsck -l rc=${PIPESTATUS[0]}"
fsck_apfs -n -l "/dev/r$cont" 2>&1 | tail -12; echo "fsck -l raw rc=${PIPESTATUS[0]}"
diskutil unmount "$vol"
