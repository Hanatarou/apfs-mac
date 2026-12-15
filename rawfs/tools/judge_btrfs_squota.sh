#!/bin/bash
# Kernel judge for simple quotas: our writer changes a squota volume, the
# Linux kernel mounts it, reads, writes, deletes and creates a snapshot, and
# btrfs check --qgroup-report (btrfs-progs >= 6.7) recounts it. Needs root,
# loop devices and a kernel that mounts btrfs.
set -e
cd "$(dirname "$0")/.."
export RAWFS_BTRFS_NEW=${RAWFS_BTRFS_NEW:-$(dirname $(command -v btrfs))}
export PATH=$RAWFS_BTRFS_NEW:$PATH
IMG=/tmp/sq-judge-$$.img; MNT=/tmp/sq-mnt-$$; FAILS=0
export RAWFS_JUDGE_IMG=$IMG
RAWFS_SKIP_RESOURCES=1 cargo test --test all squota_judge_prepare -- --ignored >/dev/null 2>&1 || { echo "prepare failed"; exit 1; }
rep() { btrfs check --check-data-csum --qgroup-report "$IMG" 2>&1 | awk '/^our:/{o=$3}/^disk:/{ if(o!=$3){print "MISMATCH"; exit} }'; }
r=$(rep); [ -z "$r" ] && echo "ok: before the kernel" || { echo "FAIL before: $r"; FAILS=$((FAILS+1)); }
mkdir -p $MNT; mount -o loop "$IMG" $MNT
btrfs qgroup show --raw $MNT | sed 's/^/  /'
[ "$(cat $MNT/sv/x.bin | wc -c)" = 250000 ] || { echo "FAIL read"; FAILS=$((FAILS+1)); }
head -c 700000 /dev/urandom > $MNT/k.bin; head -c 90000 /dev/urandom > $MNT/sv/k2.bin
rm $MNT/a.bin $MNT/d/f7
btrfs subvolume snapshot $MNT/sv $MNT/snap >/dev/null
head -c 5000 /dev/urandom > $MNT/snap/new
rm $MNT/sv/x.bin
btrfs subvolume delete $MNT/snap >/dev/null
sync; btrfs filesystem sync $MNT >/dev/null
dmesg | tail -20 | grep -i "squota\|qgroup" && { echo "FAIL: kernel complained"; FAILS=$((FAILS+1)); } || true
umount $MNT
sleep 2
r=$(rep); [ -z "$r" ] && echo "ok: after the kernel" || { echo "FAIL after: $r"; FAILS=$((FAILS+1)); }
rm -rf "$IMG" $MNT
echo "FAILS=$FAILS"; exit $FAILS
