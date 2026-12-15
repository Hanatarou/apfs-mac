#!/bin/bash
# Kernel judge for zoned btrfs (zones emulated on a regular file): our writer
# changes the volume (several zones), the Linux kernel mounts it in zoned mode,
# checks what it finds, reads, writes more, deletes, and `btrfs check`
# recounts. Needs root, loop devices and a kernel that mounts btrfs.
set -e
cd "$(dirname "$0")/.."
export RAWFS_BTRFS_NEW=${RAWFS_BTRFS_NEW:-$(dirname $(command -v btrfs))}
export PATH=$RAWFS_BTRFS_NEW:$PATH
IMG=/tmp/zn-judge-$$.img; MNT=/tmp/zn-mnt-$$; FAILS=0
export RAWFS_JUDGE_IMG=$IMG
RAWFS_SKIP_RESOURCES=1 cargo test --test all zoned_judge_prepare -- --ignored >/dev/null 2>&1 || { echo "prepare failed"; exit 1; }
[ -s "$IMG" ] || { echo "no image"; exit 1; }
chk() { btrfs check --check-data-csum "$IMG" >/tmp/zn-chk-$$.txt 2>&1 && echo "ok: $1" || { echo "FAIL $1"; tail -5 /tmp/zn-chk-$$.txt; FAILS=$((FAILS+1)); }; }
chk "before the kernel"
N0=$(btrfs inspect-internal dump-tree -t chunk "$IMG" | grep -c "CHUNK_ITEM")
mkdir -p $MNT; dmesg -C 2>/dev/null || true
mount -o loop "$IMG" $MNT || { echo "FAIL: kernel did not mount"; dmesg | tail -5; exit 1; }
dmesg | grep -i "zoned\|zone" | head -3 | sed 's/^/  dmesg: /'
[ "$(wc -c < $MNT/sv/x.bin)" = 250000 ] || { echo "FAIL read"; FAILS=$((FAILS+1)); }
[ "$(wc -c < $MNT/big3.bin)" = $((70<<20)) ] || { echo "FAIL big read"; FAILS=$((FAILS+1)); }
head -c 4000000 /dev/urandom > $MNT/k.bin; rm $MNT/a.bin $MNT/d/f7; head -c 90000 /dev/urandom > $MNT/sv/k2.bin
sync; btrfs filesystem sync $MNT >/dev/null
dmesg | grep -iE "warn|error|corrupt|zone.*(fail|unusable overflow)" && { echo "FAIL: kernel complained"; FAILS=$((FAILS+1)); } || true
umount $MNT; sleep 1
# A chunk made by the kernel itself on emulated zones is not zone aligned and
# btrfs-progs refuses it (kernel/progs quirk, also on volumes the kernel alone
# made), so the recount only runs when the kernel added none.
N1=$(btrfs inspect-internal dump-tree -t chunk "$IMG" 2>/dev/null | grep -c "CHUNK_ITEM" || true)
if [ "$N0" = "$N1" ]; then chk "after the kernel"; else echo "note: kernel added a chunk; recount skipped"; fi
rm -rf "$IMG" $MNT /tmp/zn-chk-$$.txt
echo "FAILS=$FAILS"; exit $FAILS
