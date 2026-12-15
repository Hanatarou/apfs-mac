#!/usr/bin/env bash
# FreeBSD judge for UFS volumes with snapshots: the engine writes the "snap"
# fixture (test a_volume_with_a_snapshot_is_writable, image kept via
# UFS_JUDGE_DIR); the FreeBSD VM runs fsck_ffs -n on it (snapshot blocks and
# the fs_snapinum list must pass), mounts it, reads the snapshot and the files
# written, then unmounts and checks again.
# Usage: tools/judge_ufs_snap.sh [WORKDIR]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(dirname "$HERE")"
DIR="$(realpath -m "${1:-/tmp/rawfs-ufs-snap-judge}")"
rm -rf "$DIR"; mkdir -p "$DIR"
cd "$ROOT"
UFS_JUDGE_DIR="$DIR" RAWFS_SKIP_RESOURCES=1 RAWFS_REQUIRE_FIXTURES=1 \
  cargo test --test all a_volume_with_a_snapshot_is_writable -- --nocapture 2>&1 | tail -3
cat > "$DIR/run.sh" <<'EOS'
cd /job
mkdir -p /job/res /mnt/s
exec > /job/res/log.txt 2>&1
set -x
md=$(mdconfig -a -t swap -s 64m)
gunzip -c /job/snap-written.img.gz | dd of=/dev/$md bs=1m
fsck_ffs -n /dev/$md; echo FSCK1=$?
mount /dev/$md /mnt/s
ls -l /mnt/s /mnt/s/.snap
cat /mnt/s/later2 | wc -c
echo kernel > /mnt/s/from-kernel
umount /mnt/s
fsck_ffs -n /dev/$md; echo FSCK2=$?
set +x
echo ALL-DONE
EOS
FBSD_TIMEOUT=900 "$HERE/fbsd_job.sh" "$DIR"
tail -40 "$DIR/res/log.txt"
grep -q "FSCK1=0" "$DIR/res/log.txt" && grep -q "FSCK2=0" "$DIR/res/log.txt"
