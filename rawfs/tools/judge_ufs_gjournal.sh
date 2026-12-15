#!/usr/bin/env bash
# FreeBSD judge for UFS on gjournal: the engine writes a clean gjournal
# volume (test a_gjournal_volume_with_an_empty_journal_is_read_and_written,
# kept via UFS_JUDGE_DIR); the FreeBSD VM restores the image onto a swap
# md, lets gjournal attach (it must find the journal clean), runs
# fsck_ffs -n, mounts and reads every file written, writes through the
# kernel, unmounts and runs fsck_ffs again.
# Usage: tools/judge_ufs_gjournal.sh [WORKDIR]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(dirname "$HERE")"
DIR="$(realpath -m "${1:-/tmp/rawfs-ufs-gj-judge}")"
rm -rf "$DIR"; mkdir -p "$DIR"
cd "$ROOT"
UFS_JUDGE_DIR="$DIR" RAWFS_SKIP_RESOURCES=1 cargo test --test all a_gjournal_volume_with_an_empty -- --nocapture 2>&1 | tail -3
cat > "$DIR/run.sh" <<'EOS'
cd /job
mkdir -p /job/res /mnt/g
exec > /job/res/log.txt 2>&1
set -x
kldload geom_journal
md=$(mdconfig -a -t swap -s 512m)
gunzip -c /job/gjc-written.img.gz | dd of=/dev/$md bs=1m
sleep 2
gjournal load /dev/$md; ls /dev/$md*
fsck_ffs -n /dev/$md.journal; echo FSCK1=$?
mount /dev/$md.journal /mnt/g
ls -l /mnt/g /mnt/g/d1 /mnt/g/d3
(cd /mnt/g && sha256 d1/new.bin d3/moved.txt) 
test -f /mnt/g/d1/f5 && echo "F5-STILL-THERE"
echo kernel-wrote > /mnt/g/from-kernel.txt
umount /mnt/g
sleep 8
fsck_ffs -n /dev/$md.journal; echo FSCK2=$?
set +x
echo ALL-DONE
EOS
cp "$DIR/gjc-written.img.gz" "$DIR/gjc-written.img.gz.keep" 2>/dev/null || true
FBSD_TIMEOUT=900 "$HERE/fbsd_job.sh" "$DIR"
cat "$DIR/res/log.txt" | tail -40
grep -q "FSCK1=0" "$DIR/res/log.txt" && grep -q "FSCK2=0" "$DIR/res/log.txt" && ! grep -q F5-STILL "$DIR/res/log.txt"
