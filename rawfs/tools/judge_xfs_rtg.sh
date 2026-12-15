#!/usr/bin/env bash
# Kernel judge for XFS writes into realtime groups (metadir, no rmap/reflink in
# the groups). Needs a VM with Linux >= 6.13 and CONFIG_XFS_RT (Ubuntu
# mainline 6.19, /home/claude/vm2) and xfsprogs >= 6.14.
#   1. Host: the engine rewrites/creates/deletes files in the realtime groups
#      (test xfs_rtg_judge_prepare).
#   2. VM: the kernel mounts the result (log recovery, bitmap/summary checks),
#      every file must hash as the engine wrote it, the kernel writes more
#      (allocating in the groups the engine left), unmounts, xfs_repair -n.
# Usage: tools/judge_xfs_rtg.sh [WORKDIR]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(dirname "$HERE")"
DIR="$(realpath -m "${1:-/tmp/rawfs-xfs-rtg-judge}")"
JOB="${LINUX_JOB:-/home/claude/vm2/linux_job.sh}"
rm -rf "$DIR"; mkdir -p "$DIR"
cd "$ROOT"
XFS_JUDGE_DIR="$DIR" RAWFS_SKIP_RESOURCES=1 cargo test --test all xfs_rtg_judge_prepare -- --nocapture --ignored 2>&1 | tail -3
cat > "$DIR/guest.sh" <<EOS
D="$DIR"
EOS
cat >> "$DIR/guest.sh" <<'EOS'
set -u
export PATH=/home/claude/xfsb/inst/sbin:$PATH
fails=0; bad() { echo "FAIL: $*"; fails=$((fails+1)); }
echo "kernel $(uname -r)"
mkdir -p /mnt/jt /mnt/jx; mount -t tmpfs -o size=800M tmpfs /mnt/jt
cp --sparse=always $D/d.img /mnt/jt/d.img; cp --sparse=always $D/r.img /mnt/jt/r.img
LD=$(losetup -f --show /mnt/jt/d.img); LR=$(losetup -f --show /mnt/jt/r.img)
mount -o rtdev=$LR $LD /mnt/jx || { bad "mount"; echo "FAILS=$fails"; exit 1; }
while read -r h f; do
  [ -z "$f" ] && continue
  got=$(sha256sum "/mnt/jx$f" 2>/dev/null | cut -d' ' -f1)
  [ "$got" = "$h" ] || bad "$f differs"
done < $D/expect
echo "checked $(wc -l < $D/expect) files"
# the kernel allocates in the groups too, then everything is read back
head -c 12000000 /dev/urandom > /mnt/jx/rt/kernel-wrote.bin; k=$(sha256sum /mnt/jx/rt/kernel-wrote.bin | cut -d' ' -f1)
rm /mnt/jx/rt/again.bin; sync
[ "$(sha256sum /mnt/jx/rt/kernel-wrote.bin | cut -d' ' -f1)" = "$k" ] || bad "kernel file"
umount /mnt/jx
xfs_repair -n -r $LR $LD > /mnt/jt/repair.txt 2>&1 && echo "ok: xfs_repair clean after the kernel wrote" || { bad "xfs_repair"; tail -15 /mnt/jt/repair.txt; }
mount -o rtdev=$LR $LD /mnt/jx && [ "$(sha256sum /mnt/jx/rt/kernel-wrote.bin | cut -d' ' -f1)" = "$k" ] && echo "ok: remount" || bad "remount"
umount /mnt/jx; losetup -d $LD $LR; umount /mnt/jt
echo "FAILS=$fails"
EOS
"$JOB" "$DIR/guest.sh" | tee "$DIR/linux-out.txt" | tail -30
grep -q "FAILS=0" "$DIR/linux-out.txt"
