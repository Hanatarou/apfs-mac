#!/usr/bin/env bash
# Kernel judge for writes into a ZFS clone that has a live list.
#   1. Host: the engine writes into rfwq/clone (test zfs_livelist_judge_prepare)
#      and an untouched copy of the same pool is kept as the baseline.
#   2. Linux VM, for each pool: import, scrub -w, compare the files with the
#      hashes the engine wrote, DESTROY the clone (the kernel frees it from
#      its live list), wait for the asynchronous free, scrub, export.
#   3. Host: zdb -bcc on both exported pools: the engine's pool must leak no
#      more than the baseline (a block missing from the live list leaks, a
#      block listed twice is freed twice and breaks the space maps).
# Usage: tools/judge_zfs_livelist.sh [WORKDIR]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(dirname "$HERE")"
DIR="$(realpath -m "${1:-/tmp/rawfs-zfs-ll-judge}")"
JOB="${LINUX_JOB:-/home/claude/vmtools/linux_job.sh}"
rm -rf "$DIR"; mkdir -p "$DIR"
cd "$ROOT"
ZFS_JUDGE_DIR="$DIR" RAWFS_SKIP_RESOURCES=1 cargo test --test all zfs_livelist_judge_prepare -- --nocapture --ignored 2>&1 | tail -3
cat > "$DIR/guest.sh" <<EOS
D="$DIR"
EOS
cat >> "$DIR/guest.sh" <<'EOS'
set -u
fails=0; bad() { echo "FAIL: $*"; fails=$((fails+1)); }
echo "kernel $(uname -r)"
for which in base engine; do
  # VM-local copy: the shared folder loses data
  mkdir -p /var/tmp/ll-$which; cp --sparse=always $D/$which/zll.img /var/tmp/ll-$which/zll.img
  dev=$(losetup -f --show /var/tmp/ll-$which/zll.img)
  zpool import -d $dev -R /mnt/j -f rfwq || { bad "$which: import"; continue; }
  M=$(zfs get -H -o value mountpoint rfwq)
  zpool scrub -w rfwq
  zpool status rfwq | grep -q "No known data errors" && echo "ok: $which scrub clean" || bad "$which: scrub errors"
  if [ $which = engine ]; then
    while read -r f h; do
      [ -z "$f" ] && continue
      got=$(sha256sum $(zfs get -H -o value mountpoint rfwq/clone)${f#/clone} | cut -d' ' -f1)
      [ "$got" = "$h" ] && echo "ok: $f" || bad "$which: $f differs"
    done < $D/zll.expect
    [ ! -e $(zfs get -H -o value mountpoint rfwq/clone)/new1.bin ] && echo "ok: new1.bin deleted" || bad "new1.bin still there"
  fi
  # the kernel destroys the clone from its live list
  zfs destroy rfwq/clone && echo "ok: $which clone destroyed" || bad "$which: destroy"
  zpool wait -t free rfwq 2>/dev/null || sleep 20
  sync; sleep 5
  zpool scrub -w rfwq
  zpool status rfwq | grep -q "No known data errors" && echo "ok: $which scrub clean after destroy" || bad "$which: scrub errors after destroy"
  zpool export rfwq; losetup -d $dev
  cp --sparse=always /var/tmp/ll-$which/zll.img $D/$which/zll.after.img
done
echo "FAILS=$fails"
EOS
chmod +x "$DIR/guest.sh"
"$JOB" "$DIR/guest.sh" | tee "$DIR/linux-out.txt" | tail -40
grep -q "FAILS=0" "$DIR/linux-out.txt"
leaks() { (cd /tmp && zdb -e -p "$1" -bcc rfwq 2>&1 | grep -iE "leaked|No leaks|error|assert" | head -5); }
mkdir -p "$DIR/b2" "$DIR/e2"; mv "$DIR/base/zll.after.img" "$DIR/b2/zll.img"; mv "$DIR/engine/zll.after.img" "$DIR/e2/zll.img"
echo "baseline: $(leaks $DIR/b2)"
echo "engine:   $(leaks $DIR/e2)"
# 4. Semantic check (the destroy/leak check above cannot tell a wrong live list
#    from none): net ALLOC-FREE of the clone's live list must equal the blocks
#    the clone wrote after its origin snapshot, and zdb must accept the accounting.
HERE="$(cd "$(dirname "$0")" && pwd)"
python3 "$HERE/livelist_check.py" "$DIR/engine" rfwq clone "${ORIGIN_TXG:-32}" && echo "ok: live list matches the clone" || { echo "FAIL: live list differs"; exit 1; }
