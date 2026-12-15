#!/usr/bin/env bash
# FreeBSD kernel judge for the ZFS engine: the engine writes pools on the
# host (test zfs_judge_prepare), FreeBSD imports them, scrubs, compares every
# file with the expected manifest, writes, exports, re-imports, scrubs.
# Usage: tools/judge_zfs_fbsd.sh [WORKDIR]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(dirname "$HERE")"
DIR="$(realpath -m "${1:-/tmp/rawfs-zfs-judge-fbsd}")"
rm -rf "$DIR"; mkdir -p "$DIR"
cd "$ROOT"
P="$DIR.prep"; rm -rf "$P"; mkdir -p "$P"
ZFS_JUDGE_DIR="$P" RAWFS_SKIP_RESOURCES=1 cargo test --test all zfs_judge_prepare -- --nocapture --ignored 2>&1 | tail -3
# Single-device pools only (dense copies: the job disk is a FAT image).
: > "$DIR/pools.txt"
for pool in rfwd rfws; do
  img=$(grep "^$pool " "$P/pools.txt" | cut -d' ' -f2)
  cp --sparse=never "$P/$img" "$DIR/$img"; cp "$P/$pool.expect.manifest" "$DIR/"
  echo "$pool $img" >> "$DIR/pools.txt"
done
cp "$ROOT/fixtures/.zfs-work/manifest.py" "$DIR/"
cat > "$DIR/run.sh" <<'EOS'
cd /job
PY=$(command -v python3 || command -v python3.11 || command -v python3.12 || echo none)
echo "python: $PY"; zfs version
fails=0
while read -r pool img; do
  MD=$(mdconfig -a -t vnode -f /job/$img)
  zpool import -d /dev/$MD -R /mnt/j -f $pool || { echo "FAIL: $pool import"; fails=$((fails+1)); continue; }
  M=$(zfs get -H -o value mountpoint $pool)
  zpool scrub -w $pool; zpool status -v $pool
  zpool status $pool | grep -q "No known data errors" && echo "ok: $pool scrub clean" || { echo "FAIL: $pool scrub"; fails=$((fails+1)); }
  if [ "$PY" != none ]; then
    $PY manifest.py $M /tmp/$pool.k.manifest
    sort $pool.expect.manifest > /tmp/e.txt; sort /tmp/$pool.k.manifest > /tmp/k.txt
    if diff /tmp/e.txt /tmp/k.txt > /tmp/d.txt; then echo "ok: $pool every file as written"; else echo "FAIL: $pool content"; head -5 /tmp/d.txt; fails=$((fails+1)); fi
  fi
  echo kernel-wrote > $M/from-kernel.txt; mkdir $M/kdir; cp $M/from-kernel.txt $M/kdir/c.txt
  rm -f $M/judge-victim
  sync; zpool export $pool
  zpool import -d /dev/$MD -R /mnt/j -f $pool && zpool scrub -w $pool && zpool status $pool | grep -q "No known data errors" && echo "ok: $pool re-import + scrub after kernel writes" || { echo "FAIL: $pool second import"; fails=$((fails+1)); }
  zpool export $pool; mdconfig -d -u $MD
done < pools.txt
echo "FAILS=$fails"
EOS
echo "FBSD job: $(/home/claude/vmtools/fbsd_job.sh "$DIR" >/dev/null 2>&1; echo done)"
tail -25 "$DIR/out.txt"
grep -q "FAILS=0" "$DIR/out.txt"
