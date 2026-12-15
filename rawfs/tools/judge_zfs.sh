#!/usr/bin/env bash
# Kernel judge for the ZFS engine.
#   1. Host: the engine writes pools (test zfs_judge_prepare, writes the
#      images and an expected-content manifest into WORKDIR).
#   2. Linux VM: import each pool with the OpenZFS module, scrub -w,
#      status -v, read every file against the manifest, write with the
#      kernel, export, re-import and scrub again.
#   3. Host: zdb -bcc on the kernel-modified images and the engine reads
#      the kernel's changes back (test zfs_judge_readback).
# Usage: tools/judge_zfs.sh [WORKDIR]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(dirname "$HERE")"
DIR="$(realpath -m "${1:-/tmp/rawfs-zfs-judge}")"
JOB="${LINUX_JOB:-/home/claude/vmtools/linux_job.sh}"
rm -rf "$DIR"; mkdir -p "$DIR"
cd "$ROOT"
ZFS_JUDGE_DIR="$DIR" RAWFS_SKIP_RESOURCES=1 cargo test --test all zfs_judge_prepare -- --nocapture --ignored 2>&1 | tail -3
cat > "$DIR/guest.sh" <<EOS
D="$DIR"
EOS
cat >> "$DIR/guest.sh" <<'EOS'
set -u
fails=0; bad() { echo "FAIL: $*"; fails=$((fails+1)); }
echo "kernel $(uname -r)"
while read -r pool imgs; do
  devs=""; for i in $imgs; do devs="$devs $(losetup -f --show $D/$i)"; done
  dargs=""; for d in $devs; do dargs="$dargs -d $d"; done
  zpool import $dargs -R /mnt/j -f "$pool" || { bad "$pool: import"; continue; }
  M=$(zfs get -H -o value mountpoint $pool)
  zpool list -v "$pool"
  zpool scrub -w "$pool"; zpool status -v "$pool"
  zpool status "$pool" | grep -q "errors: No known data errors" && echo "ok: $pool scrub clean" || bad "$pool: scrub errors"
  # A scrub that had to repair something found bad parity or data.
  zpool status "$pool" | grep -q "scrub repaired 0B" && echo "ok: $pool scrub repaired nothing (parity right)" || bad "$pool: scrub repaired data (bad parity)"
  python3 $D/manifest.py $M $D/$pool.kernel.manifest
  grep -v "^$" $D/$pool.expect.manifest | sort > /tmp/e.txt; sort $D/$pool.kernel.manifest > /tmp/k.txt
  if diff /tmp/e.txt /tmp/k.txt > /tmp/d.txt; then echo "ok: $pool every file as written"; else bad "$pool: content differs"; head -5 /tmp/d.txt; fi
  echo kernel-wrote > $M/from-kernel.txt; mkdir -p $M/kdir; cp $M/from-kernel.txt $M/kdir/c.txt
  rm -rf $M/judge-victim
  sync; zpool export "$pool"
  zpool import $dargs -R /mnt/j -f "$pool" && zpool scrub -w "$pool" && zpool status "$pool" | grep -q "No known data errors" && echo "ok: $pool re-import+scrub after kernel writes" || bad "$pool: second import"
  zpool export "$pool"; for d in $devs; do losetup -d $d; done
done < $D/pools.txt
echo "FAILS=$fails"
EOS
chmod +x "$DIR/guest.sh"
cp "$ROOT/fixtures/.zfs-work/manifest.py" "$DIR/" 2>/dev/null || true
"$JOB" "$DIR/guest.sh" | tee "$DIR/linux-out.txt" | tail -40
grep -q "FAILS=0" "$DIR/linux-out.txt"
ZFS_JUDGE_DIR="$DIR" RAWFS_SKIP_RESOURCES=1 cargo test --test all zfs_judge_readback -- --nocapture --ignored 2>&1 | tail -3
