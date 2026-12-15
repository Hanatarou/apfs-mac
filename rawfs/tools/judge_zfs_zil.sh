#!/usr/bin/env bash
# Kernel judge for the ZFS intent log replay.
#   1. Host: the engine replays the log of a pool that was cut off with a
#      pending log (test zfs_zil_judge_prepare) and writes the image.
#   2. Linux VM: import the pool with the OpenZFS module (no log is left to
#      replay: the kernel must find the same tree), scrub -w, compare the tree
#      with the manifest the kernel made from its own replay, export.
# Usage: tools/judge_zfs_zil.sh [WORKDIR]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(dirname "$HERE")"
DIR="$(realpath -m "${1:-/tmp/rawfs-zfs-zil-judge}")"
JOB="${LINUX_JOB:-/home/claude/vmtools/linux_job.sh}"
rm -rf "$DIR"; mkdir -p "$DIR"
cd "$ROOT"
ZFS_JUDGE_DIR="$DIR" RAWFS_SKIP_RESOURCES=1 cargo test --test all zfs_zil_judge_prepare -- --nocapture --ignored 2>&1 | tail -3
cat > "$DIR/guest.sh" <<EOS
D="$DIR"
EOS
cat >> "$DIR/guest.sh" <<'EOS'
set -u
fails=0; bad() { echo "FAIL: $*"; fails=$((fails+1)); }
echo "kernel $(uname -r)"
dev=$(losetup -f --show $D/zlp.img)
zpool import -d $dev -R /mnt/j -f zlp || bad "import"
M=$(zfs get -H -o value mountpoint zlp)
zpool scrub -w zlp; zpool status -v zlp
zpool status zlp | grep -q "No known data errors" && echo "ok: scrub clean" || bad "scrub errors"
python3 $D/manifest.py $M $D/zlp.kernel.manifest
grep -v "^$" $D/zlp.expect.manifest | sort > /tmp/e.txt; sort $D/zlp.kernel.manifest | grep -v ^61667465722d7265706c6179 > /tmp/k.txt
if diff /tmp/e.txt /tmp/k.txt > /tmp/d.txt; then echo "ok: tree equals the kernel's own replay"; else bad "tree differs"; head -5 /tmp/d.txt; fi
[ -d $M/after-replay ] && echo "ok: change after the replay present" || bad "after-replay missing"
zpool export zlp; losetup -d $dev
echo "FAILS=$fails"
EOS
chmod +x "$DIR/guest.sh"
cp "$ROOT/fixtures/.zfs-work/manifest.py" "$DIR/"
"$JOB" "$DIR/guest.sh" | tee "$DIR/linux-out.txt" | tail -30
grep -q "FAILS=0" "$DIR/linux-out.txt"
cd /tmp && zdb -e -p "$DIR" -bcc zlp 2>&1 | grep -E "No leaks|leak|error" | head -3
