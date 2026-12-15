#!/usr/bin/env bash
# Kernel judge for ZFS writes made by the engine while a member was absent.
#   1. Host: the engine writes into raidz1/raidz2/raidz3 and mirror pools with
#      one member left out (test zfs_degraded_judge_prepare; zdb already
#      accepted them there).
#   2. Linux VM, per pool: import with only the present members (DEGRADED),
#      scrub, compare every file with the hashes the engine wrote; then
#      export, import again with the stale member too, scrub (the kernel
#      resilvers it) and compare again.
# Usage: tools/judge_zfs_degraded.sh [WORKDIR]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(dirname "$HERE")"
DIR="$(realpath -m "${1:-/tmp/rawfs-zfs-deg-judge}")"
JOB="${LINUX_JOB:-/home/claude/vmtools/linux_job.sh}"
rm -rf "$DIR"; mkdir -p "$DIR"
cd "$ROOT"
ZFS_JUDGE_DIR="$DIR" RAWFS_SKIP_RESOURCES=1 cargo test --test all zfs_degraded_judge_prepare -- --nocapture --ignored 2>&1 | tail -3
cat > "$DIR/guest.sh" <<EOS
D="$DIR"
EOS
cat >> "$DIR/guest.sh" <<'EOS'
set -u
fails=0; bad() { echo "FAIL: $*"; fails=$((fails+1)); }
echo "kernel $(uname -r)"
check() { # pool tag
  M=$(zfs get -H -o value mountpoint $1)
  while read -r f h; do
    [ -z "$f" ] && continue
    got=$(sha256sum "$M$f" 2>/dev/null | cut -d' ' -f1)
    [ "$got" = "$h" ] || bad "$2: $f differs"
  done < $D/$2/expect
  [ ! -e "$M/deg1.bin" ] || bad "$2: deg1.bin should be deleted"
}
while read -r tag pool; do
  rm -rf /var/tmp/dg-$tag; mkdir -p /var/tmp/dg-$tag
  devs=""; stale=""
  for f in $D/$tag/*; do
    b=$(basename $f); [ "$b" = expect ] && continue
    cp --sparse=always $f /var/tmp/dg-$tag/$b
    case $b in stale-*) stale="$stale /var/tmp/dg-$tag/$b";; *) devs="$devs $(losetup -f --show /var/tmp/dg-$tag/$b)";; esac
  done
  args=""; for d in $devs; do args="$args -d $d"; done
  zpool import $args -R /mnt/j -f $pool || { bad "$tag: degraded import"; continue; }
  zpool status $pool | grep -q DEGRADED && echo "ok: $tag imported DEGRADED" || bad "$tag: not degraded"
  zpool scrub -w $pool
  zpool status $pool | grep -q "No known data errors" && echo "ok: $tag degraded scrub clean" || bad "$tag: scrub errors (degraded)"
  check $pool $tag; echo "checked $tag degraded"
  # the kernel itself writes while degraded, then everything comes back
  M=$(zfs get -H -o value mountpoint $pool); echo kernel > "$M/from-kernel.txt"; sync
  zpool export $pool
  for s in $stale; do devs="$devs $(losetup -f --show $s)"; done
  args=""; for d in $devs; do args="$args -d $d"; done
  zpool import $args -R /mnt/j -f $pool || { bad "$tag: full import"; continue; }
  zpool scrub -w $pool
  zpool status $pool | grep -q "errors: No known data errors" && echo "ok: $tag full scrub clean" || { bad "$tag: scrub errors (full)"; zpool status $pool | head -20; }
  check $pool $tag
  [ "$(cat $(zfs get -H -o value mountpoint $pool)/from-kernel.txt)" = kernel ] || bad "$tag: kernel file"
  zpool export $pool
  for d in $devs; do losetup -d $d; done
done < $D/pools.txt
echo "FAILS=$fails"
EOS
"$JOB" "$DIR/guest.sh" | tee "$DIR/linux-out.txt" | tail -40
grep -q "FAILS=0" "$DIR/linux-out.txt"
