#!/usr/bin/env bash
# Runs the whole UFS test family with every judge on, durable and rerunnable.
# Exit status 0 only when every step passed and no test skipped.
#
# What it needs (all fetched or built on first use, nothing is kept in the tree):
#   - the NetBSD fsck_ffs built for Linux (tools/judge_ufs42.sh; RAWFS_NBSD_FSCK),
#   - the FreeBSD 15.1 VM image (tools/fbsd_job.sh downloads and checks it from
#     download.freebsd.org into /home/claude/fbsdvm),
#   - the NetBSD 10.2 live image (tools/nbsd_prep_live.sh -> /home/claude/nbsdvm/live.img),
#   - the Linux 6.8 judge VM (/home/claude/vm2, tools/vm2/README.md),
#   - qemu-system-x86_64 (TCG, no KVM), python3 with pexpect, xz, cargo.
# One qemu at a time: every VM step starts and ends its own VM.
#
# Steps
#   1. cargo test --test all ufs    RAWFS_REQUIRE_TOOLS=1 RAWFS_REQUIRE_FIXTURES=1
#        RAWFS_NBSD_FSCK=<fsck_ffs>: every test that has an external judge runs it
#        and none may skip (the judge-results test is the one run in step 6).
#   2. tools/judge_ufs.sh           the images of the round-trip, power-cut, stress,
#        full-volume, ACL and UFS2-attribute tests, with UFS_JUDGE_DIR: FreeBSD VM
#        (fsck_ffs -p / -n, kernel mount, read, kernel writes, fsck again), Linux
#        VM (ufs driver reads the round-trip images), NetBSD VM (big-endian
#        images FreeBSD cannot read); the results are then compared with the
#        engine's view by the test ufs_judge_results (UFS_JUDGE_RESULTS).
#   3. tools/judge_ufs_gjournal.sh, judge_ufs_nfs4.sh, judge_ufs_snap.sh (FreeBSD VM).
#   4. NetBSD VM (nbsd_judge.sh): the volume with a WAPBL log the engine wrote:
#        fsck_ffs, kernel mount ro and rw (log replay), fsck again.
#   5. rename_engines::ufs_rename_over: the Linux kernel mounts the images
#        (tools/judge_rename.sh).
#   6. cargo test --test all ufs with UFS_JUDGE_RESULTS set and --nocapture: no
#        "skipping" line may appear.
# Usage: tools/judge_ufs_all.sh [WORKDIR]   (default /tmp/ufs-judge-all)
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(dirname "$HERE")"
W="$(realpath -m "${1:-/tmp/ufs-judge-all}")"
mkdir -p "$W"
export RAWFS_SKIP_RESOURCES=1 CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-1}
export RAWFS_REQUIRE_TOOLS=1 RAWFS_REQUIRE_FIXTURES=1
N42=${UFS42_JUDGE:-/tmp/ufs42-judge}
[ -x "$N42/fsck_ffs" ] || "$HERE/judge_ufs42.sh" "$N42" || exit 1
export RAWFS_NBSD_FSCK="$N42/fsck_ffs"
[ -f /home/claude/nbsdvm/live.img ] || "$HERE/nbsd_prep_live.sh"
cd "$ROOT"
FAIL=0
step() { echo; echo "######## $*"; }
run() { "$@" || { echo "STEP FAILED: $*"; FAIL=1; }; }

step "1. ufs family with RAWFS_NBSD_FSCK=$RAWFS_NBSD_FSCK RAWFS_REQUIRE_TOOLS=1"
run cargo test --test all ufs -- --test-threads=2

step "2. FreeBSD + Linux + NetBSD(big-endian) judges, then ufs_judge_results"
run env UFS_JUDGE_WORK="$W/main" "$HERE/judge_ufs.sh"

step "3. FreeBSD kernel/fsck: gjournal, NFSv4 ACLs, snapshot"
for s in gjournal nfs4 snap; do run "$HERE/judge_ufs_$s.sh" "$W/$s"; done

step "4. NetBSD kernel/fsck: WAPBL volume written by the engine"
rm -rf "$W/wapbl"; mkdir -p "$W/wapbl"
run env UFS_JUDGE_DIR="$W/wapbl" cargo test --test all ufs_wapbl::
run "$HERE/nbsd_judge.sh" "$W/wapbl/wapbl-written.img.gz"

step "5. Linux kernel: rename_over on UFS"
rm -rf "$W/rename"; mkdir -p "$W/rename"
run env RAWFS_KEEP_DIR="$W/rename" cargo test --test all ufs_rename_over
cat > "$W/rename.sh" <<EOS
modprobe -S \$(uname -r) ufs || modprobe ufs
exec bash $HERE/judge_rename.sh $W/rename
EOS
chmod +x "$W/rename.sh"
"$HERE/linux_vm_job.sh" "$W/rename.sh" | tee "$W/rename.log"
grep -q 'kernel mount OK' "$W/rename.log" && ! grep -q 'DIFFERENT\|FAILED' "$W/rename.log" || { echo "STEP FAILED: rename judge"; FAIL=1; }

step "6. ufs family with UFS_JUDGE_RESULTS (no test may skip)"
UFS_JUDGE_RESULTS="$W/main" cargo test --test all ufs -- --test-threads=2 --nocapture > "$W/final.log" 2>&1 || { echo "STEP FAILED: final run"; FAIL=1; }
grep -E "^test result|skipping" "$W/final.log"
if grep -q "skipping" "$W/final.log"; then echo "STEP FAILED: a test skipped"; FAIL=1; fi
echo; echo "judge_ufs_all: $([ $FAIL = 0 ] && echo PASS || echo FAIL)"
exit $FAIL
