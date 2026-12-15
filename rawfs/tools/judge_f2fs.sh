#!/usr/bin/env bash
# Kernel judge for the F2FS engine.
#
#   1. On the host, the engine writes images (tests f2fs_judge_prepare):
#      the fixture tree on several feature sets, a churned volume, and an
#      overwrite cut after every write.
#   2. In the Linux VM (/home/claude/vmtools/linux_job.sh, or LINUX_JOB=...)
#      each image is checked by fsck.f2fs, mounted, compared with the tree
#      (content, xattrs, owner, mode, links, immutable flag), changed by the
#      kernel (copy of the tree into /kcopy, rm -r /deep0, a new file),
#      unmounted and checked by fsck.f2fs again. Cut images must hold the
#      old or the new /big.
#   3. On the host, the engine reads the kernel's changes back
#      (f2fs_judge_readback).
#
# Usage: tools/judge_f2fs.sh [WORKDIR]   (default /tmp/rawfs-f2fs-judge)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
DIR="$(realpath -m "${1:-/tmp/rawfs-f2fs-judge}")"
JOB="${LINUX_JOB:-/home/claude/vmtools/linux_job.sh}"
rm -rf "$DIR"; mkdir -p "$DIR"

cd "$ROOT"
F2FS_JUDGE_DIR="$DIR" RAWFS_SKIP_RESOURCES=1 cargo test --test all f2fs_judge_prepare -- --nocapture 2>&1 | grep -v "Free segments" | tail -5

cat > "$DIR/guest.sh" <<EOF
#!/bin/bash
D="$DIR"
EOF
cat >> "$DIR/guest.sh" <<'EOF'
set -u
M=/tmp/f2fs-judge-mnt
mkdir -p "$M"
fails=0
bad() { echo "FAIL: $*"; fails=$((fails+1)); }
fsck_ok() {
    out=$(fsck.f2fs -f --dry-run "$1" 2>&1)
    if echo "$out" | grep -q "\[Fail\]\|\[ASSERT\]\|\[FIX\]"; then
        bad "fsck $2: $(echo "$out" | grep "\[Fail\]\|\[ASSERT\]\|\[FIX\]" | head -5)"
    else
        echo "ok: fsck.f2fs $2"
    fi
}
echo "kernel $(uname -r)"
for name in judge-rich judge-plain judge-comp judge-churn; do
    img="$D/$name.img"
    fsck_ok "$img" "$name (engine-written)"
    if ! mount -o loop "$img" "$M"; then bad "$name: mount"; dmesg | tail -5; continue; fi
    echo "ok: $name mounted"
    if diff -r --no-dereference -x lost+found -x extra "$D/tree" "$M" > /tmp/judge-diff 2>&1; then
        echo "ok: $name: every file of the tree reads back from the kernel"
    else
        # Only differences inside /extra and the churn files are expected.
        if grep -v "^Only in $M: c[0-9]*$\|^Only in $M: extra$" /tmp/judge-diff | grep -q .; then
            bad "$name: diff: $(head -5 /tmp/judge-diff)"
        else
            echo "ok: $name: every file of the tree reads back from the kernel"
        fi
    fi
    python3 - "$M" "$name" <<'PY' || bad "$name: metadata"
import os, stat, sys
m, name = sys.argv[1], sys.argv[2]
def pattern(n, seed):
    return bytes(((i % 251) ^ seed ^ ((i // 4096) & 0xFF)) & 0xFF for i in range(n))
assert os.getxattr(f"{m}/small", "user.small") == b"value"
assert os.getxattr(f"{m}/small", "user.big") == pattern(3000, 1)
assert os.getxattr(f"{m}/medium", "trusted.t") == b"trusted"
st = os.stat(f"{m}/inline-max")
assert (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid) == (0o640, 1234, 5678), st
a, b = os.stat(f"{m}/medium"), os.stat(f"{m}/extra/medium-hard")
assert a.st_ino == b.st_ino and a.st_nlink == 2, (a, b)
assert open(f"{m}/extra/immutable", "rb").read() == b"imm"
try:
    open(f"{m}/extra/immutable", "ab").write(b"x")
    raise SystemExit("immutable file was writable")
except PermissionError:
    pass
print(f"ok: {name}: xattrs, owner, mode, hard link and immutable flag as written")
PY
    # The kernel changes the volume.
    cp -a "$D/tree" "$M/kcopy" || bad "$name: kernel copy"
    rm -rf "$M/deep0" || bad "$name: kernel rm"
    echo "written by linux" > "$M/kernel-note"
    mv "$M/medium" "$M/extra/moved" && mv "$M/extra/moved" "$M/medium" || bad "$name: kernel mv"
    sync
    umount "$M" || bad "$name: umount"
    fsck_ok "$img" "$name (after kernel writes)"
done
for img in "$D"/cut-*.img; do
    n=$(basename "$img" .img)
    fsck_ok "$img" "$n"
    if ! mount -o loop "$img" "$M"; then bad "$n: mount"; continue; fi
    if cmp -s "$M/big" "$D/cut-old"; then state=old
    elif cmp -s "$M/big" "$D/cut-new"; then state=new
    else state=mixed; bad "$n: /big is neither old nor new"; fi
    echo "x" > "$M/after"
    umount "$M"
    fsck_ok "$img" "$n (after a kernel write)"
    echo "ok: $n mounts, /big is $state"
done
echo "JUDGE FAILURES: $fails"
EOF
"$JOB" "$DIR/guest.sh" | tee "$DIR/vm.log" | grep -a "ok:\|FAIL\|JUDGE\|kernel \|GUEST"

F2FS_JUDGE_DIR="$DIR" RAWFS_SKIP_RESOURCES=1 cargo test --test all f2fs_judge_readback -- --nocapture 2>&1 | grep -a "reads the kernel\|test result\|panicked\|FAIL"
