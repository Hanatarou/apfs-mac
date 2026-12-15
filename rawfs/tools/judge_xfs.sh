#!/usr/bin/env bash
# Kernel judge for images the XFS engine wrote. Run inside the Linux VM:
#   /home/claude/vmtools/linux_job.sh tools/judge_xfs.sh
# after preparing the images on the host:
#   RAWFS_XFS_JUDGE=prepare cargo test --test all xfs_judge_prepare
#
# For every fixtures/xfs-judge/*.img: mount (the kernel replays the log of
# the -cut images and must discard the torn record of the -torn ones), list
# and read everything and compare with the .manifest, unmount, xfs_repair -n.
# On the clean images the kernel then writes more and its view is saved as
# NAME.after.manifest for tests/all/xfs_judge.rs (xfs_judge_readback).
# The VM starts scripts with sh: run under bash.
[ -n "${BASH_VERSION:-}" ] || exec bash "$0" "$@"
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
J="$ROOT/fixtures/xfs-judge"
MNT=/tmp/xfs-judge-mnt
mkdir -p "$MNT"
export TEST_DIR=/tmp TEST_DEV=/dev/null QA_CHECK_FS=1

manifest() {
    python3 - "$1" <<'EOF'
import os, sys, stat, hashlib
root = sys.argv[1]
def line(p):
    st = os.lstat(p)
    rel = "/" + os.path.relpath(p, root) if p != root else "/"
    m = st.st_mode
    size = str(st.st_size)
    if stat.S_ISLNK(m):
        t, what = "l", os.readlink(p)
    elif stat.S_ISDIR(m):
        t, what, size = "d", "", "-"
    elif stat.S_ISREG(m):
        h = hashlib.sha256()
        with open(p, "rb") as f:
            while True:
                b = f.read(1 << 20)
                if not b:
                    break
                h.update(b)
        t, what = "f", h.hexdigest()
    else:
        t, what = "o", ""
    xs = []
    try:
        for n in sorted(os.listxattr(p, follow_symlinks=False)):
            xs.append(n + "=" + os.getxattr(p, n, follow_symlinks=False).hex())
    except OSError:
        pass
    print("\t".join([rel, t, oct(stat.S_IMODE(m)), str(st.st_uid), str(st.st_gid),
                     str(st.st_nlink), size, what, ",".join(xs)]))
for dp, dns, fns in os.walk(root):
    dns.sort(); fns.sort()
    line(dp)
    for n in fns + [d for d in dns if os.path.islink(os.path.join(dp, d))]:
        line(os.path.join(dp, n))
EOF
}

compare() {
    python3 - "$1" "$2" <<'EOF'
import sys
def load(p):
    out = {}
    for l in open(p, encoding="utf-8", errors="surrogateescape"):
        f = l.rstrip("\n").split("\t")
        f += [""] * (9 - len(f))
        if f[1] == "d":
            f[6] = "-"
        out[f[0]] = "\t".join(f)
    return out
want, got = load(sys.argv[1]), load(sys.argv[2])
bad = [k for k in want if got.get(k) != want[k]] + [k for k in got if k not in want]
for k in bad[:20]:
    print("  DIFF", k, "\n    want", want.get(k), "\n    got ", got.get(k))
print(f"  compare: {len(want)} entries, {len(bad)} differences")
sys.exit(1 if bad else 0)
EOF
}

kernel_writes() {
    local m=$1
    mkdir "$m/kernel-added"
    head -c 3000000 /dev/urandom > "$m/kernel-added/random.bin"
    echo "kernel text" > "$m/kernel-added/text"
    for i in $(seq 1 300); do echo "$i" > "$m/kernel-added/k$i"; done
    python3 -c "import os; os.setxattr('$m/kernel-added/text', 'user.kernel', b'set by linux')"
    mv "$m/sizes/len-4096" "$m/kernel-added/moved-4096"
    rm "$m/sizes/len-65536"
    rm -r "$m/dirs/block"
    for i in $(seq 1 200); do echo "n$i" > "$m/dirs/node/kernel-$i"; done
    echo "appended" >> "$m/hard1"
    ln -s "kernel-target" "$m/kernel-added/klink"
    chmod 0700 "$m/kernel-added/text"
    chown 42:43 "$m/kernel-added/k1"
    cp --reflink=auto "$m/frag/filler.bin" "$m/kernel-added/filler-copy" 2>/dev/null || true
    sync
}

pass=0
fail=0
for img in "$J"/*.img; do
    [ -e "$img" ] || { echo "no images in $J"; exit 1; }
    name=$(basename "$img" .img)
    echo "=== $name"
    case "$name" in
        *-cut|*-torn) xfs_logprint -t "$img" 2>&1 | grep -E "LOG REC|Oper|BUF|TRANS|UNMOUNT|head|tail" | head -12 ;;
    esac
    dmesg -C 2>/dev/null
    if ! mount -o loop "$img" "$MNT"; then
        echo "  MOUNT FAILED"; dmesg | tail -20; fail=$((fail + 1)); continue
    fi
    dmesg | grep -iE "xfs|recover" | sed 's/^/  dmesg: /' | tail -8
    ok=1
    manifest "$MNT" > "/tmp/$name.live"
    compare "$J/$name.manifest" "/tmp/$name.live" || ok=0
    case "$name" in
        *-cut|*-torn) ;;
        *)
            kernel_writes "$MNT"
            manifest "$MNT" > "$J/$name.after.manifest"
            ;;
    esac
    umount "$MNT" || { echo "  UMOUNT FAILED"; ok=0; }
    if dmesg | grep -qiE "corrupt|metadata i/o error|crc|ahead of|shutdown"; then
        echo "  KERNEL COMPLAINED:"; dmesg | grep -iE "corrupt|error|crc|ahead|shutdown" | head -10; ok=0
    fi
    if out=$(xfs_repair -n "$img" 2>&1); then
        echo "  xfs_repair -n: clean"
    else
        echo "  xfs_repair -n: FAILED"; echo "$out" | grep -vE "^\s+- |^Phase" | head -20; ok=0
    fi
    if [ $ok = 1 ]; then pass=$((pass + 1)); echo "  PASS"; else fail=$((fail + 1)); echo "  FAIL"; fi
done
echo "=== judge_xfs: $pass passed, $fail failed"
