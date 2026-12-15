#!/usr/bin/env bash
# Kernel judge for dirty XFS volumes recovered by the engine. Run in the VM:
#   /home/claude/vmtools/vmq.sh tools/judge_xfs_recover.sh
# after preparing the images on the host:
#   RAWFS_XFS_RECOVER_JUDGE=prepare cargo test --test all xfs_recover_judge_prepare
#
# fixtures/xfs-recover-judge/NAME-rec.img: the kernel-made dirty image after
# the engine's recovery (clean log); NAME-cutK.img: the engine's recovery
# cut after K device writes (the log is still dirty, the kernel replays it).
# Each is mounted by the kernel, listed and read in full and compared with
# fixtures/xfs-dirty-NAME.manifest (what the kernel itself made of the
# original dirty image), then the kernel writes more, unmounts, and
# xfs_repair -n must be clean.
[ -n "${BASH_VERSION:-}" ] || exec bash "$0" "$@"
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
J="$ROOT/fixtures/xfs-recover-judge"
MNT=/tmp/xfs-rjudge-mnt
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


pass=0
fail=0
for img in "$J"/*.img; do
    [ -e "$img" ] || { echo "no images in $J"; exit 1; }
    name=$(basename "$img" .img)
    base=${name%-rec}
    base=${base%-cut*}
    echo "=== $name"
    dmesg -C 2>/dev/null
    if ! mount -o loop "$img" "$MNT"; then
        echo "  MOUNT FAILED"; dmesg | tail -20; fail=$((fail + 1)); continue
    fi
    dmesg | grep -iE "xfs|recover" | sed 's/^/  dmesg: /' | tail -4
    ok=1
    manifest "$MNT" > "/tmp/$name.live"
    compare "$ROOT/fixtures/xfs-dirty-$base.manifest" "/tmp/$name.live" || ok=0
    mkdir "$MNT/kernel-after"
    for i in $(seq 1 100); do echo "$i" > "$MNT/kernel-after/k$i"; done
    head -c 1000000 /dev/urandom > "$MNT/kernel-after/random.bin"
    rm -rf "$MNT/kernel-after/k5"*
    sync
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
echo "=== judge_xfs_recover: $pass passed, $fail failed"
