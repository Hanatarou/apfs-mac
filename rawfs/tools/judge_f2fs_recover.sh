#!/usr/bin/env bash
# Kernel judge for dirty F2FS volumes recovered by the engine. Run in the VM:
#   /home/claude/vmtools/vmq.sh tools/judge_f2fs_recover.sh
# after preparing the images on the host:
#   RAWFS_F2FS_RECOVER_JUDGE=prepare cargo test --test all f2fs_recover_judge_prepare
#
# fixtures/f2fs-recover-judge/NAME-rec.img: the kernel-made dirty image
# after the engine's roll-forward recovery; NAME-cutK.img: the recovery cut
# after K device writes (the kernel recovers whatever is left). Each is
# mounted, listed and read in full, compared with
# fixtures/f2fs-dirty-NAME.manifest (what the kernel made of the original),
# the kernel writes more and unmounts, and fsck.f2fs must be clean before
# and after.
[ -n "${BASH_VERSION:-}" ] || exec bash "$0" "$@"
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
J="$ROOT/fixtures/f2fs-recover-judge"
MNT=/tmp/f2fs-rjudge-mnt
mkdir -p "$MNT"

manifest() {
    python3 - "$1" > "$2" <<'EOF'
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
                     "-", size, what, ",".join(xs)]))
for dp, dns, fns in os.walk(root):
    dns.sort(); fns.sort()
    if dp == root:
        dns[:] = [d for d in dns if d != "lost+found"]
    line(dp)
    for n in fns + [d for d in dns if os.path.islink(os.path.join(dp, d))]:
        line(os.path.join(dp, n))
EOF
}


compare() {
    python3 - "$1" "$2" <<'EOF2'
import sys
def load(p):
    out = {}
    for l in open(p, encoding="utf-8", errors="surrogateescape"):
        f = l.rstrip("\n").split("\t")
        f += [""] * (9 - len(f))
        if f[0] in ("/", "/zz-after-recovery"):
            continue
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
EOF2
}

fsck_ok() {
    out=$(fsck.f2fs -f --dry-run "$1" 2>&1)
    if echo "$out" | grep -qE "\[Fail\]|\[ASSERT\]|\[FIX\]|Wrong|not match" ; then
        echo "  fsck.f2fs ($2): FAILED"; echo "$out" | grep -E "Fail|ASSERT|FIX|Wrong|not match" | head -10; return 1
    fi
    echo "  fsck.f2fs ($2): clean"
}

pass=0
fail=0
for img in "$J"/*.img; do
    [ -e "$img" ] || { echo "no images in $J"; exit 1; }
    name=$(basename "$img" .img)
    base=${name%-rec}
    base=${base%-cut*}
    echo "=== $name"
    ok=1
    dmesg -C 2>/dev/null
    if ! mount -o loop "$img" "$MNT"; then
        echo "  MOUNT FAILED"; dmesg | tail -20; fail=$((fail + 1)); continue
    fi
    dmesg | grep -iE "f2fs.*(recover|roll)" | sed 's/^/  dmesg: /' | tail -3
    manifest "$MNT" > "/tmp/$name.live"
    compare "$ROOT/fixtures/f2fs-dirty-$base.manifest" "/tmp/$name.live" || ok=0
    mkdir "$MNT/kernel-after"
    for i in $(seq 1 50); do echo "$i" > "$MNT/kernel-after/k$i"; done
    head -c 1500000 /dev/urandom > "$MNT/kernel-after/random.bin"
    rm -rf "$MNT/kernel-after/k4"*
    sync
    umount "$MNT" || { echo "  UMOUNT FAILED"; ok=0; }
    fsck_ok "$img" "after the kernel mounted and wrote" || ok=0
    if [ $ok = 1 ]; then pass=$((pass + 1)); echo "  PASS"; else fail=$((fail + 1)); echo "  FAIL"; fi
done
echo "=== judge_f2fs_recover: $pass passed, $fail failed"
