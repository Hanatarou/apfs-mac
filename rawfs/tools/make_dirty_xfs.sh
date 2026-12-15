#!/usr/bin/env bash
# Dirty XFS volumes written by the Linux kernel: committed transactions in
# the log, not written in place ("xfs_io shutdown -f": the log is flushed,
# metadata writeback is not). Used by tests/all/xfs_recover.rs and
# tools/judge_xfs_recover.sh. Run as root inside the VM:
#   /home/claude/vmtools/vmq.sh tools/make_dirty_xfs.sh
# Output: fixtures/xfs-dirty-NAME.img (the dirty image) and
# fixtures/xfs-dirty-NAME.manifest (what the KERNEL sees after its own log
# recovery of a copy: the oracle for the engine's replay).
[ -n "${BASH_VERSION:-}" ] || exec bash "$0" "$@"
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
OUT="${BASE_OUT:-$ROOT/fixtures}"
export BASE_TOOLS="${BASE_TOOLS:-$HERE/base}"
mkdir -p "$OUT"
export TEST_DIR=/tmp TEST_DEV=/dev/null QA_CHECK_FS=1
MNT=/tmp/xfs-dirty-mnt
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
                     str(st.st_nlink), size, what, ",".join(xs)]))
for dp, dns, fns in os.walk(root):
    dns.sort(); fns.sort()
    line(dp)
    for n in fns + [d for d in dns if os.path.islink(os.path.join(dp, d))]:
        line(os.path.join(dp, n))
EOF
}

# base NAME: files present (and synced) before the interesting part.
# work NAME: the part that is left in the log.
base() {
python3 - "$1" "$2" <<'EOF'
import os, sys
sys.path.insert(0, os.environ["BASE_TOOLS"])
from data import blob
root, name = sys.argv[1], sys.argv[2]
def pat(n, seed): return blob("xd%s" % seed, n)
def w(p, data):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "wb").write(data)
w(f"{root}/keep/a.txt", b"keep a\n")
w(f"{root}/keep/b.bin", pat(100000, 1))
if name in ("delete", "rename", "xattr"):
    for i in range(300):
        w(f"{root}/files/f{i:04d}", pat(i * 37 % 20000, i))
    for d in range(10):
        for i in range(20):
            w(f"{root}/tree/d{d}/g{i}", pat(500 + i, d * 100 + i))
    w(f"{root}/big1", pat(3 << 20, 5))
    w(f"{root}/big2", pat(3 << 20, 6))
if name == "dirs":
    os.makedirs(f"{root}/wide")
EOF
}

work() {
python3 - "$1" "$2" <<'EOF'
import os, sys, subprocess, shutil
sys.path.insert(0, os.environ["BASE_TOOLS"])
from data import blob
root, name = sys.argv[1], sys.argv[2]
def pat(n, seed): return blob("xd%s" % seed, n)
def w(p, data, sync=False):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(data)
        if sync:
            f.flush(); os.fsync(f.fileno())
if name == "create":
    for i in range(400):
        w(f"{root}/new/f{i:04d}", pat(i * 91 % 70000, 1000 + i))
    for d in range(12):
        os.makedirs(f"{root}/new/sub{d}/deeper", exist_ok=True)
        w(f"{root}/new/sub{d}/deeper/x", b"x" * d)
    os.symlink("f0001", f"{root}/new/sym-short")
    os.symlink("/" + "q" * 300, f"{root}/new/sym-long")
    os.link(f"{root}/new/f0003", f"{root}/new/hard")
    os.mkfifo(f"{root}/new/fifo")
    os.setxattr(f"{root}/new/f0002", "user.k", b"value")
    os.setxattr(f"{root}/new/f0004", "user.big", pat(9000, 4))
    os.chmod(f"{root}/new/f0005", 0o600)
    os.chown(f"{root}/new/f0006", 1234, 4321)
    w(f"{root}/new/zero", b"")
    w(f"{root}/new/synced", pat(300000, 77), sync=True)
elif name == "delete":
    for i in range(0, 300, 2):
        os.unlink(f"{root}/files/f{i:04d}")
    for i in range(1, 300, 6):
        os.truncate(f"{root}/files/f{i:04d}", 0)
    for i in range(5, 300, 10):
        os.truncate(f"{root}/files/f{i:04d}", 100)
    for d in range(0, 10, 2):
        shutil.rmtree(f"{root}/tree/d{d}")
    os.unlink(f"{root}/big1")
    os.truncate(f"{root}/big2", 1 << 20)
elif name == "rename":
    os.makedirs(f"{root}/moved/in/deep")
    for i in range(0, 100):
        os.rename(f"{root}/files/f{i:04d}", f"{root}/moved/in/deep/g{i}")
    for i in range(100, 150):
        os.rename(f"{root}/files/f{i:04d}", f"{root}/files/f{i + 150:04d}")
    os.rename(f"{root}/tree/d1", f"{root}/moved/d1")
    os.rename(f"{root}/big1", f"{root}/big2")
    for i in range(200, 240):
        os.chmod(f"{root}/files/f{i:04d}", 0o640)
        os.chown(f"{root}/files/f{i:04d}", 500 + i, 600)
        os.utime(f"{root}/files/f{i:04d}", (1000000 + i, 2000000 + i))
    os.link(f"{root}/keep/a.txt", f"{root}/keep/a2.txt")
    os.link(f"{root}/keep/a.txt", f"{root}/keep/a3.txt")
    os.symlink("a.txt", f"{root}/keep/lnk")
elif name == "extents":
    # Fragmented files (B-tree data fork), holes, preallocation, reflink.
    with open(f"{root}/frag1", "wb") as a, open(f"{root}/frag2", "wb") as b:
        for i in range(1500):
            a.write(pat(4096, i)); a.flush(); os.fsync(a.fileno())
            b.write(pat(4096, i + 5000)); b.flush(); os.fsync(b.fileno())
    w(f"{root}/holes", pat(2 << 20, 3))
    subprocess.run(["sh", "-c", f"for i in $(seq 0 3 511); do echo \"fpunch $((i*4096)) 4096\"; done | xfs_io {root}/holes"], check=True)
    with open(f"{root}/prealloc", "wb") as f:
        os.posix_fallocate(f.fileno(), 0, 1 << 20)
        f.seek(100000); f.write(pat(5000, 9))
    w(f"{root}/orig", pat(1 << 20, 11))
    if subprocess.run(["cp", "--reflink=always", f"{root}/orig", f"{root}/clone"]).returncode == 0:
        with open(f"{root}/clone", "r+b") as f:
            f.seek(300000); f.write(b"changed" * 500)
    w(f"{root}/app", pat(1000, 1))
    with open(f"{root}/app", "ab") as f:
        for i in range(50):
            f.write(pat(3000, i)); f.flush()
elif name == "dirs":
    for i in range(3000):
        w(f"{root}/wide/entry-{i:06d}-" + "n" * (i % 50), str(i).encode())
    for i in range(0, 3000, 3):
        os.unlink(f"{root}/wide/entry-{i:06d}-" + "n" * (i % 50))
    os.makedirs(f"{root}/small", exist_ok=True)
    for i in range(30):
        w(f"{root}/small/s{i}", b"s")
elif name == "xattr":
    for i in range(0, 300, 5):
        p = f"{root}/files/f{i:04d}"
        for k in range(1 + i % 7):
            os.setxattr(p, f"user.a{k}", pat(10 + k * 13, i * 10 + k))
    for k in range(400):
        os.setxattr(f"{root}/keep/a.txt", f"user.many{k:04d}", pat(30, k))
    os.setxattr(f"{root}/keep/b.bin", "user.remote", pat(20000, 3))
    for k in range(0, 400, 2):
        os.removexattr(f"{root}/keep/a.txt", f"user.many{k:04d}")
    os.removexattr(f"{root}/files/f0005", "user.a0") if os.path.exists(f"{root}/files/f0005") else None
EOF
}

make_one() {
    local name=$1 kind=$2
    shift 2
    local img="$OUT/xfs-dirty-$name.img"
    rm -f "$img"
    truncate -s 300M "$img"
    mkfs.xfs -q -f "$@" "$img"
    mount -o loop "$img" "$MNT"
    base "$MNT" "$kind"
    sync
    work "$MNT" "$kind"
    xfs_io -x -c "shutdown -f" "$MNT"
    umount "$MNT"
    # What the kernel makes of it.
    local cp=/tmp/xfs-dirty-copy.img
    cp --sparse=always "$img" "$cp"
    mount -o loop "$cp" "$MNT"
    manifest "$MNT" "$OUT/xfs-dirty-$name.manifest"
    umount "$MNT"
    rm -f "$cp"
    echo "made $img ($(wc -l < "$OUT/xfs-dirty-$name.manifest") entries)"
}

make_one create create
make_one delete delete
make_one rename rename
make_one extents extents
make_one dirs dirs
make_one xattr xattr
make_one plain-create create -m finobt=0,rmapbt=0,reflink=0,inobtcount=0,bigtime=0 -i sparse=0
make_one plain-delete delete -m finobt=0,rmapbt=0,reflink=0,inobtcount=0,bigtime=0 -i sparse=0
make_one 1k-rename rename -b size=1024 -n size=8192
make_one 1k-extents extents -b size=1024
make_one nrext64-extents extents -i nrext64=1
make_one 4kn-create create -s size=4096
make_one rmap-delete delete -m rmapbt=1
ls -la "$OUT"/xfs-dirty-*
