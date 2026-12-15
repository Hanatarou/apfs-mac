#!/usr/bin/env bash
# Dirty F2FS volumes written by the Linux kernel: data fsynced after the
# last checkpoint, then a shutdown without a checkpoint (roll-forward
# recovery pending). Used by tests/all/f2fs_recover.rs. Run as root inside
# the VM:   /home/claude/vmtools/vmq.sh tools/make_dirty_f2fs.sh
# Output: fixtures/f2fs-dirty-NAME.img (the dirty image) and
# fixtures/f2fs-dirty-NAME.manifest (what the KERNEL sees after mounting a
# copy, i.e. after its own roll-forward: the oracle for the engine).
[ -n "${BASH_VERSION:-}" ] || exec bash "$0" "$@"
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
OUT="$ROOT/fixtures"
mkdir -p "$OUT"
MNT=/tmp/f2fs-dirty-mnt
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

base() {
python3 - "$1" "$2" <<'EOF'
import os, sys, random
root, name = sys.argv[1], sys.argv[2]
def pat(n, seed): return random.Random(seed).randbytes(n)
def w(p, data):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "wb").write(data)
w(f"{root}/before.txt", b"before\n")
w(f"{root}/sub/inner.txt", b"inner\n")
w(f"{root}/data/mid", pat(300000, 1))
w(f"{root}/data/small", pat(2000, 2))
w(f"{root}/data/big", pat(3 << 20, 3))
w(f"{root}/data/trunc", pat(500000, 4))
w(f"{root}/data/hole", pat(400000, 5))
w(f"{root}/data/attr", pat(10000, 6))
w(f"{root}/data/empty", b"")
EOF
}

work() {
python3 - "$1" "$2" <<'EOF'
import os, sys, random, subprocess
root, name = sys.argv[1], sys.argv[2]
def pat(n, seed): return random.Random(seed).randbytes(n)
def sync_write(p, data, mode="wb"):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, mode) as f:
        f.write(data); f.flush(); os.fsync(f.fileno())
if name == "newfile":
    sync_write(f"{root}/fsynced.txt", b"after the checkpoint\n" * 100)
    sync_write(f"{root}/new-big", pat(200000, 7))
    sync_write(f"{root}/sub/new-in-sub", pat(30000, 8))
    sync_write(f"{root}/zero-new", b"")
    sync_write(f"{root}/tiny", b"x")
elif name == "overwrite":
    fd = os.open(f"{root}/data/mid", os.O_WRONLY)
    os.pwrite(fd, pat(4096, 100), 8192); os.pwrite(fd, pat(10000, 101), 100000)
    os.fsync(fd); os.close(fd)
    sync_write(f"{root}/data/small", pat(3000, 102), "ab")
    sync_write(f"{root}/data/big", pat(2 << 20, 103), "ab")
    fd = os.open(f"{root}/data/big", os.O_WRONLY)
    os.pwrite(fd, pat(200000, 104), 1 << 20); os.fsync(fd); os.close(fd)
elif name == "truncate":
    fd = os.open(f"{root}/data/trunc", os.O_WRONLY)
    os.ftruncate(fd, 10000); os.fsync(fd); os.close(fd)
    subprocess.run(["sh", "-c", f"xfs_io -c 'fpunch 8192 65536' {root}/data/hole || fallocate -p -o 8192 -l 65536 {root}/data/hole"], check=False)
    fd = os.open(f"{root}/data/hole", os.O_WRONLY); os.fsync(fd); os.close(fd)
    fd = os.open(f"{root}/data/mid", os.O_WRONLY)
    os.ftruncate(fd, 900000); os.fsync(fd); os.close(fd)
elif name == "attrs":
    p = f"{root}/data/attr"
    os.chmod(p, 0o600); os.chown(p, 1234, 4321); os.utime(p, (1500000000, 1600000000))
    os.setxattr(p, "user.k", b"some value")
    os.setxattr(p, "user.big", pat(2500, 9))
    fd = os.open(p, os.O_WRONLY); os.fsync(fd); os.close(fd)
    p = f"{root}/data/small"
    os.setxattr(p, "user.s", b"s")
    fd = os.open(p, os.O_WRONLY); os.fsync(fd); os.close(fd)
elif name == "large":
    sync_write(f"{root}/new-large", pat(20 << 20, 11))
    sync_write(f"{root}/data/big", pat(10 << 20, 12), "ab")
    sync_write(f"{root}/data/mid", pat(5 << 20, 13), "ab")
elif name == "mixed":
    sync_write(f"{root}/n1", pat(50000, 21))
    sync_write(f"{root}/data/mid", pat(70000, 22), "ab")
    os.chmod(f"{root}/data/attr", 0o640)
    fd = os.open(f"{root}/data/attr", os.O_WRONLY); os.fsync(fd); os.close(fd)
    sync_write(f"{root}/sub/n2", pat(9000, 23))
    fd = os.open(f"{root}/data/trunc", os.O_WRONLY)
    os.ftruncate(fd, 123456); os.fsync(fd); os.close(fd)
    sync_write(f"{root}/n3", b"third\n" * 500)
EOF
}

make_one() {
    local name=$1 kind=$2
    shift 2
    local img="$OUT/f2fs-dirty-$name.img"
    rm -f "$img"
    truncate -s 128M "$img"
    mkfs.f2fs -q -f "$@" "$img"
    mount -o loop "$img" "$MNT"
    base "$MNT" "$kind"
    sync
    work "$MNT" "$kind"
    f2fs_io shutdown 2 "$MNT" || echo "shutdown failed"
    umount "$MNT"
    local cp=/tmp/f2fs-dirty-copy.img
    cp --sparse=always "$img" "$cp"
    mount -o loop "$cp" "$MNT"
    manifest "$MNT" "$OUT/f2fs-dirty-$name.manifest"
    umount "$MNT"
    rm -f "$cp"
    echo "made $img ($(wc -l < "$OUT/f2fs-dirty-$name.manifest") entries)"
}

F="-O extra_attr,inode_checksum"
make_one newfile newfile $F
make_one overwrite overwrite $F
make_one truncate truncate $F
make_one attrs attrs $F
make_one large large $F
make_one mixed mixed $F
make_one plain-newfile newfile
make_one plain-mixed mixed
make_one flex-mixed mixed -O extra_attr,inode_checksum,flexible_inline_xattr,inode_crtime
ls -la "$OUT"/f2fs-dirty-*
