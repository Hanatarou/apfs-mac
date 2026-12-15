#!/usr/bin/env bash
# Builds the XFS fixture images used by tests/all/xfs_*.rs. Output goes to
# fixtures/ (xfs-*.img plus a .manifest per populated image).
#
# The volumes are filled by the Linux kernel, so this script must run as
# root on a Linux machine with the xfs module (or inside the test VM:
#   /home/claude/vmtools/linux_job.sh tools/make_test_images_xfs.sh
# which sees the host filesystem). Images that only need mkfs are made with
# xfsprogs alone.
#
#   xfs-v5.img       default mkfs: crc, finobt, rmapbt, reflink, bigtime,
#                    inobtcount, sparse inodes; every directory, file and
#                    attribute layout
#   xfs-v4.img       V4 (no CRC, ftype=0)
#   xfs-1k.img       1 KiB blocks, 8 KiB directory blocks
#   xfs-4kn.img      4 KiB sectors (and log sectors)
#   xfs-nrext64.img  large extent counters
#   xfs-plain.img    V5 without finobt/rmapbt/reflink/inobtcount/bigtime/sparse
#   xfs-dirty.img    shut down with committed but unwritten log transactions
#   xfs-quota.img    user quota accounting on
#
# Each .manifest lists what the kernel saw: one line per entry,
#   path \t type \t mode \t uid \t gid \t nlink \t size \t sha256|target \t xattrs
# The VM starts scripts with sh: run under bash.
[ -n "${BASH_VERSION:-}" ] || exec bash "$0" "$@"
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
OUT="$ROOT/fixtures"
mkdir -p "$OUT"
export TEST_DIR=/tmp TEST_DEV=/dev/null QA_CHECK_FS=1
MNT=/tmp/xfs-fixture-mnt
mkdir -p "$MNT"

fill() {
    python3 - "$1" "$2" <<'EOF'
import os, random, sys, subprocess
root, kind = sys.argv[1], sys.argv[2]
rnd = random.Random(1234)
def pat(n, seed):
    r = random.Random(seed)
    return r.randbytes(n)
def w(p, data):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(data)
small = kind in ("1k", "v4", "4kn", "nrext64", "plain")
w(f"{root}/small.txt", b"hello xfs\n")
w(f"{root}/empty", b"")
for n in [1, 511, 512, 4095, 4096, 4097, 65536, 1000000]:
    w(f"{root}/sizes/len-{n}", pat(n, n))
w(f"{root}/big.bin", pat(8 << 20, 99))
w(f"{root}/ação.txt", "unicode name\n".encode())
# Two files written in turns: their extents interleave (B-tree data fork).
n_frag = 400 if small else 3000
with open(f"{root}/frag.bin", "wb") as a, open(f"{root}/frag2.bin", "wb") as b:
    for i in range(n_frag):
        a.write(pat(4096, i)); a.flush(); os.fsync(a.fileno())
        b.write(pat(4096, i + 100000)); b.flush(); os.fsync(b.fileno())
# Sparse file with data far apart.
with open(f"{root}/sparse.bin", "wb") as f:
    for off in [0, 10 << 20, 50 << 20]:
        f.seek(off); f.write(pat(5000, off))
    f.truncate(80 << 20)
# Preallocated (unwritten) space with a written piece in the middle.
with open(f"{root}/unwritten.bin", "wb") as f:
    os.posix_fallocate(f.fileno(), 0, 1 << 20)
    f.seek(300000); f.write(pat(4096, 7))
# Holes punched every other block: many extents.
w(f"{root}/holes.bin", pat(4 << 20, 5))
subprocess.run(["sh", "-c", f"for i in $(seq 0 2 1023); do echo \"fpunch $((i*4096)) 4096\"; done | xfs_io {root}/holes.bin"], check=True)
# Shared extents (reflink) when the volume has them.
if kind in ("v5", "1k", "4kn", "nrext64"):
    w(f"{root}/reflink-a", pat(1 << 20, 11))
    subprocess.run(["cp", "--reflink=always", f"{root}/reflink-a", f"{root}/reflink-b"], check=True)
    subprocess.run(["cp", "--reflink=always", f"{root}/reflink-a", f"{root}/reflink-c"], check=True)
    with open(f"{root}/reflink-c", "r+b") as f:
        f.seek(200000); f.write(b"changed" * 1000)
# Hard links and symbolic links (inline, remote, longest).
w(f"{root}/hard1", b"two names\n")
os.makedirs(f"{root}/links", exist_ok=True)
os.link(f"{root}/hard1", f"{root}/links/hard2")
os.symlink("small.txt", f"{root}/sym-short")
os.symlink("/" + "d" * 599, f"{root}/sym-long")
os.symlink("x" * 1023, f"{root}/sym-max")
os.mkfifo(f"{root}/fifo")
os.mknod(f"{root}/chardev", 0o20644, os.makedev(1, 7))
# Directories of every layout.
def many(d, n, long=False):
    os.makedirs(d, exist_ok=True)
    for i in range(n):
        name = (f"entry-{i:06d}-" + "n" * (i % 60)) if long else f"f{i}"
        w(f"{d}/{name}", str(i).encode())
many(f"{root}/dirs/sf", 3)
many(f"{root}/dirs/block", 30)
many(f"{root}/dirs/leaf", 300, True)
many(f"{root}/dirs/node", 600 if small else 5000, True)
# Two folders filled in turns: their blocks interleave (B-tree dir fork).
nb = 2000 if small else 8000
os.makedirs(f"{root}/dirs/bt1", exist_ok=True)
os.makedirs(f"{root}/dirs/bt2", exist_ok=True)
for i in range(nb):
    for d in ("bt1", "bt2"):
        p = f"{root}/dirs/{d}/" + f"{i:07d}-" + "y" * 120
        os.close(os.open(p, os.O_CREAT | os.O_WRONLY))
    if i % 200 == 0:
        os.sync()
# Some removals leave free space and stale entries behind.
for i in range(0, 300, 7):
    name = f"entry-{i:06d}-" + "n" * (i % 60)
    os.unlink(f"{root}/dirs/leaf/{name}")
d = f"{root}/deep"
for i in range(20):
    d += f"/level{i}"
os.makedirs(d)
w(f"{d}/bottom.txt", b"deep\n")
# Extended attributes of every layout.
os.makedirs(f"{root}/xattr", exist_ok=True)
for name in ["sf", "leaf", "node", "remote", "ns"]:
    w(f"{root}/xattr/{name}", name.encode())
os.setxattr(f"{root}/xattr/sf", "user.a", b"1")
os.setxattr(f"{root}/xattr/sf", "user.bb", b"two")
for i in range(40):
    os.setxattr(f"{root}/xattr/leaf", f"user.attr{i:03d}", pat(50, i))
for i in range(600 if small else 2000):
    os.setxattr(f"{root}/xattr/node", f"user.many{i:05d}", pat(20 + i % 30, i))
os.setxattr(f"{root}/xattr/remote", "user.big", pat(5000, 1))
os.setxattr(f"{root}/xattr/remote", "user.huge", pat(60000, 2))
os.setxattr(f"{root}/xattr/remote", "user.tiny", b"t")
os.setxattr(f"{root}/xattr/ns", "trusted.t", b"trusted value")
os.setxattr(f"{root}/xattr/ns", "security.s", b"security value")
os.setxattr(f"{root}/xattr/ns", "user.u", b"user value")
os.setxattr(f"{root}/dirs/sf", "user.ondir", b"folder attr")
os.chown(f"{root}/small.txt", 1000, 1001)
os.chmod(f"{root}/small.txt", 0o640)
os.chmod(f"{root}/hard1", 0o4755)
subprocess.run(["chattr", "+i", f"{root}/sizes/len-1"], check=False)
subprocess.run(["chattr", "+a", f"{root}/sizes/len-511"], check=False)
EOF
}

manifest() {
    python3 - "$1" > "$2" <<'EOF'
import os, sys, stat, hashlib
root = sys.argv[1]
def line(p):
    st = os.lstat(p)
    rel = "/" + os.path.relpath(p, root) if p != root else "/"
    m = st.st_mode
    if stat.S_ISLNK(m):
        t, what = "l", os.readlink(p)
    elif stat.S_ISDIR(m):
        t, what = "d", ""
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
                     str(st.st_nlink), str(st.st_size), what, ",".join(xs)]))
for dp, dns, fns in os.walk(root):
    dns.sort(); fns.sort()
    line(dp)
    for n in fns + [d for d in dns if os.path.islink(os.path.join(dp, d))]:
        line(os.path.join(dp, n))
EOF
}

make_one() {
    local name=$1 size=$2 kind=$3
    shift 3
    local img="$OUT/xfs-$name.img"
    rm -f "$img"
    truncate -s "$size" "$img"
    mkfs.xfs -q -f "$@" "$img"
    mount -o loop "$img" "$MNT"
    fill "$MNT" "$kind"
    sync
    manifest "$MNT" "$OUT/xfs-$name.manifest"
    umount "$MNT"
    xfs_repair -n "$img" >/dev/null 2>&1 && echo "made $img (repair clean)" || echo "made $img (REPAIR COMPLAINS)"
}

make_one v5 1G v5 -L fixture-v5
make_one v4 512M v4 -m crc=0 -n ftype=0
make_one 1k 512M 1k -b size=1024 -n size=8192
make_one 4kn 512M 4kn -s size=4096
make_one nrext64 512M nrext64 -i nrext64=1
make_one plain 512M plain -m finobt=0,rmapbt=0,reflink=0,inobtcount=0,bigtime=0 -i sparse=0

# A volume left with committed transactions the kernel did not write back.
img="$OUT/xfs-dirty.img"
rm -f "$img"; truncate -s 300M "$img"
mkfs.xfs -q -f "$img"
mount -o loop "$img" "$MNT"
mkdir "$MNT/before"; echo before > "$MNT/before/f"; sync
mkdir "$MNT/after"; for i in $(seq 1 50); do echo "$i" > "$MNT/after/f$i"; done
xfs_io -x -c "shutdown -f" "$MNT"
umount "$MNT"
echo "made $img"

# User quota accounting switched on.
img="$OUT/xfs-quota.img"
rm -f "$img"; truncate -s 300M "$img"
mkfs.xfs -q -f "$img"
mount -o loop,uquota "$img" "$MNT"
echo q > "$MNT/q"
umount "$MNT"
echo "made $img"
ls -la "$OUT"/xfs-*
