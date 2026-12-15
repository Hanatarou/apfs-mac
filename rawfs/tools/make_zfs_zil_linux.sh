#!/bin/bash
# Makes a ZFS pool image that a crash left with a pending intent log (ZIL):
# sync=always, the transaction group timer set far away, a tree built with
# every operation the log records (create, mkdir, write, truncate, setattr,
# rename, link, symlink, remove, rmdir), then the backing file is copied
# while the pool is live. The kernel imports the copy once (which replays
# the log) and its tree is stored next to the image.
#   OUT/zfs-zil.img        the crashed pool (file vdev, 192 MiB)
#   OUT/zfs-zil.manifest   the tree after the kernel's replay (manifest.py)
# Run in the Linux VM with root: vmq.sh <wrapper that calls this with OUT>
set -ex
OUT=$(realpath -m "${1:?output directory}")
T=$(dirname "$(realpath "$0")"); R=$(dirname "$T"); MAN=$R/fixtures/.zfs-work/manifest.py
mkdir -p "$OUT"
W=$(mktemp -d /tmp/zil.XXXXXX); P=$W/mnt; mkdir -p $P
modprobe zfs
echo 100000 > /sys/module/zfs/parameters/zfs_txg_timeout
truncate -s 192M $W/live.img
L=$(losetup -f --show $W/live.img)
zpool create -f -o ashift=12 -O mountpoint=$P -O sync=always -O compression=off -O xattr=sa zlp $L
python3 - $P <<'PY'
import os, sys, random
r = sys.argv[1]
def w(p, n, seed, mode="wb"):
    random.seed(seed)
    with open(os.path.join(r, p), mode) as f:
        f.write(random.randbytes(n)); f.flush(); os.fsync(f.fileno())
def dsync(p):
    fd = os.open(os.path.join(r, p), os.O_RDONLY); os.fsync(fd); os.close(fd)
os.mkdir(os.path.join(r, "d1")); dsync("d1")
os.mkdir(os.path.join(r, "d1/sub")); dsync("d1/sub")
w("hello.txt", 11, 1)
w("small.bin", 3000, 2)
w("d1/mid.bin", 70_000, 3)          # not "indirect": under the immediate write size
w("d1/sub/big.bin", 400_000, 4)     # indirect writes (data blocks written in place)
w("gone.bin", 5000, 5); w("also-gone.bin", 6000, 6)
os.link(os.path.join(r, "small.bin"), os.path.join(r, "d1/small.link")); dsync("d1")
os.symlink("hello.txt", os.path.join(r, "sym")); dsync(".")
os.rename(os.path.join(r, "hello.txt"), os.path.join(r, "d1/hello-moved.txt")); dsync("d1")
os.rename(os.path.join(r, "small.bin"), os.path.join(r, "d1/sub/small-moved.bin")); dsync("d1/sub")
os.unlink(os.path.join(r, "gone.bin")); dsync(".")
os.mkdir(os.path.join(r, "tmpdir")); os.rmdir(os.path.join(r, "tmpdir")); dsync(".")
os.truncate(os.path.join(r, "d1/mid.bin"), 20_000)
fd = os.open(os.path.join(r, "d1/mid.bin"), os.O_RDWR); os.fsync(fd); os.close(fd)
os.chmod(os.path.join(r, "d1/sub/big.bin"), 0o600)
os.chown(os.path.join(r, "d1/sub/big.bin"), 1234, 4321)
fd = os.open(os.path.join(r, "d1/sub/big.bin"), os.O_RDWR); os.fsync(fd); os.close(fd)
with open(os.path.join(r, "d1/sub/big.bin"), "r+b") as f:
    f.seek(100_000); f.write(b"patched" * 1000); f.flush(); os.fsync(f.fileno())
w("empty.txt", 0, 7)
w("late.txt", 50_000, 8); 
for i in range(12): w("d1/n%02d.txt" % i, 100 + i * 37, 20 + i)
PY
# Crash: the copy has the log and none of the transaction group that follows it.
cp --sparse=always $W/live.img "$OUT/zfs-zil.img"
zpool destroy -f zlp; losetup -d $L
# The kernel's replay of a second copy (the first one stays as the crash left it).
mkdir -p $W/rp; cp --sparse=always "$OUT/zfs-zil.img" $W/rp/zfs-zil.img
L2=$(losetup -f --show $W/rp/zfs-zil.img)
zpool import -d /dev -o cachefile=none -f zlp
zfs get -H -o value mounted zlp | grep -q yes || zfs mount zlp
python3 $MAN $P "$OUT/zfs-zil.manifest"
zpool export zlp; losetup -d $L2
rm -rf $W
echo done
