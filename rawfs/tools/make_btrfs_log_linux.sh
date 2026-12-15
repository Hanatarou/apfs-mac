#!/bin/bash
# Makes btrfs images that a crash left with a tree log: files and names are
# changed with fsync (which logs instead of committing), then the image is
# copied while still mounted. The kernel replays the copy once; its tree is
# stored next to the image (<name>.manifest, same format as tree_manifest.py).
# Needs root and loop devices (the host kernel mounts btrfs).
set -e
OUT=${1:?output directory}
mkdir -p "$OUT"
make_one() {
  name=$1; opts=$2; shift 2
  img=$OUT/$name.img; live=/tmp/btl-live-$$.img; mnt=/tmp/btl-mnt-$$
  rm -f "$live" "$img"; mkdir -p $mnt
  truncate -s 300M "$live"
  mkfs.btrfs -q -f "$@" "$live"
  mount -o loop,commit=3600,$opts "$live" $mnt
  python3 - $mnt <<'PY'
import os, sys, random
r = sys.argv[1]
def w(p, n, seed=0, sync=True):
    random.seed(seed + n)
    with open(os.path.join(r, p), "wb") as f:
        f.write(random.randbytes(n))
        f.flush()
        if sync: os.fsync(f.fileno())
def fs(p, flag=os.O_RDONLY):
    fd = os.open(os.path.join(r, p), flag); os.fsync(fd); os.close(fd)
for d in ("d1", "d2", "d4", "d5"):
    os.mkdir(os.path.join(r, d))
w("a", 100_000); w("b", 30_000); w("c", 9_000); w("big", 1_500_000)
w("d1/x", 5_000); w("d2/y", 70_000); w("d4/gone", 20_000); w("d4/keep", 1_000)
w("d5/p", 200); w("d5/q", 300_000); w("tiny", 100)
os.symlink("d1/x", os.path.join(r, "oldln"))
os.setxattr(os.path.join(r, "a"), "user.keep", b"1"); os.setxattr(os.path.join(r, "a"), "user.drop", b"2")
import subprocess
subprocess.run(["btrfs", "subvolume", "create", os.path.join(r, "sv")], check=True, capture_output=True)
w("sv/f", 40_000, 11); w("sv/g", 2_000, 12)
os.mkdir(os.path.join(r, "many"))
for i in range(300):
    w("many/file-%03d" % i, 300 + i, 20, sync=False)
os.sync()                                  # a full commit: the base
w("n1", 12_345, 1); fs("."); fs("n1")
with open(os.path.join(r, "a"), "ab") as f:
    f.write(b"tail-" * 4000); f.flush(); os.fsync(f.fileno())
with open(os.path.join(r, "b"), "r+b") as f:
    f.truncate(5000); f.flush(); os.fsync(f.fileno())
with open(os.path.join(r, "d1/x"), "r+b") as f:
    f.truncate(50_000); f.flush(); os.fsync(f.fileno())
with open(os.path.join(r, "big"), "r+b") as f:
    f.seek(300_000); f.write(b"Q" * 200_000); f.flush(); os.fsync(f.fileno())
os.unlink(os.path.join(r, "c")); fs(".")
os.unlink(os.path.join(r, "d4/gone")); fs("d4")
os.link(os.path.join(r, "a"), os.path.join(r, "d1/a.hard")); fs("a"); fs("d1")
os.rename(os.path.join(r, "d2/y"), os.path.join(r, "d1/y.moved")); fs("d1/y.moved"); fs("d2")
os.rename(os.path.join(r, "d4/keep"), os.path.join(r, "d4/kept")); fs("d4")
os.chmod(os.path.join(r, "big"), 0o600); fs("big")
os.utime(os.path.join(r, "n1"), (1_600_000_000, 1_650_000_000)); fs("n1")
os.mkdir(os.path.join(r, "d3")); w("d3/f1", 8_000, 3); w("d3/f2", 300_000, 4); fs("d3")
os.symlink("d1/x", os.path.join(r, "ln")); fs(".")
os.setxattr(os.path.join(r, "b"), "user.new", b"hello"); os.removexattr(os.path.join(r, "a"), "user.drop"); fs("b"); fs("a")
fd = os.open(os.path.join(r, "sparse"), os.O_CREAT | os.O_WRONLY, 0o644)
for off in (0, 40_960, 400_000, 2_000_000):
    os.pwrite(fd, bytes([off % 251]) * 7000, off)
os.fsync(fd); os.close(fd); fs(".")
os.mkdir(os.path.join(r, "tmpd")); fs("."); os.rmdir(os.path.join(r, "tmpd")); fs(".")
w("n2", 77_777, 9); os.unlink(os.path.join(r, "n2")); w("n2", 3_000, 10)
with open(os.path.join(r, "grow"), "ab") as f:
    for i in range(6):
        f.write(bytes([i]) * 9_000); f.flush(); os.fsync(f.fileno())
w("tiny", 150, 5)
w("sv/new", 9_000, 13); fs("sv"); w("sv/f", 1_000, 14); os.unlink(os.path.join(r, "sv/g")); fs("sv")
for i in range(0, 300, 2):
    os.unlink(os.path.join(r, "many/file-%03d" % i))
for i in range(300, 320):
    w("many/file-%03d" % i, 100 + i, 21, sync=False)
fs("many")
subprocess.run(["fallocate", "-p", "-o", "100000", "-l", "300000", os.path.join(r, "big")], check=True)
fs("big")
os.rename(os.path.join(r, "d5"), os.path.join(r, "d5renamed")); fs(".")
w("d5renamed/new", 4_000, 6); fs("d5renamed")
PY
  cp --sparse=always "$live" "$img"
  umount $mnt
  btrfs inspect-internal dump-super "$img" | grep -E "^log_root\s" || true
  cp --sparse=always "$img" "$live"
  mount -o loop "$live" $mnt
  python3 "$(dirname "$0")/tree_manifest.py" $mnt > "$OUT/$name.manifest"
  umount $mnt
  rmdir $mnt; rm -f "$live"
  echo "$name: $(wc -l < $OUT/$name.manifest) entries"
}
make_one btrfs-log-plain "" 
make_one btrfs-log-zstd "compress-force=zstd"
make_one btrfs-log-n4k "" -n 4096
