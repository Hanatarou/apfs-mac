#!/bin/bash
# Makes ext4 images that a crash left with fast commit records: files are
# created, written, truncated, linked, renamed and removed with fsync (which
# commits fast), then the image is copied while still mounted. The kernel
# replays the copy once and its tree is stored next to the image
# (<name>.manifest: path, type, mode, links, size, sha256/target).
# Needs root, loop devices and a kernel with fast_commit.
set -e
OUT=${1:?output directory}
mkdir -p "$OUT"
make_one() {
  name=$1; shift
  img=$OUT/$name.img; live=/tmp/fc-live-$$.img; mnt=/tmp/fc-mnt-$$
  rm -f "$live" "$img"; mkdir -p $mnt
  truncate -s 48M "$live"
  mkfs.ext4 -q -F -b 4096 -N 256 -O fast_commit -J size=16,fast_commit_size=2048 "$@" "$live"
  mount -o loop,commit=600 "$live" $mnt
  python3 - $mnt <<'PY'
import os, sys, random
r = sys.argv[1]
random.seed(7)
def w(p, n, seed=0):
    random.seed(seed + n)
    with open(os.path.join(r, p), "wb") as f:
        f.write(bytes(random.getrandbits(8) for _ in range(n)))
        f.flush(); os.fsync(f.fileno())
for d in ("d1", "d2", "d4"):
    os.mkdir(os.path.join(r, d))
w("a", 100_000); w("b", 30_000); w("c", 9_000); w("big", 1_500_000)
w("d1/x", 5_000); w("d2/y", 70_000); w("d4/gone", 20_000); w("d4/keep", 1_000)
os.sync()                           # full commit: the base
anchor = os.path.join(r, "anchor")
open(anchor, "wb").close()
os.sync()
def fsync_path(p, flag=os.O_RDONLY):
    # fsync of a file commits fast (with every name change queued so far);
    # fsync of a directory would be a full commit, so an anchor file stands in
    with open(anchor, "ab") as f:
        f.write(b"x" * 17); f.flush(); os.fsync(f.fileno())
w("n1", 12_345, 1)
fsync_path(".")
with open(os.path.join(r, "a"), "ab") as f:
    f.write(b"tail-" * 4000); f.flush(); os.fsync(f.fileno())
with open(os.path.join(r, "b"), "r+b") as f:
    f.truncate(5000); f.flush(); os.fsync(f.fileno())
with open(os.path.join(r, "d1/x"), "r+b") as f:
    f.truncate(50_000); f.flush(); os.fsync(f.fileno())
os.unlink(os.path.join(r, "c")); fsync_path(".")
os.unlink(os.path.join(r, "d4/gone")); fsync_path("d4")
os.link(os.path.join(r, "a"), os.path.join(r, "d1/a.hard")); fsync_path("d1")
os.rename(os.path.join(r, "d2/y"), os.path.join(r, "d1/y.moved")); fsync_path("d1")
os.rename(os.path.join(r, "d4/keep"), os.path.join(r, "d4/kept")); fsync_path("d4")
os.chmod(os.path.join(r, "big"), 0o600); fsync_path("big")
os.utime(os.path.join(r, "n1"), (1_600_000_000, 1_650_000_000))
with open(os.path.join(r, "n1"), "r+b") as f:
    os.fsync(f.fileno())
os.mkdir(os.path.join(r, "d3")); w("d3/f1", 8_000, 3); w("d3/f2", 300_000, 4); fsync_path("d3")
fd = os.open(os.path.join(r, "sparse"), os.O_CREAT | os.O_WRONLY, 0o644)
for off in (0, 40_960, 400_000, 2_000_000):
    os.pwrite(fd, bytes([off % 251]) * 7000, off)
os.fsync(fd); os.close(fd)
with open(os.path.join(r, "big"), "r+b") as f:
    f.seek(700_000); f.write(b"Z" * 20_000); f.flush(); os.fsync(f.fileno())
import subprocess
subprocess.run(["fallocate", "-p", "-o", "100000", "-l", "300000", os.path.join(r, "big")], check=True)
with open(os.path.join(r, "big"), "r+b") as f:
    os.fsync(f.fileno())
os.symlink("d1/x", os.path.join(r, "ln")); fsync_path(".")
os.mkdir(os.path.join(r, "tmpd")); fsync_path(".")
os.rmdir(os.path.join(r, "tmpd")); fsync_path(".")
w("n2", 77_777, 9)
os.unlink(os.path.join(r, "n2")); w("n2", 3_000, 10)
with open(os.path.join(r, "grow"), "ab") as f:
    for i in range(6):
        f.write(bytes([i]) * 9_000); f.flush(); os.fsync(f.fileno())
PY
  head -4 /proc/fs/ext4/$(basename $(losetup -j "$live" | cut -d: -f1))/fc_info 2>/dev/null || true
  cp --sparse=always "$live" "$img"
  umount $mnt
  # the kernel replays the copy once; its tree is the expected one
  cp --sparse=always "$img" "$live"
  mount -o loop "$live" $mnt 2>/dev/null || { echo "mount of copy failed"; exit 1; }
  python3 "$(dirname "$0")/tree_manifest.py" $mnt > "$OUT/$name.manifest"
  umount $mnt
  rmdir $mnt; rm -f "$live"
  echo "$name: $(wc -l < $OUT/$name.manifest) entries"
}
make_one ext4-fc-csum
make_one ext4-fc-nocsum -O ^metadata_csum
make_one ext4-fc-1k -b 1024 -O ^metadata_csum
