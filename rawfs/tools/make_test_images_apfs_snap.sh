#!/bin/bash
# make_test_images_apfs_snap.sh — APFS containers WITH SNAPSHOTS, made by the
# linux-apfs-rw kernel module in the persistent Linux VM (apfs-snap ioctl).
# Output: fixtures/apfs-snap.img plus fixtures/apfs-snap.{live,s1,s2,s3}.tsv (manifests).
set -e
ROOT=$(cd "$(dirname "$0")/.." && pwd)
FIX=$ROOT/fixtures
JOB=$(mktemp -d /tmp/apfssnap.XXXXXX)
cp "$ROOT/tools/apfs_manifest.py" "$JOB/manifest.py"
cat > "$JOB/guest.sh" <<GUEST
set -x
cd $JOB
MK=/home/claude/ref/apfs/apfsprogs/mkapfs/mkapfs
CK=/home/claude/ref/apfs/apfsprogs/apfsck/apfsck
SN=/home/claude/ref/apfs/apfsprogs/apfs-snap/apfs-snap
img=$FIX/apfs-snap.img
rm -f \$img; truncate -s 128M \$img
\$MK -L "SnapVol" \$img
mkdir -p /mnt/a
mount -o loop,readwrite -t apfs \$img /mnt/a
python3 - <<'PY'
import os, random
r = random.Random(7)
t = "/mnt/a"
os.makedirs(t + "/d/sub"); os.makedirs(t + "/keep")
def w(p, b):
    with open(t + "/" + p, "wb") as f: f.write(b)
for n in (1, 100, 4096, 5000, 70000, 300000, 2000000):
    w(f"d/f{n}", r.randbytes(n))
os.makedirs(t + "/many")
for i in range(1500):
    w(f"many/file_{i:05d}", f"{i}\n".encode() * (i % 7 + 1))
w("d/sub/x", r.randbytes(9000)); w("keep/k1", r.randbytes(12345)); w("keep/k2", r.randbytes(1 << 20))
os.link(t + "/keep/k1", t + "/d/hard")
os.symlink("f100", t + "/d/ln")
import subprocess
subprocess.check_call(["cp", "--reflink=always", t + "/d/f70000", t + "/d/f70000c"])
subprocess.check_call(["cp", "--reflink=always", t + "/keep/k2", t + "/keep/k2c"])
os.setxattr(t + "/d/f100", "osx.a", b"before")
PY
sync
\$SN /mnt/a s1
python3 - <<'PY'
import os, random, subprocess
r = random.Random(8)
t = "/mnt/a"
def w(p, b, m="wb"):
    with open(t + "/" + p, m) as f: f.write(b)
w("d/f5000", r.randbytes(20000))          # overwrite (shorter/longer)
os.remove(t + "/d/f70000")                 # delete
w("d/new1", r.randbytes(33333))
w("keep/k2", b"Z" * 4096, "r+b")           # in-place modify
os.setxattr(t + "/d/f100", "osx.a", b"after")
os.mkdir(t + "/n"); w("n/x", b"new dir\n")
subprocess.check_call(["cp", "--reflink=always", t + "/d/f300000", t + "/d/f300000c"])
w("many/file_00007", b"changed after s1\n")
for i in range(0, 1500, 3): os.remove(t + f"/many/file_{i:05d}")
PY
sync
\$SN /mnt/a s2
python3 - <<'PY'
import os, random
r = random.Random(9)
t = "/mnt/a"
def w(p, b, m="wb"):
    with open(t + "/" + p, m) as f: f.write(b)
os.remove(t + "/d/f300000"); os.rename(t + "/d/f2000000", t + "/n/moved")
w("d/new2", r.randbytes(150000)); w("n/x", b"more\n", "ab")
os.remove(t + "/keep/k1")
PY
sync
\$SN /mnt/a s3
python3 manifest.py /mnt/a $FIX/apfs-snap.live.tsv
umount /mnt/a
\$CK -w \$img; echo "apfsck after fill: \$?"
for s in s1 s2 s3; do
  mount -o loop,ro,snap=\$s -t apfs \$img /mnt/a
  python3 manifest.py /mnt/a $FIX/apfs-snap.\$s.tsv
  umount /mnt/a
done
GUEST
/home/claude/vmtools/vmq.sh "$JOB/guest.sh" 2>&1 | tail -40
rm -rf "$JOB"
