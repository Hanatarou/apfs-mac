#!/usr/bin/env bash
# Makes the old-UFS1 fixture with real NetBSD: `newfs -O` (4.3BSD format, 4.2BSD
# inodes, fs_old_flags without FS_FLAGS_UPDATED) with a classic geometry: 16
# cylinders per group, 8 rotational positions, interleave 2, track skew 3.
# NetBSD stopped laying out rotational tables after 1.6 (newfs of 2.0 and later
# always writes one cylinder per group and no tables), so the image is made in a
# NetBSD 1.6.2 i386 VM (tools/nbsd162_job.py: the two stock install floppies
# under qemu; newfs, kernel and fsck_ffs are NetBSD 1.6.2's own). The NetBSD
# 10.2 VM and the NetBSD fsck_ffs built for Linux (tools/judge_ufs42.sh) judge it
# afterwards (tools/judge_ufs_old.sh).
#   fixtures/ufs/ufsold.img.gz     the volume (24 MiB)
#   fixtures/ufs/ufsold.newfs      what newfs said
#   fixtures/ufs/ufsold.fsck       fsck_ffs -n after the unmount (NetBSD 1.6.2)
#   fixtures/ufs/ufsold.ls         ls -lRn of the volume
# Data are deterministic (tools/base/data.py blob). Usage: tools/make_ufs_old_netbsd.sh [outdir]
# (needs tools/nbsd162_prep.sh run once)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$(realpath -m "${1:-${BASE_OUT:-$HERE/../.base-work/ufs}}")"
JOB="$(mktemp -d /tmp/ufs-old.XXXXXX)"
mkdir -p "$OUT" "$JOB/tree"
BASE_TOOLS="$HERE/base" python3 -I - "$JOB/tree" "$JOB/tree.tar" <<'PY'
import os, sys, tarfile
sys.path.insert(0, os.environ["BASE_TOOLS"])
from data import blob
t, tarpath = sys.argv[1:3]
for d in ("d1", "d2", "d3"):
    os.makedirs(f"{t}/{d}")
for i in range(25):
    open(f"{t}/d1/f{i}", "wb").write(blob(f"old-f{i}", (i * 29 + 3) * 1024))
open(f"{t}/d2/hello.txt", "w").write("hello\n")
for i in range(120):
    open(f"{t}/d3/entry-number-{i}", "wb").write(blob(f"old-e{i}", 50 + i * 41))
os.symlink("d2/hello.txt", f"{t}/sym")
os.symlink("y" * 70, f"{t}/slow")
os.link(f"{t}/d1/f7", f"{t}/hard")
os.chmod(f"{t}/d1/f3", 0o4755)
with tarfile.open(tarpath, "w", format=tarfile.USTAR_FORMAT) as tf:
    for n in sorted(os.listdir(t)):
        tf.add(f"{t}/{n}", arcname=n)
PY
cat > "$JOB/run.sh" <<'EOS'
mkdir -p /mnt/o
echo "@@BEGIN ufsold.newfs"
newfs -I -O -b 8192 -f 1024 -c 16 -n 8 -t 8 -u 32 -k 3 -l 2 -s 49000 /dev/rwd0d 2>&1
echo "newfs exit $?"
echo "@@END ufsold.newfs"
mount -t ffs /dev/wd0d /mnt/o || exit 1
cd /mnt/o
dd if=/dev/rwd1d bs=64k 2>/dev/null | tar xpf - || exit 1
# a sparse file, an empty file, an owned file
dd if=/dev/zero of=/mnt/o/sparse bs=1k seek=2999 count=1 2>/dev/null
: > /mnt/o/empty
echo owned > /mnt/o/owned; chown 1001:2002 /mnt/o/owned
cd /
echo "@@BEGIN ufsold.ls"
ls -lRn /mnt/o
echo "@@END ufsold.ls"
umount /mnt/o || exit 1
echo "@@BEGIN ufsold.fsck"
fsck_ffs -n -f /dev/rwd0d 2>&1
echo "fsck exit $?"
echo "@@END ufsold.fsck"
EOS
python3 -I "$HERE/nbsd162_job.py" "$JOB" --disk ufsold=24 --timeout 3000
grep -q "^fsck exit 0" "$JOB/res/ufsold.fsck" && grep -q "Phase 5" "$JOB/res/ufsold.fsck" || { echo "NetBSD 1.6.2 fsck_ffs did not pass"; exit 1; }
gzip -n -9 -c "$JOB/out/ufsold.img" > "$OUT/ufsold.img.gz"
cp "$JOB/res/ufsold.newfs" "$JOB/res/ufsold.fsck" "$JOB/res/ufsold.ls" "$OUT/"
echo "ufsold: $OUT/ufsold.img.gz  (work: $JOB)"
