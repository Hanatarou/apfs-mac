#!/bin/bash
# make_test_images_apfs.sh — APFS fixtures for tests/all/apfs_*.rs.
#
#   fixtures/apfs-mac/*.bin        containers made by macOS (test data of the
#                                  dissect.apfs project, AGPL; downloaded,
#                                  never shipped): compression, encryption,
#                                  snapshots, case variants, corrupt
#                                  checkpoints, a 512 MiB file.
#   fixtures/apfs-kernel-*.img     containers made by mkapfs and filled by the
#                                  linux-apfs-rw kernel module in the Linux VM,
#                                  with a JSON manifest of what they hold.
#
# Usage: tools/make_test_images_apfs.sh [mac] [kernel]   (default: both)
set -e
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
FIX="${BASE_OUT:-$ROOT/.base-work/apfs}"
TOOLS="${BASE_TOOLS:-$ROOT/tools/base}"
mkdir -p "$FIX"
want() { [ $# -eq 0 ] || [[ " $* " == *" $1 "* ]]; }
WHAT="${*:-kernel}"

if [ -z "$WHAT" ] || [[ " $WHAT " == *" mac "* ]]; then
  URL=https://media.githubusercontent.com/media/fox-it/dissect.apfs/main/tests/_data
  for f in case_insensitive case_sensitive case_insensitive_beta case_sensitive_beta \
           encrypted snapshot large jhfs_converted corrupt; do
    [ -s "$FIX/apfs-mac/$f.bin" ] && continue
    curl -sSfL "$URL/$f.bin.gz" | gunzip > "$FIX/apfs-mac/$f.bin.tmp" \
      && mv "$FIX/apfs-mac/$f.bin.tmp" "$FIX/apfs-mac/$f.bin" \
      || { rm -f "$FIX/apfs-mac/$f.bin.tmp"; echo "could not fetch $f"; }
  done
fi

if [ -z "$WHAT" ] || [[ " $WHAT " == *" kernel "* ]]; then
  JOB=$(mktemp -d /tmp/apfsfix.XXXXXX)
  cp "$ROOT/tools/apfs_manifest.py" "$JOB/manifest.py"
  cat > "$JOB/populate.py" <<'PY'
# Fills a mounted APFS volume (the manifest is made by manifest.py).
import os, sys, stat
sys.path.insert(0, "@TOOLS@")
from data import blob
top = sys.argv[1]
def data(n): return blob("apfs-%d" % n, n)
def w(p, b):
    with open(os.path.join(top, p), "wb") as f: f.write(b)
os.makedirs(os.path.join(top, "dir/sub/deeper/deepest"))
for n in (0, 1, 100, 4095, 4096, 4097, 65536, 1000000):
    w(f"dir/size_{n}", data(n))
w("dir/sub/deeper/deepest/leaf.txt", b"deep leaf\n")
w("big.bin", blob("apfs-big", 20 << 20))
with open(os.path.join(top, "sparse.bin"), "wb") as f:
    f.write(b"A" * 5000); f.seek(8 << 20); f.write(b"B" * 3000); f.truncate(12 << 20)
os.makedirs(os.path.join(top, "many"))
for i in range(3000):
    w(f"many/file_{i:05d}_{'x' * (i % 40)}", f"{i}\n".encode())
for name in ["café", "caféx", "Ünïcödé", "日本語のファイル", "ẞig", "\U0001F600 smile", "ﬁ ligature", "Ωmega"]:
    w(name, name.encode())
w("hard_a", b"linked content\n")
os.link(os.path.join(top, "hard_a"), os.path.join(top, "dir/hard_b"))
os.link(os.path.join(top, "hard_a"), os.path.join(top, "dir/sub/hard_c"))
os.symlink("dir/size_100", os.path.join(top, "link_rel"))
os.symlink("/nonexistent/" + "t" * 900, os.path.join(top, "link_long"))
os.mkfifo(os.path.join(top, "fifo"))
os.mknod(os.path.join(top, "chardev"), 0o644 | stat.S_IFCHR, os.makedev(1, 3))
w("xattrs", b"has attributes\n")
os.setxattr(os.path.join(top, "xattrs"), "osx.small", b"small value")
os.setxattr(os.path.join(top, "xattrs"), "osx.large", data(20000))
os.setxattr(os.path.join(top, "dir"), "osx.on_dir", b"dir attribute")
os.chmod(os.path.join(top, "dir/size_1"), 0o4751)
os.chown(os.path.join(top, "dir/size_100"), 1234, 5678)
os.makedirs(os.path.join(top, "empty_dir"))
PY
  sed -i "s#@TOOLS@#$TOOLS#" "$JOB/populate.py"
  cat > "$JOB/guest.sh" <<GUEST
set -x
cd $JOB
MK=/home/claude/ref/apfs/apfsprogs/mkapfs/mkapfs
CK=/home/claude/ref/apfs/apfsprogs/apfsck/apfsck
for v in ci:"" cs:"-s" csz:"-s -z"; do
  name=\${v%%:*}; opts=\${v#*:}
  img=$FIX/apfs-kernel-\$name.img
  rm -f \$img; truncate -s 256M \$img
  \$MK -L "Kernel \$name" \$opts \$img
  mkdir -p /mnt/a
  mount -o loop,readwrite -t apfs \$img /mnt/a
  python3 populate.py /mnt/a
  python3 manifest.py /mnt/a $FIX/apfs-kernel-\$name.tsv
  umount /mnt/a
  \$CK -w \$img; echo "apfsck \$name: \$?"
done
GUEST
  /home/claude/vmtools/linux_job.sh "$JOB/guest.sh" 2>&1 | tail -40
  rm -rf "$JOB"
fi
