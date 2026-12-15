#!/bin/bash
# Real LVM2 images, made by the lvm2 tools on loop devices, for the tests that
# must run without them (tests/all/lvm.rs, `images_made_by_lvm2_read_as_the_kernel_reads_them`).
# Needs root, losetup and the lvm2 tools (lvm, dmsetup), mkfs.ext4 and
# sha256sum; without any of them the script says so and does nothing.
# Output: fixtures/lvm/<case>.pv<N>.img.gz (the physical volumes of a case) and
# fixtures/lvm/EXPECT, one line per logical volume: case vg lv size sha256
# (the size and hash are those of the device the kernel presents).
set -e
for t in lvm losetup dmsetup mkfs.ext4 sha256sum gzip truncate blockdev; do
  command -v "$t" >/dev/null || { echo "skipping: $t not installed"; exit 0; }
done
[ "$(id -u)" = 0 ] || { echo "skipping: needs root (loop devices and device-mapper)"; exit 0; }
OUT=${OUT:-$(dirname "$0")/../fixtures/lvm}
mkdir -p "$OUT"; T=$(mktemp -d); : > "$OUT/EXPECT"
export LVM_SUPPRESS_FD_WARNINGS=1
CFG='devices { use_devicesfile = 0 filter = [ "a|^/dev/loop|", "r|.*|" ] } global { use_lvmetad = 0 } activation { udev_sync = 0 udev_rules = 0 verify_udev_operations = 0 }'
L() { lvm "$1" --config "$CFG" "${@:2}"; }
LOOPS=(); VGS=()
cleanup() {
  for v in "${VGS[@]}"; do L vgchange -an "$v" >/dev/null 2>&1 || true; L vgremove -ff -y "$v" >/dev/null 2>&1 || true; done
  for l in "${LOOPS[@]}"; do losetup -d "$l" 2>/dev/null || true; done
  rm -rf "$T"
}
trap cleanup EXIT

mkdir -p "$T/tree/sub"
HERE="$(cd "$(dirname "$0")" && pwd)"
python3 - "$T/tree" "${BASE_TOOLS:-$HERE/base}" <<'PY'
import sys
sys.path.insert(0, sys.argv[2])
from data import blob
open(sys.argv[1] + "/a.bin", "wb").write(blob("lvm:a", 300000))
PY
echo "inside a logical volume" > "$T/tree/sub/b.txt"

# newcase <name> <number of PVs> <PV size in MiB>
newcase() {
  CASE=$1; VG=vg_$1; PVS=(); IMGS=()
  for ((i = 0; i < $2; i++)); do
    img=$T/$CASE.pv$i.img; truncate -s "$3M" "$img"
    dev=$(losetup -f --show "$img"); LOOPS+=("$dev"); PVS+=("$dev"); IMGS+=("$img")
    L pvcreate -ff -y "$dev" >/dev/null
  done
  L vgcreate -s 32k "$VG" "${PVS[@]}" >/dev/null; VGS+=("$VG")
}
# expect <lv>: the size and hash of what the kernel presents
expect() {
  local dev=/dev/mapper/$VG-$1
  echo "$CASE $VG $1 $(blockdev --getsize64 "$dev") $(sha256sum < "$dev" | cut -d' ' -f1)" >> "$OUT/EXPECT"
}
# waitsync <lv>
waitsync() {
  for _ in $(seq 120); do
    p=$(L lvs --noheadings -o sync_percent "$VG/$1" | tr -d ' ')
    [ "$p" = "100.00" ] && return 0
    sleep 1
  done
  echo "$1 did not sync" >&2; return 1
}
# finish: everything inactive, loops detached, the images compressed
finish() {
  L vgchange -an "$VG" >/dev/null
  dmsetup remove_all 2>/dev/null || true
  for l in "${PVS[@]}"; do losetup -d "$l"; done
  for i in "${!IMGS[@]}"; do gzip -9 -c "${IMGS[$i]}" > "$OUT/$CASE.pv$i.img.gz"; rm -f "${IMGS[$i]}"; done
}

# linear across two PVs
newcase linear 2 24
L lvcreate -y -L 30M -n big "$VG" >/dev/null
mkfs.ext4 -q -F -U 6c766d00-0000-4000-8000-000000000001 -E hash_seed=6c766d00-0000-4000-8000-000000000002 -d "$T/tree" "/dev/$VG/big"
expect big; finish

# striped over two PVs, 64 KiB stripes
newcase striped 2 24
L lvcreate -y -i2 -I64 -L 16M -n st "$VG" >/dev/null
mkfs.ext4 -q -F -U 6c766d00-0000-4000-8000-000000000001 -E hash_seed=6c766d00-0000-4000-8000-000000000002 -d "$T/tree" "/dev/$VG/st"
expect st; finish

# legacy mirror with a core log
newcase mirror 2 24
L lvcreate -y --type mirror -m1 --mirrorlog core -L 12M -n mir "$VG" >/dev/null
waitsync mir
mkfs.ext4 -q -F -U 6c766d00-0000-4000-8000-000000000001 -E hash_seed=6c766d00-0000-4000-8000-000000000002 -d "$T/tree" "/dev/$VG/mir"
expect mir; finish

# raid1
newcase raid1 2 24
L lvcreate -y --type raid1 -m1 -L 12M -n r1 "$VG" >/dev/null
waitsync r1
mkfs.ext4 -q -F -U 6c766d00-0000-4000-8000-000000000001 -E hash_seed=6c766d00-0000-4000-8000-000000000002 -d "$T/tree" "/dev/$VG/r1"
expect r1; finish

# a thin pool: a thin volume with a file system, its snapshot (taken, then the
# volume written again so the two differ), and a volume over an external origin
newcase thin 1 64
L lvcreate -y -L 24M --type thin-pool -c 64k --poolmetadatasize 4M -n pool "$VG" >/dev/null
L lvcreate -y -V 12M -T "$VG/pool" -n thin1 >/dev/null
mkfs.ext4 -q -F -U 6c766d00-0000-4000-8000-000000000001 -E hash_seed=6c766d00-0000-4000-8000-000000000002 -d "$T/tree" "/dev/$VG/thin1"
L lvcreate -y -s "$VG/thin1" -n snap1 >/dev/null
L lvchange -ay -K "$VG/snap1" >/dev/null
python3 -c "import sys;sys.path.insert(0,'$HERE/base');from data import blob;sys.stdout.buffer.write(blob('lvm:thin1',131072))" | dd of="/dev/$VG/thin1" bs=64k seek=2 count=2 conv=notrunc status=none
L lvcreate -y -L 12M -n base "$VG" >/dev/null
mkfs.ext4 -q -F -U 6c766d00-0000-4000-8000-000000000001 -E hash_seed=6c766d00-0000-4000-8000-000000000002 -d "$T/tree" "/dev/$VG/base"
L lvchange -p r "$VG/base" >/dev/null
expect base
L lvchange -an "$VG/base" >/dev/null
L lvcreate -y -s --thinpool "$VG/pool" "$VG/base" -n ext1 >/dev/null
L lvchange -ay -K "$VG/ext1" >/dev/null
expect thin1; expect snap1; expect ext1; finish

# raid0, raid4, raid5 (four layouts), raid6 (three layouts) and raid10 (dm-raid)
mkraid() { # name npv type lvcreate-args...
  newcase "$1" "$2" 24
  L lvcreate -y --type "$3" "${@:4}" -n "lv_$1" "$VG" >/dev/null
  waitsync "lv_$1" || true
  mkfs.ext4 -q -F -U 6c766d00-0000-4000-8000-000000000001 -E hash_seed=6c766d00-0000-4000-8000-000000000002 -d "$T/tree" "/dev/$VG/lv_$1"
  expect "lv_$1"; finish
}
mkraid raid0 3 raid0 -i3 -I64 -L 18M
mkraid raid4 3 raid4 -i2 -I64 -L 12M
mkraid raid5ls 4 raid5_ls -i3 -I64 -L 12M
mkraid raid5la 4 raid5_la -i3 -I64 -L 12M
mkraid raid5rs 3 raid5_rs -i2 -I32 -L 12M
mkraid raid5ra 3 raid5_ra -i2 -I64 -L 12M
mkraid raid6zr 5 raid6_zr -i3 -I64 -L 12M
mkraid raid6nr 5 raid6_nr -i3 -I64 -L 12M
mkraid raid6nc 5 raid6_nc -i3 -I64 -L 12M
mkraid raid10 4 raid10 -i2 -m1 -I64 -L 12M
echo "wrote $OUT"
