#!/bin/bash
# Real LVM2 images with old-style snapshots, dm-cache (cachevol and cache-pool), dm-writecache and
# dm-integrity (raid1 --raidintegrity), for tests/all/lvm_cow.rs. Same layout and rules as
# make_lvm_fixtures.sh (EXPECT: case vg lv size sha256).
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
OUT=${OUT:-$(dirname "$0")/../fixtures/lvm_cow}
mkdir -p "$OUT"; T=$(mktemp -d); : > "$OUT/EXPECT"
export LVM_SUPPRESS_FD_WARNINGS=1
CFG='devices { use_devicesfile = 0 filter = [ "a|^/dev/loop|", "r|.*|" ] } global { use_lvmetad = 0 } activation { udev_sync = 0 udev_rules = 0 verify_udev_operations = 0 monitoring = 0 }'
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
  local dev=/dev/$VG/$1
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


fill() { # device seed nbytes offset(KiB): overwrite part of an LV with deterministic data
  python3 - "$BT" "$2" "$3" <<'PY' | dd of="$1" bs=1k seek="$4" conv=notrunc status=none
import sys
sys.path.insert(0, sys.argv[1])
from data import blob
sys.stdout.buffer.write(blob(sys.argv[2], int(sys.argv[3])))
PY
}
BT="${BASE_TOOLS:-$HERE/base}"

# old-style snapshot of an origin written again afterwards (the snapshot keeps the old blocks)
newcase snap 1 64
L lvcreate -y -L 16M -n orig "$VG" >/dev/null
mkfs.ext4 -q -F -U 6c766d00-0000-4000-8000-000000000001 -E hash_seed=6c766d00-0000-4000-8000-000000000002 -d "$T/tree" "/dev/$VG/orig"
L lvcreate -y -s -L 8M -c 16k -n snap1 "$VG/orig" >/dev/null
fill "/dev/$VG/orig" cow:orig 262144 1024
L lvcreate -y -s -L 8M -c 64k -n snap2 "$VG/orig" >/dev/null
fill "/dev/$VG/orig" cow:orig2 131072 4096
fill "/dev/$VG/snap1" cow:snap 65536 2048
expect orig; expect snap1; expect snap2; finish

# dm-cache with a cache volume, writethrough and writeback (flushed on deactivation)
for mode in writethrough writeback; do
  newcase cache-$mode 2 64
  L lvcreate -y -L 16M -n slow "$VG" "${PVS[0]}" >/dev/null
  mkfs.ext4 -q -F -U 6c766d00-0000-4000-8000-000000000001 -E hash_seed=6c766d00-0000-4000-8000-000000000002 -d "$T/tree" "/dev/$VG/slow"
  L lvcreate -y -L 8M -n fast "$VG" "${PVS[1]}" >/dev/null
  L lvconvert -y --type cache --cachevol fast --cachemode $mode "$VG/slow" >/dev/null
  fill "/dev/$VG/slow" cache:$mode 524288 2048
  expect slow; finish
done
# dm-cache with a cache pool
newcase cachepool 2 64
L lvcreate -y -L 16M -n slow "$VG" "${PVS[0]}" >/dev/null
mkfs.ext4 -q -F -U 6c766d00-0000-4000-8000-000000000001 -E hash_seed=6c766d00-0000-4000-8000-000000000002 -d "$T/tree" "/dev/$VG/slow"
L lvcreate -y --type cache-pool -L 8M --poolmetadatasize 4M -n cp "$VG" "${PVS[1]}" >/dev/null
L lvconvert -y --type cache --cachepool "$VG/cp" "$VG/slow" >/dev/null
fill "/dev/$VG/slow" cache:pool 524288 2048
expect slow; finish

# dm-writecache on an SSD-type volume
newcase writecache 2 64
L lvcreate -y -L 16M -n slow "$VG" "${PVS[0]}" >/dev/null
mkfs.ext4 -q -F -U 6c766d00-0000-4000-8000-000000000001 -E hash_seed=6c766d00-0000-4000-8000-000000000002 -d "$T/tree" "/dev/$VG/slow"
L lvcreate -y -L 8M -n fast "$VG" "${PVS[1]}" >/dev/null
L lvchange -an "$VG/fast" >/dev/null
L lvconvert -y --type writecache --cachevol fast "$VG/slow" >/dev/null
fill "/dev/$VG/slow" wcache:1 524288 2048
expect slow; finish

# dm-integrity under raid1
newcase integrity 2 64
L lvcreate -y --type raid1 -m1 --raidintegrity y -L 12M -n r1i "$VG" >/dev/null
waitsync r1i || true
mkfs.ext4 -q -F -U 6c766d00-0000-4000-8000-000000000001 -E hash_seed=6c766d00-0000-4000-8000-000000000002 -d "$T/tree" "/dev/$VG/r1i"
expect r1i; finish
echo "wrote $OUT"
