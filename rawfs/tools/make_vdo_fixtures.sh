#!/bin/bash
# Real LVM2 VDO images (`lvcreate --type vdo`: kernel dm-vdo + the user-space vdoformat), for
# tests/all/lvm_vdo.rs (`images_made_by_the_kernel_read_as_the_kernel_reads_them`).
# Needs root, a kernel with dm-vdo (CONFIG_DM_VDO, >= 6.9), losetup, lvm2 (with the `vdo` segment
# type), vdoformat/vdostats/vdoaudit from https://github.com/dm-vdo/vdo (make; install to /usr/bin,
# or set global/vdo_format_executable), mkfs.ext4/e2fsck, python3, sha256sum, gzip.
# Without any of them the script says so and does nothing.
# Output: $OUT/<case>.pv0.img.gz (the physical volume of a case) and $OUT/EXPECT, one line per
# logical volume: case vg lv size sha256 (size and hash are those of the device as the kernel
# presents it).  WORK (default: a mktemp dir) must have room for one 3.4 GB sparse image: put it
# on a tmpfs.
# Judges, every case: the data hashes of the files written (or the raw blocks read back), e2fsck -fn
# on the file system, `vdostats --verbose` shows that the dedup/compression the case asks for really
# happened (or did not), `vdoaudit` of the pool after the clean shutdown, and the device hash
# is identical before the shutdown and after a re-activation.
#
# A VDO pool cannot be small: the UDS dedup index of the smallest memory size (0.25 GB) takes
# about 2.7 GB (vdoformat: "Minimum required size for VDO volume: 2949992448 bytes" at 32 MB slabs,
# 3050655744 at 128 MB slabs), so each physical volume is ~3.4 GB (sparse: ~3 MB gzipped).
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
for t in lvm losetup dmsetup mkfs.ext4 e2fsck sha256sum gzip truncate blockdev python3 vdoformat vdostats vdoaudit mount; do
  command -v "$t" >/dev/null || { echo "skipping: $t not installed"; exit 0; }
done
[ "$(id -u)" = 0 ] || { echo "skipping: needs root (loop devices and device-mapper)"; exit 0; }
grep -qw vdo /proc/devices 2>/dev/null || modprobe dm-vdo 2>/dev/null || dmsetup targets 2>/dev/null | grep -q '^vdo' || \
  { echo "skipping: no dm-vdo in this kernel"; exit 0; }
OUT=${OUT:-$HERE/../fixtures/vdo}
mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
T=$(mktemp -d "${WORK:-${TMPDIR:-/tmp}}/vdofx.XXXXXX"); : > "$OUT/EXPECT"
BT="${BASE_TOOLS:-$HERE/base}"
export LVM_SUPPRESS_FD_WARNINGS=1
CFG='devices { use_devicesfile = 0 filter = [ "a|^/dev/loop|", "r|.*|" ] } global { use_lvmetad = 0 } activation { udev_sync = 0 udev_rules = 0 verify_udev_operations = 0 monitoring = 0 }'
L() { lvm "$1" --config "$CFG" "${@:2}"; }
LOOPS=(); VGS=()
cleanup() {
  umount "$T/mnt" 2>/dev/null || true
  for v in "${VGS[@]}"; do L vgchange -an "$v" >/dev/null 2>&1 || true; done
  dmsetup remove_all 2>/dev/null || true
  for l in "${LOOPS[@]}"; do losetup -d "$l" 2>/dev/null || true; done
  rm -rf "$T"
}
trap cleanup EXIT
fail() { echo "JUDGE FAILED: $*" >&2; exit 1; }
mkdir -p "$T/mnt"

# ---------------------------------------------------------------------------------------------
# Deterministic data (tools/base/data.py blob() is compressible; inc() below is not).
cat > "$T/vdodata.py" <<PY
import hashlib, os, sys
sys.path.insert(0, "$BT")
from data import blob
B = 4096

def inc(seed, n):
    """Incompressible: SHA-256 counter stream."""
    out = bytearray(); i = 0
    while len(out) < n:
        out += hashlib.sha256(("%s:%d" % (seed, i)).encode()).digest(); i += 1
    return bytes(out[:n])

def tree(root, manifest):
    """The file tree of the file system cases and its manifest 'sha256  path'."""
    files = {}
    dup = blob("vdo-dup", 1 << 20)
    one = blob("vdo-one", B)
    mixed = b"".join([blob("vdo-m%d" % i, 65536) if i % 4 == 0 else inc("vdo-m%d" % i, 65536) if i % 4 == 1
                      else bytes(65536) if i % 4 == 2 else dup[:65536] for i in range(16)])
    files["compress/text-a.bin"] = blob("vdo-comp-a", 3 << 20)
    files["compress/text-b.bin"] = blob("vdo-comp-b", (2 << 20) + 777)
    files["compress/small.txt"] = b"a small compressible file inside a VDO volume\n" * 40
    for k in range(4):
        files["dedup/copy%d.bin" % k] = dup
    files["dedup/same-block.bin"] = one * 256
    files["dedup/half.bin"] = dup[: 1 << 19] + blob("vdo-half", 1 << 19)
    files["incompressible/random-a.bin"] = inc("vdo-inc-a", 1500000)
    files["incompressible/random-b.bin"] = inc("vdo-inc-b", 1 << 19)
    files["zero/zeros.bin"] = bytes(1 << 20)
    files["zero/tiny-zero.bin"] = bytes(100)
    files["mixed/mixed.bin"] = mixed
    for name, data in sorted(files.items()):
        p = os.path.join(root, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
    # a sparse file with holes between data
    with open(os.path.join(root, "zero/sparse.bin"), "wb") as f:
        f.write(blob("vdo-sp", B * 3)); f.seek(5 << 20); f.write(blob("vdo-sp2", B * 2)); f.truncate(9 << 20)
    files["zero/sparse.bin"] = blob("vdo-sp", B * 3) + bytes((5 << 20) - 3 * B) + blob("vdo-sp2", B * 2) + bytes((9 << 20) - (5 << 20) - 2 * B)
    with open(manifest, "w") as m:
        for name in sorted(files):
            m.write("%s  %s\n" % (hashlib.sha256(files[name]).hexdigest(), name))

def more(root, manifest):
    """Extra files written after growing (the 'grown' case); appended to the manifest."""
    d = blob("vdo-grown", 4 << 20)
    p = os.path.join(root, "after-grow")
    os.makedirs(p, exist_ok=True)
    with open(os.path.join(p, "big.bin"), "wb") as f:
        f.write(d)
    with open(os.path.join(p, "big-copy.bin"), "wb") as f:
        f.write(d)
    with open(os.path.join(p, "random.bin"), "wb") as f:
        f.write(inc("vdo-grown-inc", 2 << 20))
    with open(manifest, "a") as m:
        m.write("%s  after-grow/big.bin\n%s  after-grow/big-copy.bin\n%s  after-grow/random.bin\n" % (
            hashlib.sha256(d).hexdigest(), hashlib.sha256(d).hexdigest(), hashlib.sha256(inc("vdo-grown-inc", 2 << 20)).hexdigest()))

def raw(dev, size):
    """Block-level writes straight to the VDO device; returns nothing, prints the model's SHA-256."""
    model = {}   # block number -> data; absent = zeros (a 1 GB bytearray does not fit the VM)
    fd = os.open(dev, os.O_RDWR)
    def put(off, data):
        assert off % B == 0 and len(data) % B == 0 and off + len(data) <= size
        os.pwrite(fd, data, off)
        for i in range(0, len(data), B):
            blk = data[i:i + B]
            if any(blk): model[(off + i) // B] = blk
            else: model.pop((off + i) // B, None)
    # one distinct block every ~3.2 MB first: touches every leaf page, so every block map root
    step = 3300000 // B * B
    for n, off in enumerate(range(B * 5, size - B, step)):
        put(off, blob("vdo-raw-sp%d" % n, B))
    put(0, blob("vdo-raw-comp", 8 << 20))                         # compressible, fragments packed
    dup = blob("vdo-raw-dup", 2 << 20)
    for off in (16 << 20, 40 << 20, 200 << 20, 777 << 20):        # four logical copies of one set of blocks
        put(off, dup)
    put(64 << 20, inc("vdo-raw-inc", 4 << 20))                    # incompressible
    put(100 << 20, bytes(1 << 20))                                # zero blocks, never mapped
    put(120 << 20, blob("vdo-raw-z", 1 << 20))                    # data, then ...
    put((120 << 20) + (256 << 10), bytes(256 << 10))              # ... zero blocks in the middle
    put(300 << 20, bytes([0xAA]) * (64 * B))                      # one block repeated 64 times
    put(40 << 20, blob("vdo-raw-cow", B))                         # overwrite a shared block (copy on write)
    put((200 << 20) + 8 * B, inc("vdo-raw-cow2", 3 * B))          # overwrite shared blocks with incompressible
    put(16 << 20, blob("vdo-raw-comp", 8 << 20)[:B])              # a block equal to one written long ago
    put(size - B, inc("vdo-raw-last", B))                         # the very last block
    os.fsync(fd); os.close(fd)
    h = hashlib.sha256(); z = bytes(B)
    for i in range(size // B): h.update(model.get(i, z))
    print(h.hexdigest())

if __name__ == "__main__":
    c = sys.argv[1]
    if c == "tree": tree(sys.argv[2], sys.argv[3])
    elif c == "more": more(sys.argv[2], sys.argv[3])
    elif c == "raw": raw(sys.argv[2], int(sys.argv[3]))
PY
D() { python3 -I "$T/vdodata.py" "$@"; }

# ---------------------------------------------------------------------------------------------
PV_MB=3400; VSX=
# newcase <name> <pool MiB> <virtual size> <lvcreate options...>: one PV, a VDO pool `vpool0` and the VDO LV `vdo0`
newcase() {
  CASE=$1; VG=vg_$1; POOL=$2; VIRT=$3; shift 3
  IMG=$T/$CASE.pv0.img; truncate -s "${PV_MB}M" "$IMG"
  PV=$(losetup -f --show "$IMG"); LOOPS+=("$PV")
  L pvcreate -ff -y "$PV" >/dev/null
  L vgcreate -s 32k "$VG" "$PV" >/dev/null; VGS+=("$VG")
  L lvcreate -y --type vdo -n vdo0 -L "${POOL}M" -V "$VIRT" --vdosettings "slab_size_mb=128 $VSX" "$@" "$VG/vpool0" >/dev/null
  LV=/dev/$VG/vdo0
  [ "$(L lvs --noheadings -o segtype "$VG/vdo0" | tr -d ' ')" = vdo ] || fail "$CASE: not a vdo segment"
}
mkfs_tree() { # mkfs.ext4 + the tree, fixed UUID/seed
  mkdir -p "$T/tree"; rm -rf "$T/tree"/*; D tree "$T/tree" "$T/manifest"
  E2FSPROGS_FAKE_TIME=1700000000 mkfs.ext4 -q -F -L vdofs -U 6c766d00-0000-4000-8000-0000000000d0 -E hash_seed=6c766d00-0000-4000-8000-0000000000d1,lazy_itable_init=0,nodiscard -d "$T/tree" "$LV"
}
# check_files: mount read-only, every file hashes as in the manifest, e2fsck is clean
check_files() {
  e2fsck -fn "$LV" >/dev/null || fail "$CASE: e2fsck"
  mount -o ro "$LV" "$T/mnt"
  ( cd "$T/mnt" && sha256sum -c --quiet "$T/manifest" ) || { umount "$T/mnt"; fail "$CASE: file hashes"; }
  [ "$(cd "$T/mnt" && find . -type f ! -path './lost+found/*' | wc -l)" = "$(wc -l < "$T/manifest")" ] || { umount "$T/mnt"; fail "$CASE: file count"; }
  umount "$T/mnt"
}
vdev() { local n; for n in $(dmsetup ls | cut -f1 | grep -- "^$VG-vpool0"); do dmsetup table "$n" | grep -q ' vdo ' && { echo "$n"; return; }; done; return 1; }
stat_of() { # name: a field of vdostats --verbose
  vdostats --verbose "$(vdev)" | sed -n "s/^ *$1 *: *//p" | head -1
}
need_stat() { # name minimum
  local v; v=$(stat_of "$1"); [ -n "$v" ] || fail "$CASE: no vdostats field $1"
  [ "$v" -ge "$2" ] || fail "$CASE: vdostats $1 = $v, wanted >= $2"
  echo "  vdostats $1 = $v"
}
need_stat_zero() { local v; v=$(stat_of "$1"); [ "$v" = 0 ] || fail "$CASE: vdostats $1 = $v, wanted 0"; echo "  vdostats $1 = 0"; }
devhash() { blockdev --flushbufs "$LV"; sha256sum < "$LV" | cut -d' ' -f1; }
# finish <expected hash or "">: record, deactivate (clean shutdown), audit, reactivate, compare, deactivate again
finish() {
  local want=$1 h1 h2 size
  size=$(blockdev --getsize64 "$LV"); sync
  h1=$(devhash)
  [ -z "$want" ] || [ "$want" = "$h1" ] || fail "$CASE: device hash $h1 differs from the model $want"
  vdostats --verbose "$(vdev)" | grep -E 'operating mode|data blocks used|logical blocks used|overhead blocks used|physical blocks|dedupe advice valid|compressed fragments written' | sed 's/^/  /'
  L vgchange -an "$VG" >/dev/null
  [ "$(dmsetup ls | grep -c "^$VG-")" = 0 ] || fail "$CASE: devices left after vgchange -an"
  audit_pool
  L vgchange -ay "$VG" >/dev/null
  h2=$(devhash)
  [ "$h1" = "$h2" ] || fail "$CASE: hash changed across a clean shutdown ($h1 / $h2)"
  [ "$(blockdev --getsize64 "$LV")" = "$size" ] || fail "$CASE: size changed"
  [ -z "$CHECK_AFTER" ] || $CHECK_AFTER
  L vgchange -an "$VG" >/dev/null
  dmsetup remove_all 2>/dev/null || true
  audit_pool
  echo "$CASE $VG vdo0 $size $h2" >> "$OUT/EXPECT"
  losetup -d "$PV"
  echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true
  gzip -${GZ:-9} -c "$IMG" > "$OUT/$CASE.pv0.img.gz"; rm -f "$IMG"
  ls -l "$OUT/$CASE.pv0.img.gz"
}
# audit_pool: vdoaudit over the (inactive) pool volume through a loop device at the PV data offset
audit_pool() {
  local off len a
  off=$(L pvs --noheadings --units b --nosuffix -o pe_start "$PV" | tr -d ' ')
  len=$(L lvs --noheadings --units b --nosuffix -o lv_size "$VG/vpool0" | tr -d ' ')
  a=0   # the pool is the first LV of the PV: its data starts at pe_start
  local lp; lp=$(losetup -f --show --offset $((off + a * 32768)) --sizelimit "$len" "$IMG") || fail "$CASE: loop for audit"
  vdoaudit "$lp" >/dev/null 2>"$T/audit.err" || { cat "$T/audit.err" >&2; losetup -d "$lp"; fail "$CASE: vdoaudit"; }
  losetup -d "$lp"
  echo "  vdoaudit clean"
}

# ----- fs: compressible, deduplicable, incompressible, zero and mixed data in an ext4 file system
if [ -z "${ONLY:-}" ] || [ "$ONLY" = fs ]; then
newcase fs 3200 512M
mkfs_tree
check_files
CHECK_AFTER=check_files
sleep 2
need_stat "data blocks used" 1
need_stat "dedupe advice valid" 1
need_stat "compressed fragments written" 1
# fewer physical blocks than the logical data: it deduplicated and compressed
LB=$(stat_of "logical blocks used"); PB=$(stat_of "data blocks used")
[ "$PB" -lt "$LB" ] || fail "fs: data blocks used $PB is not below logical blocks used $LB"
finish ""
unset CHECK_AFTER
fi

# ----- raw: block level writes (compressible, four copies, incompressible, zero blocks, copy-on-write, every block map root)
if [ -z "${ONLY:-}" ] || [ "$ONLY" = raw ]; then
newcase raw 3200 1G
MODEL=$(D raw "$LV" $((1 << 30)))
sleep 2
need_stat "compressed fragments written" 1
need_stat "dedupe advice valid" 1
finish "$MODEL"
fi

# ----- plain: compression and deduplication off (--compression n --deduplication n)
if [ -z "${ONLY:-}" ] || [ "$ONLY" = plain ]; then
newcase plain 3000 256M --compression n --deduplication n
mkfs_tree
check_files
CHECK_AFTER=check_files
sleep 1
need_stat_zero "compressed fragments written"
# (identical blocks written at the same moment are still shared by VDO's hash locks, so sharing is not asserted)
L lvs -a -o+vdo_compression,vdo_deduplication "$VG" | sed 's/^/  /'
finish ""
unset CHECK_AFTER
fi

# ----- sync: sync write policy
if [ -z "${ONLY:-}" ] || [ "$ONLY" = sync ]; then
VSX='write_policy=sync' newcase sync 3000 256M
VSX=
mkfs_tree
check_files
CHECK_AFTER=check_files
finish ""
unset CHECK_AFTER
fi

# ----- grown: the logical size and the physical size both extended after data was written
if [ -z "${ONLY:-}" ] || [ "$ONLY" = grown ]; then
newcase grown 3000 256M
mkfs_tree
check_files
umount "$T/mnt" 2>/dev/null || true
L lvextend -y -L 768M "$VG/vdo0" >/dev/null
L lvextend -y -L +256M "$VG/vpool0" >/dev/null
e2fsck -fy "$LV" >/dev/null || true
resize2fs "$LV" >/dev/null 2>&1
mount "$LV" "$T/mnt"; ( D more "$T/mnt" "$T/manifest" ); sync; umount "$T/mnt"
sleep 1
[ "$(blockdev --getsize64 "$LV")" = $((768 << 20)) ] || fail "grown: logical size"
check_files
CHECK_AFTER=check_files
finish ""
unset CHECK_AFTER
fi
echo "wrote $OUT"
