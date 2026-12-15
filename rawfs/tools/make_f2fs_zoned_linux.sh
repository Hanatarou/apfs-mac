#!/bin/bash
# Makes an F2FS volume on a zoned device (Linux null_blk, host-managed, 32
# zones of 64 MiB, memory backed) plus a regular device for the metadata
# (mkfs.f2fs -m -c), puts a tree on it with the kernel, unmounts and stores:
#   $OUT/f2fs-zoned.meta.img   the regular device (128 MiB: metadata and one section)
#   $OUT/f2fs-zoned.dev1.img   the zoned device as a file (2 GiB, sparse)
#   $OUT/f2fs-zoned.wp         write pointer of each zone, in 4 KiB blocks
#   $OUT/f2fs-zoned.manifest   path, type, size, sha256 of what the kernel wrote
# Needs root, null_blk, loop, mkfs.f2fs >= 1.16, blkzone. Run inside the VM:
#   /home/claude/vmtools/vmq.sh tools/make_f2fs_zoned_linux.sh OUTDIR
set -e
OUT=$(realpath -m "${1:?output directory}")
mkdir -p "$OUT"
W=$(mktemp -d /tmp/f2z.XXXXXX)
umount /tmp/f2z.*/mnt 2>/dev/null || true
losetup -D 2>/dev/null || true
rmmod null_blk 2>/dev/null || true
modprobe null_blk nr_devices=1 zoned=1 zone_size=64 gb=2 zone_nr_conv=0 memory_backed=1
truncate -s ${META_MIB:-128}M "$W/meta.img"
L=$(losetup -f --show "$W/meta.img")
mkfs.f2fs -q -f -m -c /dev/nullb0 "$L"
mkdir -p "$W/mnt"
mount -t f2fs "$L" "$W/mnt"
python3 - "$W/mnt" <<'PY'
import os, sys, random
r = sys.argv[1]
def w(p, n, seed):
    random.seed(seed)
    os.makedirs(os.path.dirname(os.path.join(r, p)), exist_ok=True)
    with open(os.path.join(r, p), "wb") as f:
        f.write(random.randbytes(n))
w("hello.txt", 11, 1)
w("small/a.bin", 3000, 2)
w("small/b.bin", 70000, 3)
w("big/one.bin", 5_000_000, 4)
w("big/two.bin", 12_000_000, 5)
for i in range(40):
    w(f"many/f{i:02}.bin", 1000 + 777 * i, 100 + i)
os.symlink("hello.txt", os.path.join(r, "link"))
PY
sync
umount "$W/mnt"
losetup -d "$L"
cp --sparse=always "$W/meta.img" "$OUT/f2fs-zoned.meta.img"
blkzone report /dev/nullb0 | sed -n 's/.*wptr 0x\([0-9a-f]*\).*/\1/p' | while read h; do echo $(( 0x$h / 8 )); done > "$OUT/f2fs-zoned.wp"
# Only the written part of each zone (the rest of the file is a hole).
rm -f "$OUT/f2fs-zoned.dev1.img"; truncate -s 2G "$OUT/f2fs-zoned.dev1.img"
z=0
while read n; do
  [ "$n" -gt 0 ] && dd if=/dev/nullb0 of="$OUT/f2fs-zoned.dev1.img" bs=4096 skip=$((z*16384)) seek=$((z*16384)) count=$n conv=notrunc status=none
  z=$((z+1))
done < "$OUT/f2fs-zoned.wp"
# What the kernel sees: mount a copy and list it.
L=$(losetup -f --show "$OUT/f2fs-zoned.meta.img")
mount -t f2fs -o ro "$L" "$W/mnt"
( cd "$W/mnt" && find . -mindepth 1 | sort | while read p; do
    t=$(stat -c %F "$p"); s=$(stat -c %s "$p")
    if [ -f "$p" ]; then h=$(sha256sum "$p" | cut -d' ' -f1); elif [ -L "$p" ]; then h=$(readlink "$p"); else h=-; fi
    echo "$p|$t|$s|$h"
  done ) > "$OUT/f2fs-zoned.manifest"
umount "$W/mnt"; losetup -d "$L"
rmmod null_blk
rm -rf "$W"
echo done
