#!/bin/bash
# Gives the zoned F2FS images the engine wrote back to a real zoned device
# (Linux null_blk, host-managed) and lets the kernel use them: fsck.f2fs,
# mount, read every file against the engine's sha256, write and delete,
# umount, fsck again. Run in the Linux VM:  /home/claude/vmtools/vmq.sh <wrapper>
# Usage: judge_f2fs_zoned.sh [workdir]   (default /tmp/f2fs-zoned-judge)
set -u
W=${1:-/tmp/f2fs-zoned-judge}
FAILS=0
bad() { echo "FAIL: $*"; FAILS=$((FAILS+1)); }
mkdir -p "$W"; cd "$W"
# The engine's images come from the ignored test zoned_judge_prepare:
#   RAWFS_JUDGE_DIR=$W cargo test --test all zoned_judge_prepare -- --ignored
for f in m.img d1.img d1.wp d1.manifest; do [ -e $f ] || { echo "missing $f"; exit 2; }; done
umount mnt 2>/dev/null; losetup -D; rmmod null_blk 2>/dev/null
modprobe null_blk nr_devices=1 zoned=1 zone_size=64 gb=2 zone_nr_conv=0 memory_backed=1 || exit 2
blkzone reset /dev/nullb0
# Back to the way the kernel names the devices.
cp --sparse=always m.img run.img
L=$(losetup -f --show run.img)
python3 - run.img "$L" <<'PY'
import sys
f = open(sys.argv[1], 'r+b')
for sb in (1024, 1024 + 4096):
    for i, n in enumerate((sys.argv[2].encode(), b'/dev/nullb0')):
        f.seek(sb + 0x899 + i * 68); f.write(n.ljust(64, b'\0'))
PY
# Every zone gets what the engine left in it, from its start up to its write pointer.
z=0
while read n; do
  if [ "$n" -gt 0 ]; then
    dd if=d1.img of=/dev/nullb0 bs=4096 skip=$((z*16384)) seek=$((z*16384)) count=$n oflag=direct conv=notrunc status=none || bad "zone $z write"
  fi
  z=$((z+1))
done < d1.wp
sync
fsck.f2fs -f --dry-run "$L" > fsck1.log 2>&1
grep -E "\[ERROR\]|\[Fail\]|\[ASSERT\]|\[FIX\]" fsck1.log && bad "fsck before the kernel"
mkdir -p mnt
dmesg -C
mount -t f2fs "$L" mnt || { bad "mount"; dmesg | tail -20; losetup -d "$L"; exit 1; }
# Read everything the engine knows about.
while IFS='|' read p size h; do
  [ -z "$p" ] && continue
  [ "$(stat -c %s "mnt$p")" = "$size" ] || bad "size of $p"
  [ "$(sha256sum "mnt$p" | cut -d' ' -f1)" = "$h" ] || bad "content of $p"
done < d1.manifest
# The kernel writes: new files, a rewrite, a delete, more than a zone of data.
head -c 20000000 /dev/urandom > mnt/kernel1.bin || bad "write 1"
head -c 90000000 /dev/urandom > mnt/kernel2.bin || bad "write 2"
cp mnt/hello.txt mnt/hello2.txt
rm -f mnt/engine/churn.bin mnt/kernel1.bin
echo more >> mnt/hello.txt
sync
S1=$(sha256sum mnt/kernel2.bin | cut -d' ' -f1)
umount mnt || bad "umount"
dmesg | grep -i "f2fs" | grep -iE "error|corrupt|inconsistent|fail" | grep -v "Magic Mismatch" && bad "kernel complaint"
fsck.f2fs -f --dry-run "$L" > fsck2.log 2>&1
grep -E "\[ERROR\]|\[Fail\]|\[ASSERT\]|\[FIX\]" fsck2.log && bad "fsck after the kernel"
mount -t f2fs -o ro "$L" mnt || bad "remount"
[ "$(sha256sum mnt/kernel2.bin | cut -d' ' -f1)" = "$S1" ] || bad "kernel2 after remount"
while IFS='|' read p size h; do
  [ -z "$p" ] && continue
  case $p in /engine/churn.bin|/hello.txt) continue;; esac
  [ "$(sha256sum "mnt$p" | cut -d' ' -f1)" = "$h" ] || bad "content of $p after the kernel's writes"
done < d1.manifest
umount mnt
losetup -d "$L"; rmmod null_blk
echo "FAILS=$FAILS"
exit $FAILS
