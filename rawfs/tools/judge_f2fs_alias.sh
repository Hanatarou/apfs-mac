#!/bin/bash
# The kernel mounts a device_alias volume written by the engine, reads every
# file against the engine's sha256, writes and deletes, and fsck.f2fs (git)
# stays clean. Run in the VM (vm2): linux_job.sh judge_f2fs_alias.sh [dir]
# Prepare: F2FS_JUDGE_DIR=$W cargo test --test all f2fs_alias_judge_prepare -- --ignored
set -u
W=${1:-/tmp/fj}; FAILS=0
bad() { echo "FAIL: $*"; FAILS=$((FAILS+1)); }
T=/home/claude/f2fsb/inst/sbin
cd "$W" || exit 2
modprobe f2fs; mkdir -p mnt; umount mnt 2>/dev/null; losetup -D
cp --sparse=always m.img run.img; cp --sparse=always d1.img rund.img
L0=$(losetup -f --show run.img); L1=$(losetup -f --show rund.img)
python3 - run.img "$L0" "$L1" <<'PY'
import sys
f = open(sys.argv[1], 'r+b')
for sb in (1024, 1024 + 4096):
    for i, n in enumerate(sys.argv[2:4]):
        f.seek(sb + 0x899 + i * 68); f.write(n.encode().ljust(64, b'\0'))
PY
umount mnt 2>/dev/null
mount -t f2fs "$L0" mnt || { dmesg | tail -5; bad mount; echo FAILS=$FAILS; exit 1; }
while read h p; do [ "$(sha256sum mnt$p | cut -d' ' -f1)" = "$h" ] || bad "hash $p"; done < sums.txt
ls -l mnt | head -5
head -c 12000000 /dev/urandom > mnt/d/kernel.bin; rm mnt/d/f3; sync
umount mnt || bad umount
mount -t f2fs "$L0" mnt || bad remount; ls mnt/d | wc -l; umount mnt
$T/fsck.f2fs -f --dry-run "$L0" > fsck.log 2>&1; grep -E "\[ERROR\]|\[Fail\]|\[ASSERT\]|\[FIX\]" fsck.log && bad fsck; grep -q "other corrupted bugs" fsck.log || { tail -5 fsck.log; bad "fsck did not finish"; }
losetup -d "$L0" "$L1"
echo FAILS=$FAILS
