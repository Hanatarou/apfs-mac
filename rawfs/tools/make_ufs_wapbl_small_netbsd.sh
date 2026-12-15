#!/usr/bin/env bash
# Makes the NetBSD WAPBL fixtures with a log under 128 KiB inside a real
# NetBSD 10.2 VM (newfs, the NetBSD kernel with `mount -o log`, NetBSD's own
# fsck_ffs as the judge):
#   fixtures/ufs/wapbl_small.img.gz        UFS2, a 64 KiB WAPBL log inside the
#                                          file system, cleanly unmounted (log empty)
#   fixtures/ufs/wapbl_small_dirty.img.gz  same layout; the VM is killed by qemu
#                                          (host side) in the middle of a burst
#                                          of changes, after a file was deleted
#                                          while still open (the log lists the
#                                          unlinked inode): a real crash image
#   fixtures/ufs/wapbl_small*.{dumpfs,fsck,newfs,tunefs,manifest}  sidecars
#
# Why 64 KiB: the kernel (sys/kern/vfs_wapbl.c wapbl_start) refuses a log with
# `count * blksize < MAXPHYS` (MAXPHYS = 64 KiB), so 64 KiB is the smallest log
# NetBSD mounts. `tunefs -l 65536` stores the size (sblock.fs_journallocs[
# UFS_WAPBL_INFS_COUNT] + UFS_WAPBL_FLAGS_CREATE_LOG; tunefs.c change_log_info
# has no minimum) and ffs_wapbl.c wapbl_find_log_start honours a fixed size
# exactly (fixedsize = 1: desired_blks = logsize / fs_bsize, no 1 MiB minimum:
# UFS_WAPBL_MIN_JOURNAL_SIZE only applies when no size was given).
# Data are deterministic (tools/base/data.py blob), not /dev/urandom.
# Usage: tools/make_ufs_wapbl_small_netbsd.sh [outdir]
#   needs tools/nbsd_job.py and tools/nbsd_prep_live.sh (run once) from the
#   main tree (NBSD_TOOLS=dir overrides where they are looked up).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
NT="${NBSD_TOOLS:-$HERE}"; [ -f "$NT/nbsd_job.py" ] || NT=/home/claude/src/tools
OUT="$(realpath -m "${1:-${BASE_OUT:-$HERE/../.base-work/ufs}}")"
JOB="$(mktemp -d /tmp/ufs-wapbl-small.XXXXXX)"
mkdir -p "$OUT" "$JOB/tree"
BASE_TOOLS="$HERE/base" python3 -I - "$JOB/tree" <<'PY'
import os, sys
sys.path.insert(0, os.environ["BASE_TOOLS"])
from data import blob
t = sys.argv[1]
for d in ("d1", "d2", "d4", "links"):
    os.makedirs(f"{t}/{d}")
for i in range(20):
    open(f"{t}/d1/f{i}", "wb").write(blob(f"wapbls-f{i}", (i * 7 + 3) * 1024))
open(f"{t}/d2/hello.txt", "w").write("hello\n")
open(f"{t}/d2/keep.txt", "w").write("kept\n")
for i in range(60):
    open(f"{t}/d4/entry-with-a-rather-long-name-number-{i}", "wb").write(blob(f"wapbls-e{i}", 100 + i * 37))
os.symlink("../d2/hello.txt", f"{t}/links/sym")
os.symlink("x" * 100, f"{t}/links/slow")
os.link(f"{t}/d1/f5", f"{t}/links/hard")
PY
cat > "$JOB/run.sh" <<'EOS'
cd /job
mkdir -p /job/res /mnt/w
populate() { # populate MOUNTPOINT
  ( cd /job/tree && tar cf - . ) | ( cd $1 && tar xpf - )
  mkdir $1/misc
  : > $1/misc/empty
  echo owned > $1/misc/owned; chown 1001:2002 $1/misc/owned
}
judge() { # judge NAME DEVICE: fsck_ffs -n must report a clean volume
  echo "@@BEGIN $1.fsck"; fsck_ffs -n -f $2 > /job/res/$1.fsck.txt 2>&1; echo "fsck exit $?" >> /job/res/$1.fsck.txt
  cat /job/res/$1.fsck.txt; echo "@@END $1.fsck"
  grep -q "^fsck exit 0" /job/res/$1.fsck.txt && grep -q "Phase 5" /job/res/$1.fsck.txt || { echo JUDGE-FAILED $1; exit 1; }
}
mkvol() { # mkvol NAME RDEV DEV
  newfs -O 2 $2 > /job/res/$1.newfs 2>&1 || { cat /job/res/$1.newfs; exit 1; }
  echo "@@BEGIN $1.tunefs"; tunefs -l 65536 $2 2>&1; echo "@@END $1.tunefs"
  mount -t ffs -o log $3 /mnt/w || { echo MOUNT-FAILED $1; exit 1; }
}

# ---- 1. the clean volume on wd2 ----------------------------------------
mkvol wapbl_small /dev/rwd2a /dev/wd2a
populate /mnt/w
sync; sleep 2
echo "@@BEGIN wapbl_small.manifest"
( cd /mnt/w && find . -mindepth 1 | sort | while read p; do stat -f '%HT|%N|%Mp%Lp|%u|%g|%z|%l' "$p"; done
  find . -type f | sort | while read p; do cksum -a sha256 "$p"; done )
echo "@@END wapbl_small.manifest"
echo "@@BEGIN wapbl_small.dumpfs"; dumpfs -s /dev/rwd2a | egrep 'wapbl|journal|^flags|magic|format|bsize|size'; echo "@@END wapbl_small.dumpfs"
umount /mnt/w
judge wapbl_small /dev/rwd2a
echo "@@BEGIN wapbl_small.dumpfs2"; dumpfs -s /dev/rwd2a | egrep 'wapbl|journal|^flags|clean'; echo "@@END wapbl_small.dumpfs2"

# ---- 2. the crash volume on wd3 -----------------------------------------
mkvol wapbl_small_dirty /dev/rwd3a /dev/wd3a
populate /mnt/w
sync; sleep 3
# a file deleted while still open: its inode stays on the log's unlinked list
exec 3< /mnt/w/d2/hello.txt
rm /mnt/w/d2/hello.txt
sync
# a burst of changes; the VM is killed (host side) in the middle of it
(
  mkdir /mnt/w/burst
  i=0; while [ $i -lt 300 ]; do
    echo "burst $i" > /mnt/w/burst/g$i
    [ $((i % 7)) = 0 ] && mkdir /mnt/w/burst/dir$i
    [ $((i % 5)) = 0 ] && mv /mnt/w/burst/g$i /mnt/w/burst/h$i
    [ $((i % 11)) = 0 ] && rm -f /mnt/w/d4/entry-with-a-rather-long-name-number-$i
    i=$((i+1))
  done
) &
sleep 5
printf '@@CRA%s\n' SH
sleep 600
EOS
python3 -I "$NT/nbsd_job.py" "$JOB" --disk wapbl_small=64 --disk wapbl_small_dirty=64 --timeout 3000 || true
ls -l "$JOB/out" "$JOB/res"
cp "$JOB"/res/*.* "$OUT"/ 2>/dev/null || true
for n in wapbl_small wapbl_small_dirty; do gzip -n -9 -c "$JOB/out/$n.img" > "$OUT/$n.img.gz"; done
echo "job folder: $JOB"
