#!/usr/bin/env bash
# Makes the NetBSD WAPBL fixtures inside a real NetBSD 10.2 VM (newfs, the
# NetBSD kernel with `mount -o log`, NetBSD's own fsck_ffs as the judge):
#   fixtures/ufs/wapbl.img.gz        UFS2, WAPBL log inside the file system
#                                    (the kernel creates it at the first `-o log`
#                                    mount), cleanly unmounted: the log is empty.
#   fixtures/ufs/wapbl_dirty.img.gz  the same layout, but the VM is killed (qemu,
#                                    host side) while a burst of changes runs:
#                                    a real crash image whose log holds committed
#                                    transactions to replay.
#   fixtures/ufs/wapbl.manifest      what NetBSD saw in the clean volume
#   fixtures/ufs/wapbl.fsck, wapbl_dirty.fsck   fsck_ffs -n output (judge)
# Data are deterministic (tools/base/data.py blob), not /dev/urandom.
# Usage: tools/make_ufs_wapbl_netbsd.sh [outdir]   (needs tools/nbsd_prep_live.sh run once)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$(realpath -m "${1:-${BASE_OUT:-$HERE/../.base-work/ufs}}")"
JOB="$(mktemp -d /tmp/ufs-wapbl.XXXXXX)"
mkdir -p "$OUT" "$JOB/tree"
BASE_TOOLS="$HERE/base" python3 -I - "$JOB/tree" <<'PY'
import os, sys
sys.path.insert(0, os.environ["BASE_TOOLS"])
from data import blob
t = sys.argv[1]
for d in ("d1", "d2", "d4", "links"):
    os.makedirs(f"{t}/{d}")
for i in range(20):
    open(f"{t}/d1/f{i}", "wb").write(blob(f"wapbl-f{i}", (i * 31 + 3) * 1024))
open(f"{t}/d2/hello.txt", "w").write("hello\n")
for i in range(150):
    open(f"{t}/d4/entry-with-a-rather-long-name-number-{i}", "wb").write(blob(f"wapbl-e{i}", 100 + i * 37))
os.symlink("../d2/hello.txt", f"{t}/links/sym")
os.symlink("x" * 100, f"{t}/links/slow")
os.link(f"{t}/d1/f5", f"{t}/links/hard")
PY
cat > "$JOB/run.sh" <<'EOS'
cd /job
mkdir -p /job/res /mnt/w
populate() { # populate MOUNTPOINT
  ( cd /job/tree && tar cf - . ) | ( cd $1 && tar xpf - )
  # sparse file, empty file, 255-character name, owners and modes
  mkdir $1/misc
  dd if=/dev/zero of=$1/misc/sparse bs=1 count=0 seek=3000000 2>/dev/null
  printf 'middle' | dd of=$1/misc/sparse bs=1 seek=1500000 conv=notrunc 2>/dev/null
  : > $1/misc/empty
  : > $1/misc/$(printf 'n%.0s' $(seq 255))
  echo owned > $1/misc/owned; chown 1001:2002 $1/misc/owned
  echo suid > $1/misc/suid; chmod 4755 $1/misc/suid
}
judge() { # judge NAME DEVICE: fsck_ffs -n must report a clean volume
  echo "@@BEGIN $1.fsck"; fsck_ffs -n -f $2 > /job/res/$1.fsck.txt 2>&1; echo "fsck exit $?" >> /job/res/$1.fsck.txt
  cat /job/res/$1.fsck.txt; echo "@@END $1.fsck"
  grep -q "^fsck exit 0" /job/res/$1.fsck.txt && grep -q "Phase 5" /job/res/$1.fsck.txt || { echo JUDGE-FAILED $1; exit 1; }
}

# ---- 1. the clean volume on wd2 --------------------------------------
newfs -O 2 /dev/rwd2a > /job/res/wapbl.newfs 2>&1 || { cat /job/res/wapbl.newfs; exit 1; }
mount -t ffs -o log /dev/wd2a /mnt/w || exit 1
populate /mnt/w
sync; sleep 2
echo "@@BEGIN wapbl.manifest"
( cd /mnt/w && find . -mindepth 1 | sort | while read p; do stat -f '%HT|%N|%Mp%Lp|%u|%g|%z|%l' "$p"; done
  find . -type f | sort | while read p; do cksum -a sha256 "$p"; done )
echo "@@END wapbl.manifest"
echo "@@BEGIN wapbl.dumpfs"; dumpfs -s /dev/rwd2a | egrep 'wapbl|^flags|magic|format|size'; echo "@@END wapbl.dumpfs"
umount /mnt/w
judge wapbl /dev/rwd2a
echo "@@BEGIN wapbl.dumpfs2"; dumpfs -s /dev/rwd2a | egrep 'wapbl|^flags|clean'; echo "@@END wapbl.dumpfs2"

# ---- 2. the crash volume on wd3 ---------------------------------------
newfs -O 2 /dev/rwd3a > /job/res/wapbl_dirty.newfs 2>&1 || { cat /job/res/wapbl_dirty.newfs; exit 1; }
mount -t ffs -o log /dev/wd3a /mnt/w || exit 1
populate /mnt/w
sync; sleep 3
# a burst of changes; the VM is killed (host side) in the middle of it
(
  mkdir /mnt/w/burst
  i=0; while [ $i -lt 400 ]; do
    echo "burst $i" > /mnt/w/burst/g$i
    [ $((i % 7)) = 0 ] && mkdir /mnt/w/burst/dir$i
    [ $((i % 5)) = 0 ] && mv /mnt/w/burst/g$i /mnt/w/burst/h$i
    [ $((i % 11)) = 0 ] && rm -f /mnt/w/d4/entry-with-a-rather-long-name-number-$i
    i=$((i+1))
  done
) &
sleep 6
printf '@@CRA%s\n' SH
sleep 600
EOS
python3 -I "$HERE/nbsd_job.py" "$JOB" --disk wapbl=64 --disk wapbl_dirty=64 --timeout 3000 || true
ls -l "$JOB/out" "$JOB/res"
cp "$JOB"/res/* "$OUT"/ 2>/dev/null || true
echo "job folder: $JOB"
