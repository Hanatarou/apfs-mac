#!/usr/bin/env bash
# Runs in the Linux VM (OpenZFS 2.3.x kernel module): zfs-w-resume.img, a pool
# `rfwr` with interrupted resumable receives (a full stream into a new name
# -> resume_* fields in the dataset; an incremental one into an existing
# filesystem -> the hidden %recv child), a finished `receive -s` (its
# datasets keep the resume_*ok flags) and a redaction bookmark with a
# redacted snapshot. Data come from tools/base/data.py blob (deterministic,
# compressible). The image is built on a tmpfs, judged there with
# `zdb -e -bcc` and a `zfs receive -A` state check on a COPY, then copied
# (sparse) to $OUT together with zfs-w-resume.props.
#
#   ZFS_BUILD=/path/to/openzfs/inst  OUT=fixtures  tools/make_zfs_resume_linux.sh
set -eux
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT=${OUT:-$HERE/../fixtures}; mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
BASE_TOOLS=${BASE_TOOLS:-$HERE/base}
if [ -n "${ZFS_BUILD:-}" ]; then
  export PATH=$ZFS_BUILD/sbin:$ZFS_BUILD/bin:$PATH LD_LIBRARY_PATH=$ZFS_BUILD/lib
  export ZPOOL_COMPAT_PATH=$ZFS_BUILD/share/zfs/compatibility.d
  grep -q '^zfs ' /proc/modules || { insmod $ZFS_BUILD/ko/spl.ko; insmod $ZFS_BUILD/ko/zfs.ko; }
fi
zpool version
W=/tmp/rfwrw; mkdir -p $W
mountpoint -q $W || mount -t tmpfs -o size=900m tmpfs $W
P=$W/m; mkdir -p $P
IMG=$W/zfs-w-resume.img
rm -f $IMG; truncate -s 256M $IMG
L=$(losetup -f --show $IMG)
w() { python3 -I -c "import sys;sys.path.insert(0,sys.argv[4]);from data import blob;open(sys.argv[1],'wb').write(blob(sys.argv[2],int(sys.argv[3])))" "$@" "$BASE_TOOLS"; }
zpool create -f -o ashift=12 -O mountpoint=$P/r rfwr $L
zfs create rfwr/src;  w $P/r/src/a.bin a21 3000000
zfs snapshot rfwr/src@s1
w $P/r/src/b.bin b22 2000000
zfs snapshot rfwr/src@s2
# a finished resumable receive
zfs send rfwr/src@s1 | zfs receive -s rfwr/done
# an interrupted full receive into a new name
zfs send rfwr/src@s2 | head -c 1500000 | zfs receive -s rfwr/full || true
# an interrupted incremental receive into the finished one
zfs send -i @s1 rfwr/src@s2 | head -c 800000 | zfs receive -s rfwr/done || true
# a redacted stream's bookmark
# (the redaction snapshot must be a snapshot of a clone of the redacted one)
zfs clone rfwr/src@s1 rfwr/rc
w $P/r/rc/a.bin a99 100000
zfs snapshot rfwr/rc@C
zfs redact rfwr/src@s1 rbook rfwr/rc@C
sync
zfs get -H -r -o name,property,value receive_resume_token rfwr > $W/zfs-w-resume.props
cat $W/zfs-w-resume.props
zfs list -r -t all -o name,type rfwr
zfs get -H -t bookmark -o name,value redact_snaps 2>&1 | head || true
zpool export rfwr; losetup -d $L
# --- judges -------------------------------------------------------------
zdb -e -p $W -bcc rfwr | tee $W/zdb.out
grep -q "No leaks" $W/zdb.out
! grep -qiE "error|mismatch" $W/zdb.out || { echo "ZDB-FAIL"; exit 1; }
# the resume state on a copy: tokens present, receive -A clears them
cp --sparse=always $IMG $W/j.img
L=$(losetup -f --show $W/j.img)
mkdir -p $W/jd; ln -sf $L $W/jd/loop   # zdb: userland path; import must use /dev (the kernel does not see the chroot)
zpool import -d /dev -f -N rfwr
for d in full done; do
  t=$(zfs get -H -o value receive_resume_token rfwr/$d)
  [ "$t" != "-" ] || { echo "NO-RESUME-TOKEN $d"; exit 1; }
done
[ "$(zfs get -H -o value receive_resume_token rfwr/src)" = "-" ]
zfs get -H -o property,value all rfwr/full | grep -E "receive_resume_token|inconsistent" || true
zfs list -H -o name rfwr/done/%recv 2>&1 || true
zfs receive -A rfwr/full
zfs receive -A rfwr/done
! zfs list -H -o name rfwr/full 2>/dev/null     # an aborted full receive removes the dataset
[ "$(zfs get -H -o value receive_resume_token rfwr/done)" = "-" ]
! zfs list -H -o name rfwr/done/%recv 2>/dev/null
zpool export rfwr; losetup -d $L
L=$(losetup -f --show $W/j.img); ln -sf $L $W/jd/loop
zdb -e -p $W/jd -bcc rfwr | tee $W/zdb2.out; losetup -d $L; grep -q "No leaks" $W/zdb2.out
echo JUDGE-OK zfs-w-resume
cp --sparse=always $IMG $OUT/zfs-w-resume.img
cp $W/zfs-w-resume.props $OUT/
chmod a+r $OUT/zfs-w-resume.*
umount $W
echo RESUME-FIXTURE-DONE
