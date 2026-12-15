# Runs in the Linux VM: an XFS V5 volume with user, group and project quota
# accounting, files owned by several users, groups and projects, written by
# the kernel. Output: xfs-quota-ugp.img (+ .info).
set -x
OUT=${OUT:-/tmp/aw/fixtures}
M=/tmp/mqt; mkdir -p $M
img=$OUT/xfs-quota-ugp.img
rm -f $img; truncate -s 320M $img
LD=$(losetup -f --show $img)
mkfs.xfs -q -f -m reflink=0 $LD
mount -o uquota,gquota,pquota $LD $M
w() { python3 -c "import random,sys;open(sys.argv[1],'wb').write(random.Random(int(sys.argv[2])).randbytes(int(sys.argv[3])))" "$@"; }
mkdir $M/a $M/b $M/c
w $M/a/f1 1 50000; w $M/a/f2 2 7; w $M/b/f3 3 300000; w $M/c/f4 4 9000
chown 1000:2000 $M/a/f1; chown 1001:2000 $M/a/f2; chown 5000:3000 $M/b/f3
xfs_io -c "chproj 42" $M/a/f1; xfs_io -c "chproj 43" $M/b/f3; xfs_io -c "chproj 42" $M/a/f2
echo q > $M/q
mkdir $M/proj $M/sgid
xfs_io -c "chproj 77" -c "chattr +P" $M/proj
chgrp 2000 $M/sgid; chmod 2775 $M/sgid
w $M/proj/p1 7 20000
sync; xfs_quota -x -c "report -ugpi" $M > $OUT/xfs-quota-ugp.info
umount $M; xfs_repair -n $LD && echo REPAIR-OK
losetup -d $LD
chmod a+r $img
echo QUOTA-FIXTURE-DONE
