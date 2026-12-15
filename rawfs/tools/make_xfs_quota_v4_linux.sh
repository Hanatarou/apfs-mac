# Runs in the Linux VM: XFS V4 (crc=0) volumes with quota accounting, files
# owned by several users, groups and projects, written by the kernel. A V4
# volume cannot keep group and project quota together (one superblock field),
# so there are two: xfs-quota-v4-ug.img (user + group) and
# xfs-quota-v4-up.img (user + project).
set -x
OUT=${OUT:-/tmp/aw/fixtures}
M=/tmp/mqt4; mkdir -p $M
w() { python3 -c "import random,sys;open(sys.argv[1],'wb').write(random.Random(int(sys.argv[2])).randbytes(int(sys.argv[3])))" "$@"; }
one() { # name mountopts withproj
  local img=$OUT/xfs-quota-v4-$1.img
  rm -f $img; truncate -s 320M $img
  LD=$(losetup -f --show $img)
  mkfs.xfs -q -f -m crc=0 $LD
  mount -o $2 $LD $M || { echo MOUNT-FAILED; losetup -d $LD; return 1; }
  mkdir $M/a $M/b $M/c $M/sgid
  w $M/a/f1 1 50000; w $M/a/f2 2 7; w $M/b/f3 3 300000; w $M/c/f4 4 9000
  chown 1000:2000 $M/a/f1; chown 1001:2000 $M/a/f2; chown 5000:3000 $M/b/f3
  chgrp 2000 $M/sgid; chmod 2775 $M/sgid
  if [ "$3" = 1 ]; then
    xfs_io -c "chproj 42" $M/a/f1; xfs_io -c "chproj 43" $M/b/f3; xfs_io -c "chproj 42" $M/a/f2
    mkdir $M/proj; xfs_io -c "chproj 77" -c "chattr +P" $M/proj; w $M/proj/p1 7 20000
  fi
  echo q > $M/q
  sync; xfs_quota -x -c "report -ugpi" $M > $OUT/xfs-quota-v4-$1.info
  umount $M; xfs_repair -n $LD && echo REPAIR-OK-$1
  losetup -d $LD; chmod a+r $img
}
one ug uquota,gquota 0
one up uquota,pquota 1
echo QUOTA-V4-FIXTURE-DONE
