# Runs in a Linux >= 6.13 VM with CONFIG_XFS_RT (Ubuntu mainline 6.19) and
# xfsprogs >= 6.14: XFS volumes with realtime GROUPS (metadir), files written by
# the kernel. Output: OUT/xfs-rtg-<n>.data|.rt|.sha|.info
#   a: metadir + reflink + rmapbt (reflinked copies in realtime groups)
#   b: metadir only (no reflink, no rmapbt)
#   c: like a, plus a file that shares 60 separate ranges of another (many
#      reference-count records: the tree gets levels)
set -x
export PATH=${XFSPROGS:-/home/claude/xfsb/inst/sbin}:$PATH
OUT=${OUT:-/tmp/aw/fixtures/rtg}  # the VM does not pass the environment: edit or pass via the script; mkdir -p $OUT
W=/mnt/rtgw; mkdir -p $W; mount -t tmpfs -o size=1200M tmpfs $W
M=/mnt/rtgm; mkdir -p $M
# compressible but position-dependent content (keeps the packed fixture small)
w() { python3 -c "
import random,sys,struct
r=random.Random(int(sys.argv[2])); n=int(sys.argv[3]); unit=r.randbytes(200)
out=bytearray()
i=0
while len(out)<n:
    out+=struct.pack('<Q',i)+unit; i+=1
open(sys.argv[1],'wb').write(bytes(out[:n]))" "$@"; }
build() {  # name mkfs-options
  n=$1; shift
  rm -f $W/*; truncate -s 300M $W/d.img; truncate -s 85M $W/r.img
  LD=$(losetup -f --show $W/d.img); LR=$(losetup -f --show $W/r.img)
  mkfs.xfs -q -f "$@" -r rtdev=$LR,rgsize=16m $LD || exit 1
  mount -o rtdev=$LR $LD $M || exit 1
  mkdir $M/rt $M/plain; xfs_io -c "chattr +t" $M/rt
  w $M/rt/big1.bin 1 6000000; w $M/rt/big2.bin 2 6000000; w $M/rt/big3.bin 3 6000000
  w $M/rt/mid.bin 4 300000; w $M/rt/tiny.bin 5 100; w $M/plain/data.bin 6 200000
  for k in $(seq 1 40); do w $M/rt/f$k.bin $((10+k)) $((k*9000+1)); done
  for k in 3 8 13 21 30; do rm $M/rt/f$k.bin; done
  w $M/rt/late.bin 99 700000
  mkdir $M/rt/sub; w $M/rt/sub/in.bin 7 90000; mkdir $M/plain/p; w $M/plain/p/x.bin 8 5000
  ln -s big1.bin $M/rt/link; echo hello > $M/plain/hello.txt
  if [ $n = a ]; then
    cp --reflink=always $M/rt/mid.bin $M/rt/mid-clone.bin
    cp --reflink=always $M/rt/big2.bin $M/rt/big2-clone.bin
    w $M/rt/mid.bin 77 300000      # rewrite of a shared file
  fi
  if [ $n = c ]; then
    cp --reflink=always $M/rt/mid.bin $M/rt/mid-clone.bin
    cp --reflink=always $M/rt/big2.bin $M/rt/big2-clone.bin
    w $M/rt/mid.bin 77 300000
    w $M/rt/part-src.bin 55 9000000
    : > $M/rt/part-clone.bin
    for k in $(seq 0 59); do
      xfs_io -c "reflink $M/rt/part-src.bin $((k*131072)) $((k*131072)) 65536" $M/rt/part-clone.bin
    done
  fi
  sync; (cd $M && find . -type f | sort | xargs sha256sum) > $W/sha
  xfs_info $M > $W/info
  umount $M; xfs_repair -n -r $LR $LD > $W/repair 2>&1 && echo REPAIR-OK
  tail -3 $W/repair
  losetup -d $LD $LR
  for f in d.img r.img; do cp --sparse=always $W/$f $OUT/xfs-rtg-$n.$([ $f = d.img ] && echo data || echo rt); done
  cp $W/sha $OUT/xfs-rtg-$n.sha; cp $W/info $OUT/xfs-rtg-$n.info
}
build a -m metadir=1,reflink=1,rmapbt=1
build b -m metadir=1,reflink=0,rmapbt=0
build c -m metadir=1,reflink=1,rmapbt=1
sync; umount $W
chmod a+r $OUT/*
echo RTG-FIXTURE-DONE
