# Runs in the Linux VM: XFS volumes with a realtime device, files written by
# the kernel into realtime and ordinary folders. Output: xfs-rt-<n>.data,
# xfs-rt-<n>.rt and xfs-rt-<n>.sha (sha256 of every file).
set -x
OUT=${OUT:-/tmp/aw/fixtures}
M=/tmp/mrt; mkdir -p $M
w() { python3 -c "import random,sys;open(sys.argv[1],'wb').write(random.Random(int(sys.argv[2])).randbytes(int(sys.argv[3])))" "$@"; }
build() {  # name rextsize
  n=$1
  rm -f $OUT/xfs-rt-$n.*; truncate -s 300M $OUT/xfs-rt-$n.data; truncate -s 48M $OUT/xfs-rt-$n.rt
  LD=$(losetup -f --show $OUT/xfs-rt-$n.data); LR=$(losetup -f --show $OUT/xfs-rt-$n.rt)
  mkfs.xfs -q -f -m reflink=0 -r rtdev=$LR,extsize=$2 $LD
  mount -o rtdev=$LR $LD $M
  mkdir $M/rt $M/plain; xfs_io -c "chattr +t" $M/rt
  w $M/rt/big.bin 1 1500000; w $M/rt/mid.bin 2 300000; w $M/rt/tiny.bin 3 100; w $M/plain/data.bin 4 200000
  for k in $(seq 1 30); do w $M/rt/f$k.bin $((10+k)) $((k*7000+1)); done
  for k in 3 8 13 21; do rm $M/rt/f$k.bin; done
  w $M/rt/late.bin 99 400000
  mkdir $M/rt/sub; w $M/rt/sub/in.bin 5 90000; mkdir $M/plain/p; w $M/plain/p/x.bin 6 5000
  ln -s big.bin $M/rt/link; echo hello > $M/plain/hello.txt
  sync; (cd $M && find . -type f | sort | xargs sha256sum) > $OUT/xfs-rt-$n.sha
  xfs_info $M > $OUT/xfs-rt-$n.info
  umount $M; xfs_repair -n -r $LR $LD && echo REPAIR-OK
  losetup -d $LD $LR
}
build a 4k
build b 64k
chmod a+r $OUT/xfs-rt-*
echo RT-FIXTURE-DONE
