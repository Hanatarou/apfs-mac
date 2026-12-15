# Runs in the Linux VM: pools with more than one top-level vdev, written by
# the kernel with data spread over every vdev:
#   zfs-mv-stripe-{0,1,2}  rfmvs   three plain disks (a stripe)
#   zfs-mv-mm-{0..3}       rfmvm   two mirrors of two disks
#   zfs-mv-mix-{0..3}      rfmvx   a raidz1 of three disks plus a plain disk
#   zfs-mv-slog-{0,1}      rfmvl   one disk plus a separate log device
set -x
OUT=${OUT:-/tmp/aw/fixtures}
P=/tmp/mv; mkdir -p $P
w() { python3 -c "import random,sys;open(sys.argv[1],'wb').write(random.Random(int(sys.argv[2])).randbytes(int(sys.argv[3])))" "$@"; }
mk() { # name pool size n -> images
  local name=$1 size=$2 n=$3; L=""
  for i in $(seq 0 $((n-1))); do rm -f $OUT/zfs-mv-$name-$i.img; truncate -s $size $OUT/zfs-mv-$name-$i.img; L="$L $(losetup -f --show $OUT/zfs-mv-$name-$i.img)"; done
  echo $L
}
fill() { # mountpoint
  local m=$1
  mkdir -p $m/d; for i in $(seq 1 12); do w $m/d/f$i.bin $i $((60000 + i*10000)); done
  w $m/big.bin 99 1500000
  zfs snapshot $2@s1
  rm $m/d/f3.bin $m/d/f5.bin; w $m/d/new.bin 77 300000
  for i in $(seq 1 60); do echo "file $i" > $m/d/small$i.txt; done
  sync
}
fin() { zpool export $1; shift; for l in "$@"; do losetup -d $l; done; }
# stripe
D=$(mk stripe 160M 3); set -- $D
zpool create -f -o ashift=12 -O mountpoint=$P/s rfmvs $1 $2 $3; fill $P/s rfmvs; zpool list -v rfmvs; fin rfmvs $D
# two mirrors
D=$(mk mm 128M 4); set -- $D
zpool create -f -O mountpoint=$P/m rfmvm mirror $1 $2 mirror $3 $4; fill $P/m rfmvm; zpool list -v rfmvm; fin rfmvm $D
# raidz1 + plain disk (needs -f)
D=$(mk mix 128M 4); set -- $D
zpool create -f -O mountpoint=$P/x rfmvx raidz1 $1 $2 $3; zpool add -f rfmvx $4; fill $P/x rfmvx; zpool list -v rfmvx; fin rfmvx $D
# disk + log
D=$(mk slog 160M 3); set -- $D
zpool create -f -O mountpoint=$P/l rfmvl $1 $2 log $3; fill $P/l rfmvl; zpool list -v rfmvl; fin rfmvl $D
chmod a+r $OUT/zfs-mv-*
ls -la $OUT/zfs-mv-*
echo MV-FIXTURES-DONE
