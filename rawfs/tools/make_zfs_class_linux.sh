# Runs in the Linux VM: a pool with allocation classes, written by the
# kernel (metadata and small blocks on the special vdev, the dedup table on
# the dedup vdev):
#   zfs-cl-{0,1,2}  rfcl  one disk, a special vdev and a dedup vdev
set -x
OUT=${OUT:-/tmp/aw/fixtures}
P=/tmp/cl; mkdir -p $P
w() { python3 -c "import random,sys;open(sys.argv[1],'wb').write(random.Random(int(sys.argv[2])).randbytes(int(sys.argv[3])))" "$@"; }
L=""
for i in 0 1 2; do rm -f $OUT/zfs-cl-$i.img; truncate -s 160M $OUT/zfs-cl-$i.img; L="$L $(losetup -f --show $OUT/zfs-cl-$i.img)"; done
set -- $L
zpool create -f -o ashift=12 -O mountpoint=$P/m -O special_small_blocks=16K rfcl $1 special $2 dedup $3
mkdir -p $P/m/d
for i in $(seq 1 12); do w $P/m/d/f$i.bin $i $((60000 + i*10000)); done
w $P/m/big.bin 99 1500000
for i in $(seq 1 40); do echo "small file $i" > $P/m/d/small$i.txt; done
zfs snapshot rfcl@s1
rm $P/m/d/f3.bin; w $P/m/d/new.bin 77 300000
sync
zpool list -v rfcl
cp /tmp/aw/fixtures/.zfs-work/manifest.py /tmp/cl/ 2>/dev/null
python3 /tmp/aw/fixtures/.zfs-work/manifest.py $P/m $OUT/zfs-cl.manifest
zpool export rfcl; for l in $L; do losetup -d $l; done
chmod a+r $OUT/zfs-cl-*
ls -la $OUT/zfs-cl-*
echo CL-DONE
