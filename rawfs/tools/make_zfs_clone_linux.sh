# Runs in the Linux VM: zfs-w-clone.img, a pool created with the livelist
# feature off, so its clones have no live list (the engine can write into
# them), with clones, snapshots of clones, and quotas/reservations.
set -x
OUT=${OUT:-/tmp/aw/fixtures}
P=/tmp/mc; mkdir -p $P
rm -f $OUT/zfs-w-clone.img; truncate -s 256M $OUT/zfs-w-clone.img
L=$(losetup -f --show $OUT/zfs-w-clone.img)
zpool create -f -o feature@livelist=disabled -O mountpoint=$P/c rfwc $L
w() { python3 -c "import random,sys;open(sys.argv[1],'wb').write(random.Random(int(sys.argv[2])).randbytes(int(sys.argv[3])))" "$@"; }
zfs create rfwc/base;                  w $P/c/base/old.bin 11 600000; w $P/c/base/old2.bin 12 100000
zfs snapshot rfwc/base@s;              w $P/c/base/new.bin 13 50000
zfs clone rfwc/base@s rfwc/clone;      w $P/c/clone/own.bin 14 200000
zfs clone -o reservation=12M -o quota=50M rfwc/base@s rfwc/clone2; w $P/c/clone2/own.bin 15 100000
zfs snapshot rfwc/clone2@c1;           rm $P/c/clone2/old2.bin; w $P/c/clone2/own2.bin 16 70000
zfs clone rfwc/clone2@c1 rfwc/clone3;  w $P/c/clone3/own3.bin 17 60000
sync
zfs get -p -H -r -o name,property,value used,referenced,usedbydataset,usedbychildren,usedbysnapshots,reservation,quota,origin rfwc > $OUT/zfs-w-clone.props
zpool get feature@livelist rfwc
zpool export rfwc; losetup -d $L
chmod a+r $OUT/zfs-w-clone.*
echo CLONE-FIXTURE-DONE
