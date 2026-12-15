# Runs in the Linux VM (OpenZFS module): builds zfs-w-quota.img, a pool with
# quotas, reservations, refreservations, a clone and POSIX ACLs, all written
# by the kernel, plus a dump of the properties the kernel reports
# (zfs-w-quota.props). Output goes to $OUT (fixtures/).
set -x
OUT=${OUT:-/tmp/aw/fixtures}
P=/tmp/mq; mkdir -p $P
rm -f $OUT/zfs-w-quota.img; truncate -s 256M $OUT/zfs-w-quota.img
L=$(losetup -f --show $OUT/zfs-w-quota.img)
zpool create -f -O mountpoint=$P/q -O acltype=posix -O xattr=sa rfwq $L
w() { python3 -c "import random,sys;open(sys.argv[1],'wb').write(random.Random(int(sys.argv[2])).randbytes(int(sys.argv[3])))" "$@"; }
echo kept > $P/q/kept.txt
zfs create -o reservation=20M rfwq/res;        w $P/q/res/a.bin 1 300000
zfs create rfwq/res/sub;                       w $P/q/res/sub/b.bin 2 200000
zfs create -o reservation=8M rfwq/res/deep;    w $P/q/res/deep/c.bin 3 100000
zfs create -o quota=40M rfwq/quota;            w $P/q/quota/a.bin 4 400000
zfs create rfwq/quota/inner;                   w $P/q/quota/inner/i.bin 5 150000
zfs create -o refquota=12M rfwq/refq;          w $P/q/refq/a.bin 6 250000
zfs create -o refreservation=16M rfwq/refr;    w $P/q/refr/a.bin 7 500000
zfs create -o refreservation=16M rfwq/refrs;   w $P/q/refrs/a.bin 8 500000
zfs snapshot rfwq/refrs@s1;                    w $P/q/refrs/after.bin 9 100000
zfs create -o reservation=10M -o quota=30M -o refreservation=4M rfwq/all; w $P/q/all/a.bin 10 90000
# clone of a snapshot
zfs create rfwq/base;                          w $P/q/base/old.bin 11 600000; w $P/q/base/old2.bin 12 100000
zfs snapshot rfwq/base@s;                      w $P/q/base/new.bin 13 50000
zfs clone rfwq/base@s rfwq/clone;              w $P/q/clone/own.bin 14 200000
# a clone with its own snapshot after changes
zfs clone rfwq/base@s rfwq/clone2;             w $P/q/clone2/own.bin 15 100000
zfs snapshot rfwq/clone2@c1;                   rm $P/q/clone2/old2.bin; w $P/q/clone2/own2.bin 16 70000
# ACLs
zfs create rfwq/acl
mkdir $P/q/acl/d; echo x > $P/q/acl/d/f.txt; echo y > $P/q/acl/plain.txt
if command -v setfacl >/dev/null; then
  setfacl -m u:1234:rwx,g:5678:r-x,m::rwx $P/q/acl/d/f.txt
  setfacl -m u:1234:rwx,d:u:1234:rwx,d:g:5678:r-x $P/q/acl/d
else echo "NO-SETFACL"; fi
getfacl -p -R $P/q/acl > $OUT/zfs-w-quota.facl 2>&1
sync
zfs get -p -H -r -o name,property,value used,referenced,usedbydataset,usedbychildren,usedbysnapshots,usedbyrefreservation,reservation,refreservation,quota,refquota,origin rfwq > $OUT/zfs-w-quota.props
zdb -dddd rfwq 2>&1 | head -400 > $OUT/zfs-w-quota.zdb
zpool export rfwq; losetup -d $L
chmod a+r $OUT/zfs-w-quota.*
echo QUOTA-FIXTURE-DONE
