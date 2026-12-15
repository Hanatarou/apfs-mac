set -e
OUT=/tmp/gen/xfs; mkdir -p $OUT /tmp/xq
img=$OUT/xfs-quota.img
rm -f $img; truncate -s 300M $img
mkfs.xfs -q -f $img
mount -o loop,uquota $img /tmp/xq
echo q > /tmp/xq/q
umount /tmp/xq
xfs_repair -n $img >/dev/null 2>&1 && echo "quota repair clean" || echo "quota REPAIR COMPLAINS"
