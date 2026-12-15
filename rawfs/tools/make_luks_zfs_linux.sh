# Runs in the Linux VM: a ZFS mirror of two plain image files, written by the
# kernel (the VM's kernel crypto cannot unlock LUKS keyslots, so the LUKS
# layer is added on the host by tools/luks_wrap.sh). Output, in $OUT:
#   luks-zfs-plain-{0,1}.img  luks-zfs.manifest
set -x
OUT=${OUT:-/tmp/aw/fixtures/luks}
zpool destroy -f lzp 2>/dev/null; zpool export -f lzp 2>/dev/null
P=/tmp/lz; rm -rf $P; mkdir -p $P/m
w() { python3 -c "import random,sys;open(sys.argv[1],'wb').write(random.Random(int(sys.argv[2])).randbytes(int(sys.argv[3])))" "$@"; }
# Loop devices (the pool starts at byte 0).
W=/var/tmp/lzp; mkdir -p $W   # VM-local files; copied out after the export
for i in 0 1; do rm -f $W/luks-zfs-plain-$i.img; truncate -s 100M $W/luks-zfs-plain-$i.img; done
L=""
for i in 0 1; do L="$L $(losetup -f --show $W/luks-zfs-plain-$i.img)"; done
set -- $L
zpool create -f -o ashift=12 -O mountpoint=$P/m lzp mirror $1 $2
mkdir -p $P/m/d
for i in 1 2 3 4 5 6; do w $P/m/d/f$i.bin $i $((50000 + i*7000)); done
w $P/m/big.bin 99 1200000
echo "hello mirror luks" > $P/m/d/hello.txt
sync
python3 /tmp/aw/fixtures/.zfs-work/manifest.py $P/m $OUT/luks-zfs.manifest
zpool export lzp
for l in $L; do losetup -d $l; done
for i in 0 1; do cp --sparse=always $W/luks-zfs-plain-$i.img $OUT/; done
chmod a+r $OUT/luks-zfs-plain-*
ls -la $OUT/luks-zfs-plain-*
echo LZ-DONE
