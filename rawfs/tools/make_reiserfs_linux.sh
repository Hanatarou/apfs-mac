# Runs in a Linux VM with the reiserfs module (kernel up to 6.12) and
# reiserfsprogs: ReiserFS 3.6 and 3.5 volumes written by the kernel driver.
# Output: OUT/reiserfs-<n>.img, .manifest (path hex, size, sha256), .dirs, .links
#   a: format 3.6, r5 hash, files of many sizes (tails and unformatted nodes),
#      long names, a hard link, a symlink, a sparse file over 4 GiB, xattrs
#   b: format 3.5 (mkreiserfs -v 1), 4 KiB blocks
set -x
BT=${BASE_TOOLS:-$(cd "$(dirname "$0")" && pwd)/base}
OUT=${OUT:-/tmp/reiserout}; mkdir -p $OUT
W=/mnt/rfw; mkdir -p $W; mount -t tmpfs -o size=900M tmpfs $W
M=/mnt/rfm; mkdir -p $M
# The stock driver refuses a fresh 3.5-format root folder ("item entry count seems wrong":
# is_leaf() compares the item length with entries * IH_SIZE (24) instead of
# entries * (DEH_SIZE + 1), and a 3.5 folder item has unpadded names). REISERFS_KO is the
# driver of the same kernel rebuilt with only that comparison corrected (see
# fixtures/reiserfs/README.md); without it the stock module is used.
if [ -n "${REISERFS_KO:-}" ]; then rmmod reiserfs 2>/dev/null; insmod "$REISERFS_KO"; else modprobe reiserfs; fi
w() { python3 -c "
import sys
sys.path.insert(0,'$BT')
from data import blob
open(sys.argv[1],'wb').write(blob('reiserfs:'+sys.argv[2],int(sys.argv[3])))" "$@"; }
many() { python3 - "$1" "$BT" <<'PY'
import sys
sys.path.insert(0,sys.argv[2])
from data import blob
for k in range(1,301):
    open('%s/Docs/f%d.bin'%(sys.argv[1],k),'wb').write(blob('reiserfs:f%d'%k,k*37))
PY
}
build() {
  n=$1; mb=$2; ver=$3
  rm -f $W/*; truncate -s ${mb}M $W/d.img
  mkreiserfs -f -q -l Reiser$n $( [ $ver = 3.6 ] && echo -u 72656961-0000-4000-8000-000000000001 ) --format $ver $W/d.img || exit 1
  L=$(losetup -f --show $W/d.img)
  mount -t reiserfs $( [ $ver = 3.6 ] && echo -o user_xattr,acl ) $L $M || { dmesg | tail -5; exit 1; }
  mkdir $M/Docs $M/Docs/Sub $M/Apps
  w $M/Docs/readme.txt 1 5000; w $M/Docs/Sub/deep.bin 2 123456; w $M/zero.bin 3 0
  w $M/one.bin 4 1; w $M/Apps/tail.bin 5 3000; w $M/Apps/blk.bin 6 4096; w $M/Apps/blk1.bin 7 4097
  w "$M/a-name-that-is-long-enough-to-need-a-lot-of-the-directory-item-space-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" 8 100
  ln $M/Docs/readme.txt $M/Docs/hard.txt; ln -s Docs/readme.txt $M/link
  mkfifo $M/fifo; mknod $M/null c 1 3
  many $M
  if [ $ver = 3.6 ]; then setfattr -n user.comment -v hello $M/Docs/readme.txt; setfacl -m u:1000:r-- $M/Docs/readme.txt; fi
  if [ $n = a ]; then truncate -s 5G $M/sparse.bin; printf 'end' | dd of=$M/sparse.bin bs=1 seek=$((5*1024*1024*1024-3)) conv=notrunc; fi
  sync
  python3 - $M $OUT/reiserfs-$n <<'PY'
import os,sys,hashlib
root=os.fsencode(sys.argv[1]); out=sys.argv[2]
files=[];dirs=[];links=[]
for d,ds,fs in os.walk(root):
    for x in ds: dirs.append(os.path.relpath(os.path.join(d,x),root))
    for x in fs:
        p=os.path.join(d,x)
        if os.path.islink(p): links.append((os.path.relpath(p,root),os.readlink(p))); continue
        if not os.path.isfile(p): continue
        h=hashlib.sha256(); size=0
        with open(p,'rb') as f:
            while True:
                b=f.read(1<<20)
                if not b: break
                h.update(b); size+=len(b)
        files.append((os.path.relpath(p,root),size,h.hexdigest()))
with open(out+'.manifest','w') as f:
    for p,n,h in sorted(files): f.write('%s\t%d\t%s\n'%(p.hex(),n,h))
with open(out+'.dirs','w') as f:
    for p in sorted(dirs): f.write(p.hex()+'\n')
with open(out+'.links','w') as f:
    for p,t in sorted(links): f.write('%s\t%s\n'%(p.hex(),t.hex()))
PY
  umount $M; losetup -d $L
  echo Yes | reiserfsck --check -q $W/d.img 2>&1 | tail -4
  cp $W/d.img $OUT/reiserfs-$n.img
}
build a 300 3.6
build b 300 3.5
umount $W
echo done
