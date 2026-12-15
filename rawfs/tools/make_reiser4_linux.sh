# Runs in a Linux VM with a kernel carrying the reiser4 patch (or module) and
# reiser4progs: Reiser4 volumes written by the kernel driver.
# Output: OUT/reiser4-<n>.img, .manifest (path hex, size, sha256), .dirs, .links
#   a: format40 with plain reg40 files (extents and tails; the default ccreg40 would compress everything), hard link, symlink, long names
#   b: node41 (checksummed nodes) when mkfs.reiser4 supports "-o node=node41"
set -x
OUT=/tmp/reiser4out; mkdir -p $OUT
W=/mnt/r4w; mkdir -p $W; mount -t tmpfs -o size=700M tmpfs $W
M=/mnt/r4m; mkdir -p $M
modprobe reiser4 2>/dev/null; grep -q reiser4 /proc/filesystems || { echo "no reiser4 in kernel"; exit 1; }
export BASE_TOOLS=${BASE_TOOLS:-$(cd "$(dirname "$0")" && pwd)/base}
build() {
  n=$1; mb=$2; opts=$3; uuid=$4
  rm -f $W/*; truncate -s ${mb}M $W/d.img
  mkfs.reiser4 -yf -L Reiser4$n -U $uuid $opts $W/d.img || exit 1
  L=$(losetup -f --show $W/d.img)
  mount -t reiser4 $L $M || { dmesg | tail -5; exit 1; }
  mkdir $M/Docs $M/Docs/Sub $M/Apps
  python3 -I - $M "$BASE_TOOLS" <<'PY'
import sys
sys.path.insert(0, sys.argv[2])
from data import blob
M = sys.argv[1]
def w(path, seed, n):
    open(M + "/" + path, "wb").write(blob("reiser4-%d" % seed, n))
w("Docs/readme.txt", 1, 5000); w("Docs/Sub/deep.bin", 2, 123456); w("zero.bin", 3, 0)
w("one.bin", 4, 1); w("Apps/tail.bin", 5, 3000); w("Apps/blk.bin", 6, 4096); w("Apps/blk1.bin", 7, 4097)
w("a-name-that-is-long-enough-to-need-the-long-name-form-of-the-entry", 8, 100)
for k in range(1, 301):
    w("Docs/f%d.bin" % k, 100 + k, k * 37)
w("big.bin", 9, 30000000)
PY
  ln $M/Docs/readme.txt $M/Docs/hard.txt; ln -s Docs/readme.txt $M/link
  sync
  python3 - $M $OUT/reiser4-$n <<'PY'
import os,sys,hashlib
root=os.fsencode(sys.argv[1]); out=sys.argv[2]
files=[];dirs=[];links=[]
for d,ds,fs in os.walk(root):
    for x in ds: dirs.append(os.path.relpath(os.path.join(d,x),root))
    for x in fs:
        p=os.path.join(d,x)
        if os.path.islink(p): links.append((os.path.relpath(p,root),os.readlink(p))); continue
        if not os.path.isfile(p): continue
        data=open(p,'rb').read()
        files.append((os.path.relpath(p,root),len(data),hashlib.sha256(data).hexdigest()))
with open(out+'.manifest','w') as f:
    for p,n,h in sorted(files): f.write('%s\t%d\t%s\n'%(p.hex(),n,h))
with open(out+'.dirs','w') as f:
    for p in sorted(dirs): f.write(p.hex()+'\n')
with open(out+'.links','w') as f:
    for p,t in sorted(links): f.write('%s\t%s\n'%(p.hex(),t.hex()))
PY
  umount $M; losetup -d $L
  fsck.reiser4 -yf $W/d.img > $OUT/fsck-$n.txt 2>&1; echo "fsck rc=$?" >> $OUT/fsck-$n.txt; tail -4 $OUT/fsck-$n.txt
  cp $W/d.img $OUT/reiser4-$n.img
}
build a 128 "-o create=reg40" 5a1d3c00-0000-4000-8000-0000000000a1
build b 128 "-o create=reg40 -o node=node41" 5a1d3c00-0000-4000-8000-0000000000b1
umount $W
echo done
