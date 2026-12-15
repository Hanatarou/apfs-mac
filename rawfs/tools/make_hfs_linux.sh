# Runs in a Linux VM with the hfs module (Ubuntu mainline 6.19) and hfsprogs
# (mkfs.hfs): classic HFS volumes written by the kernel driver.
# Output: OUT/hfs-<n>.img and OUT/hfs-<n>.manifest (path, size, sha256).
#   a: 64 MB, folders, names with accents and case, files in several extents
#   b: 400 MB (bigger allocation blocks) and a 30 MB file
set -x
OUT=/tmp/hfsout; mkdir -p $OUT
W=/mnt/hfsw; mkdir -p $W; mount -t tmpfs -o size=1000M tmpfs $W
M=/mnt/hfsm; mkdir -p $M
modprobe hfs
w() { python3 -c "
import random,sys,struct
r=random.Random(int(sys.argv[2])); n=int(sys.argv[3]); unit=r.randbytes(200)
out=bytearray()
i=0
while len(out)<n:
    out+=struct.pack('<Q',i)+unit; i+=1
open(sys.argv[1],'wb').write(bytes(out[:n]))" "$@"; }
build() {
  n=$1; mb=$2
  rm -f $W/*; truncate -s ${mb}M $W/d.img
  mkfs.hfs -v Classic$n $W/d.img || exit 1
  L=$(losetup -f --show $W/d.img)
  mount -t hfs $L $M || { dmesg | tail -5; exit 1; }
  mkdir $M/Docs $M/Docs/Sub $M/Apps
  w $M/Docs/readme.txt 1 5000; w $M/Docs/Sub/deep.bin 2 123456; w $M/zero.bin 3 0
  w $M/one.bin 4 1; w $M/Apps/blk.bin 5 1536; w $M/Apps/blk1.bin 6 1537
  # the kernel keeps the MacRoman bytes of a name as they are (no codepage module)
  A=$(printf '\200pfel'); B=$(printf '\212rger'); R=$(printf 'r\216sum\216.txt'); E1=$(printf '\203COLE'); E2=$(printf '\203cole2')
  O=$(printf '\316uvre'); U=$(printf '\206n\225'); F=$(printf 'file \226')
  w "$M/Zebra" 7 100; w "$M/apple" 8 200; w "$M/$A" 9 300; w "$M/$B" 10 400
  w "$M/$R" 11 500; w "$M/$E1" 12 600; w "$M/$E2" 13 700; w "$M/$O" 14 800
  mkdir "$M/$U"; w "$M/$U/$F" 15 900
  # fragment the free space, then a big file that needs many extents
  for k in $(seq 1 80); do w $M/frag$k.bin $((100+k)) 20000; done
  for k in $(seq 1 2 80); do rm $M/frag$k.bin; done
  w $M/Docs/many-extents.bin 99 1300000
  if [ $n = b ]; then
    w $M/big.bin 5 30000000
  fi
  sync
  python3 - $M $OUT/hfs-$n <<'PY'
import os,sys,hashlib
root=os.fsencode(sys.argv[1]); out=sys.argv[2]
files=[];dirs=[]
for d,ds,fs in os.walk(root):
    for x in ds: dirs.append(os.path.relpath(os.path.join(d,x),root))
    for x in fs:
        p=os.path.join(d,x); data=open(p,'rb').read()
        files.append((os.path.relpath(p,root),len(data),hashlib.sha256(data).hexdigest()))
with open(out+'.manifest','w') as f:
    for p,n,h in sorted(files): f.write('%s\t%d\t%s\n'%(p.hex(),n,h))
with open(out+'.dirs','w') as f:
    for p in sorted(dirs): f.write(p.hex()+'\n')
PY
  umount $M; losetup -d $L
  fsck.hfs -n $W/d.img | tail -3
  cp $W/d.img $OUT/hfs-$n.img
}
build a 64
build b 400
umount $W
echo done
