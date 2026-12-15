#!/bin/bash
# Host only (root, loop devices, btrfs mount, cryptsetup luksFormat, python3
# with `cryptography`): a two-device btrfs (data and metadata raid1) written
# by the kernel (mixed block groups, to stay small), each device then wrapped in its own LUKS2 container (own
# master key, same passphrase "correct horse battery"). Output:
# fixtures/luks/luks-btrfs-{0,1}.img.gz and luks-btrfs.manifest.
set -e
OUT=${OUT:-$(dirname "$0")/../fixtures/luks}
TOOLS=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d); PASS="correct horse battery"
SIZE=$((100*1024*1024))
for i in 0 1; do truncate -s $SIZE $T/p$i.img; done
L0=$(losetup -f --show $T/p0.img); L1=$(losetup -f --show $T/p1.img)
mkfs.btrfs -q -f -M -d raid1 -m raid1 -L lbm $L0 $L1
btrfs device scan >/dev/null 2>&1 || true
mkdir -p $T/m; mount $L0 $T/m
python3 -I - $T/m <<'PY'
import random, sys, os
d = sys.argv[1]
os.makedirs(d + "/sub/deeper")
for i in range(8):
    open(f"{d}/sub/f{i}.bin", "wb").write(random.Random(i).randbytes(40000 + i * 31337))
open(d + "/sub/deeper/hello.txt", "wb").write(b"hello multi luks")
PY
sync
python3 "$TOOLS/../fixtures/.zfs-work/manifest.py" $T/m "$OUT/luks-btrfs.manifest" 2>/dev/null || true
umount $T/m; losetup -d $L0; losetup -d $L1
for i in 0 1; do
  img=$T/p$i.img; lk=$T/l$i.img
  truncate -s $((SIZE + 20*1024*1024)) $lk
  rm -f $T/mk$i
  printf %s "$PASS" | cryptsetup luksFormat --batch-mode --key-file - --type luks2 --luks2-keyslots-size 524288 --luks2-metadata-size 16384 --sector-size 512 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 $lk
  printf %s "$PASS" | cryptsetup luksDump --dump-volume-key --volume-key-file "$T/mk$i" --key-file - "$lk" >/dev/null
  poff=$(python3 -I - "$lk" <<'PY'
import sys,struct,json
b=open(sys.argv[1],'rb').read(1<<20)
hs=struct.unpack('>Q',b[8:16])[0]; j=b[4096:hs].split(b'\0')[0]
print(json.loads(j)['segments']['0']['offset'])
PY
)
  # Only the 1 MiB chunks that hold something are encrypted: the rest of the
  # container stays a hole (the free space of a file system may hold anything).
  for off in $(seq 0 $((SIZE / 1048576 - 1))); do
    dd if="$img" of="$T/chunk" bs=1048576 skip=$off count=1 2>/dev/null
    if [ -n "$(tr -d '\0' < "$T/chunk" | head -c1)" ]; then
      python3 -I "$TOOLS/luks_judge.py" enc "$lk" "$(od -An -tx1 -v "$T/mk$i" | tr -d ' \n')" xts-plain64 "$poff" 512 0 "$T/chunk" $((off * 1048576)) 1048576
    fi
  done
  truncate -s $((poff + SIZE)) "$lk"
  cp --sparse=always "$lk" "$T/s$i.img"
  gzip -9 -c "$T/s$i.img" > "$OUT/luks-btrfs-$i.img.gz"
done
rm -rf "$T"
ls -la "$OUT"/luks-btrfs-*
