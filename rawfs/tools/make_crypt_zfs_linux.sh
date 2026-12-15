#!/bin/bash
# Run in the Linux VM:  /home/claude/vmtools/vmq.sh tools/make_crypt_zfs_linux.sh
# Makes fixtures/crypt/zfs-enc.img: a pool with encrypted datasets made by the
# kernel's OpenZFS (GCM and CCM, 128/192/256 bits, passphrase, hex and raw
# keys, a child dataset, a snapshot), a manifest per dataset, and zfs-enc.keys.
set -x
T=$(dirname "$(realpath "$0")"); R=$(dirname "$T"); O=$R/fixtures/crypt; W=$R/fixtures/.zfs-work
mkdir -p $O; P=/tmp/mz; mkdir -p $P
I=$O/zfs-enc.img; rm -f $I; truncate -s 384M $I
L=$(losetup -f --show $I)
zpool create -f -O mountpoint=$P/enc rfenc $L
man() { python3 $W/manifest.py "$1" "$O/$2.manifest"; }
KEYS=$O/zfs-enc.keys; : > $KEYS

echo "correct horse battery" | zfs create -o encryption=aes-256-gcm -o keyformat=passphrase -o pbkdf2iters=100000 -o compression=lz4 rfenc/pass
echo "rfenc/pass passphrase correct horse battery" >> $KEYS
python3 $W/fill.py $P/enc/pass small
python3 -c "import random;open('$P/enc/pass/r3m.bin','wb').write(random.Random(7).randbytes(3_000_000))"
zfs create -o compression=zstd -o recordsize=1M -o dnodesize=auto rfenc/pass/kid
python3 $W/fill.py $P/enc/pass/kid small
python3 -c "import random;open('$P/enc/pass/kid/big1m.bin','wb').write(random.Random(8).randbytes(2_500_000))"
for i in $(seq 1 30); do setfattr -n user.long$i -v $(printf 'v%.0s' $(seq 1 60)) $P/enc/pass/kid/tiny.txt; done
zfs create -o xattr=dir rfenc/pass/xd; python3 $W/fill.py $P/enc/pass/xd small
zfs create -o recordsize=512 -o compression=off rfenc/pass/rs512
python3 -c "import random;open('$P/enc/pass/rs512/r.bin','wb').write(random.Random(10).randbytes(200_000))"
sync; zpool sync rfenc
man $P/enc/pass enc-pass
man $P/enc/pass/kid enc-pass-kid
man $P/enc/pass/xd enc-pass-xd
man $P/enc/pass/rs512 enc-pass-rs512
zfs snapshot rfenc/pass/kid@s1
man $P/enc/pass/kid/.zfs/snapshot/s1 enc-pass-kid-s1
echo "changed after the snapshot" > $P/enc/pass/kid/later.txt

HEX=$(python3 -c "import hashlib;print(hashlib.sha256(b'hex key of rawfs').hexdigest())")
echo $HEX > /tmp/hexkey
zfs create -o encryption=aes-128-ccm -o keyformat=hex -o keylocation=file:///tmp/hexkey rfenc/hex
echo "rfenc/hex hex $HEX" >> $KEYS
python3 $W/fill.py $P/enc/hex small
man $P/enc/hex enc-hex

python3 -c "import hashlib,sys;sys.stdout.buffer.write(hashlib.sha256(b'raw key of rawfs').digest())" > /tmp/rawkey
zfs create -o encryption=aes-256-ccm -o keyformat=raw -o keylocation=file:///tmp/rawkey rfenc/raw
echo "rfenc/raw hex $(python3 -c "import hashlib;print(hashlib.sha256(b'raw key of rawfs').hexdigest())")" >> $KEYS
python3 $W/fill.py $P/enc/raw small
man $P/enc/raw enc-raw

echo "pw192 with spaces" | zfs create -o encryption=aes-192-gcm -o keyformat=passphrase -o pbkdf2iters=200000 -o checksum=sha256 rfenc/g192
echo "rfenc/g192 passphrase pw192 with spaces" >> $KEYS
python3 $W/fill.py $P/enc/g192 small
man $P/enc/g192 enc-g192

zfs create rfenc/plain; echo "not encrypted" > $P/enc/plain/p.txt
man $P/enc/plain enc-plain
zfs list -r -t all -o name,encryption,keyformat,encryptionroot,keystatus rfenc
zdb -e -p /dev rfenc 2>&1 | head -0
zpool sync rfenc; zpool export rfenc; losetup -d $L
zdb -bcc -e -p /home/claude/ar/w-a/RawFSManager/fixtures/crypt rfenc 2>&1 | tail -5 || true
cat $KEYS
