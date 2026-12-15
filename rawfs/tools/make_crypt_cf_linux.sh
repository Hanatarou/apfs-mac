#!/bin/bash
# Run in the Linux VM:  /home/claude/vmtools/vmq.sh tools/make_crypt_cf_linux.sh
# Makes the encrypted+casefolded fixtures (ext4 and F2FS) in fixtures/crypt with the kernel's own fscrypt:
# the kernel computes the keyed dirhash (SipHash of the casefolded name) that RawFSManager must reproduce.
set -x
T=$(dirname "$(realpath "$0")"); R=$(dirname "$T"); O=$R/fixtures/crypt
mkdir -p $O; cd $O
modprobe f2fs 2>/dev/null
rm -f $O/ext4-crypt-cf.img $O/f2fs-crypt-cf.img
truncate -s 64M $O/ext4-crypt-cf.img
mkfs.ext4 -q -F -b 4096 -O encrypt,casefold -E encoding=utf8 $O/ext4-crypt-cf.img
python3 $T/make_crypt_cf_fixture.py ext4 $O/ext4-crypt-cf.img $O ext4-crypt-cf
e2fsck -fn $O/ext4-crypt-cf.img; echo "e2fsck rc=$?"
truncate -s 128M $O/f2fs-crypt-cf.img
mkfs.f2fs -q -f -O encrypt,casefold -C utf8 $O/f2fs-crypt-cf.img
python3 $T/make_crypt_cf_fixture.py f2fs $O/f2fs-crypt-cf.img $O f2fs-crypt-cf
fsck.f2fs -f --dry-run $O/f2fs-crypt-cf.img | tail -5; echo "fsck.f2fs rc=$?"
ls -la $O/*-cf.*
