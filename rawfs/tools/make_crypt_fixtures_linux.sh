#!/bin/bash
# Run in the Linux VM:  /home/claude/vmtools/vmq.sh tools/make_crypt_fixtures_linux.sh
# Makes the fscrypt fixtures (ext4 and F2FS) in fixtures/crypt with the kernel's own fscrypt.
set -x
T=$(dirname "$(realpath "$0")"); R=$(dirname "$T"); O=$R/fixtures/crypt
mkdir -p $O; cd $O
mk() { # name fstype size mkfs-args...
  local n=$1 t=$2 s=$3; shift 3
  rm -f $O/$n.img; truncate -s ${s}M $O/$n.img
  if [ $t = ext4 ]; then mkfs.ext4 -q -F "$@" $O/$n.img; else mkfs.f2fs -q -f "$@" $O/$n.img; fi
  python3 $T/make_crypt_fixture.py $t $O/$n.img $O $n
}
modprobe f2fs 2>/dev/null
WANT="${*:-all}"
mk_() { [ "$WANT" = all ] || [[ " $WANT " == *" $1 "* ]] && mk "$@"; }
mk_ ext4-crypt ext4 64 -O encrypt -b 4096
mk_ ext4-crypt-1k ext4 32 -O encrypt -b 1024
mk_ ext4-crypt-ino ext4 64 -O encrypt,stable_inodes -b 4096
mk_ f2fs-crypt f2fs 128 -O encrypt
mk_ f2fs-crypt-ino f2fs 128 -O encrypt
ls -la $O
