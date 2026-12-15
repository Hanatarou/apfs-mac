#!/bin/bash
# judge_apfs.sh — the Linux kernel (linux-apfs-rw) judges the engine.
#   1. the engine fills containers (apfs_judge_prepare) and writes manifests;
#   2. one VM boot: apfsck, mount -o readwrite, compare the tree with the
#      manifest, write more with the kernel, new manifest, umount, apfsck;
#   3. the engine reads the kernel's result back, writes again, apfsck
#      judges (apfs_judge_verify).
# Also refreshes the kernel fixtures (tools/make_test_images_apfs.sh kernel)
# unless NO_FIXTURES is set.
set -e
ROOT=$(cd "$(dirname "$0")/.." && pwd)
DIR=${JUDGE_DIR:-/tmp/apfs-judge}
export RAWFS_SKIP_RESOURCES=1 CARGO_BUILD_JOBS=1
if [ "$1" = guest ]; then
  CK=/home/claude/ref/apfs/apfsprogs/apfsck/apfsck
  T="timeout 600"
  for n in ci cs csz; do
    img=$DIR/engine-$n.img
    $CK -w $img; echo "apfsck engine-$n before mount: $?"
    mkdir -p /mnt/j
    $T mount -o loop,readwrite -t apfs $img /mnt/j; echo "mount $n rc=$?"
    $T python3 $ROOT/tools/apfs_manifest.py /mnt/j $DIR/engine-$n.seen.tsv $DIR/engine-$n.tsv \
      && echo "kernel sees what the engine wrote: OK $n" || echo "KERNEL MISMATCH $n"
    echo step mkdir; mkdir /mnt/j/kernel
    echo step k1; head -c 300000 /dev/urandom > /mnt/j/kernel/k1; : > /mnt/j/kernel/k2
    echo step zeros; head -c 5000000 /dev/zero > /mnt/j/kernel/zeros
    echo step copy; cp /mnt/j/docs/size_1000000 /mnt/j/kernel/copy
    echo step rm; rm -f /mnt/j/docs/size_4096; rm -rf /mnt/j/many
    echo step mv; mv /mnt/j/deeper_moved /mnt/j/kernel/moved
    echo step ln; ln /mnt/j/hard_d /mnt/j/kernel/hard_e
    echo step append; echo appended >> /mnt/j/docs/size_100
    echo step xattr; setfattr -n osx.kx -v kernel-value /mnt/j/xattrs || true
    echo step symlink; ln -s ../docs /mnt/j/kernel/symlink
    echo step chmod; chmod 600 /mnt/j/docs/size_1
    sync; echo step manifest
    $T python3 $ROOT/tools/apfs_manifest.py /mnt/j $DIR/engine-$n.after.tsv
    echo step umount; $T umount /mnt/j; echo "umount $n rc=$?"
    dmesg | tail -5
    $CK -w $img; echo "apfsck engine-$n after kernel writes: $?"
  done
  exit 0
fi
cd "$ROOT"
rm -rf "$DIR"; mkdir -p "$DIR"
APFS_JUDGE_PREPARE=$DIR cargo test --test all apfs_judge_prepare
echo "JUDGE_DIR=$DIR bash $ROOT/tools/judge_apfs.sh guest" > "$DIR/guest.sh"
LINUX_TIMEOUT=6000 /home/claude/vmtools/linux_job.sh "$DIR/guest.sh" | tee "$DIR/vm.log"
grep -q "KERNEL MISMATCH" "$DIR/vm.log" && { echo "kernel did not see what the engine wrote"; exit 1; }
for n in ci cs csz; do
  grep -q "apfsck engine-$n after kernel writes: 0" "$DIR/vm.log" || { echo "apfsck failed on $n after the kernel wrote"; exit 1; }
done
APFS_JUDGE_VERIFY=$DIR cargo test --test all apfs_judge_verify -- --nocapture
[ -n "$NO_FIXTURES" ] || tools/make_test_images_apfs.sh kernel
