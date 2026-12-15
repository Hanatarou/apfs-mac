#!/bin/sh
# Kernel judge for F2FS with 16 KiB blocks (plain and packed_ssa).
# Needs: qemu-system-aarch64, a Debian arm64 *-16k kernel new enough for
# packed_ssa (7.x), and an initramfs with busybox + the f2fs modules
# (crc32-cryptoapi, crc32c-cryptoapi, lz4hc_compress, virtio_blk, f2fs).
# Third-party material is used for testing only and is not shipped.
#   usage: judge_f2fs_16k.sh WORKDIR   (WORKDIR has vmlinuz73 and initrd73.gz)
# The initramfs /init mounts /dev/vda (plain) and /dev/vdb (packed), checks
# sha256 sums, lets the kernel write, and prints VERIFY OK / KERNEL WROTE.
# QEMU CPU must be neoverse-n1: "-cpu max" hangs this kernel in TCG (LPA2).
set -e
W=${1:?workdir}
cd "$(dirname "$0")/.."
mkdir -p "$W/img"
RAWFS_F2FS16_KEEP="$W/img" RAWFS_SKIP_RESOURCES=1 cargo test --test all f2fs_with_16_kib_blocks_ 
timeout 600 qemu-system-aarch64 -M virt -cpu neoverse-n1 -smp 1 -m 1024 -nographic -no-reboot -nic none \
  -kernel "$W/vmlinuz73" -initrd "$W/initrd73.gz" \
  -append "console=ttyAMA0 panic=-1 loglevel=6 rdinit=/init" \
  -drive file="$W/img/plain.img",if=none,id=a,format=raw -device virtio-blk-pci,drive=a \
  -drive file="$W/img/packed.img",if=none,id=b,format=raw -device virtio-blk-pci,drive=b \
  | tee "$W/guest.log"
grep -q "KERNEL WROTE plain" "$W/guest.log" && grep -q "KERNEL WROTE packed" "$W/guest.log"
RAWFS_F2FS16_KEEP="$W/img" RAWFS_REQUIRE_FIXTURES=1 RAWFS_REQUIRE_TOOLS=1 RAWFS_SKIP_RESOURCES=1 \
  cargo test --test all f2fs_16k_kernel_judge_check -- --ignored
