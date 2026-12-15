#!/usr/bin/env bash
# Kernel judge for the classic HFS engine, in one Linux VM boot.
#
# 1. The engine writes a volume plus a manifest (tests/all/hfs_judge.rs,
#    hfs_judge_make; fsck.hfs must find it clean).
# 2. In the VM the Linux hfs driver mounts it read-only and checks every
#    file against the manifest, then mounts it rw and changes it.
# 3. On the host the engine reads the kernel's changes and writes on top;
#    fsck.hfs runs again (hfs_judge_check).
#
#   tools/judge_hfs.sh [WORKDIR]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
JOB="${LINUX_JOB:-/home/claude/vm2/linux_job.sh}"
W="$(realpath -m "${1:-$ROOT/target/hfs-judge}")"
rm -rf "$W"; mkdir -p "$W/kernel-src"
cd "$ROOT"
export RAWFS_SKIP_RESOURCES=1
HFS_JUDGE_DIR="$W" cargo test --test all hfs_judge_make -- --ignored --nocapture
python3 -c "
import os
for i, n in enumerate([0, 1, 4096, 100000, 3000000]):
    open(os.path.join('$W/kernel-src', 'k%d' % (i + 1)), 'wb').write(os.urandom(n))
"
cp "$HERE/hfs_judge_verify.py" "$W/verify.py"
cat > "$W/vm.sh" <<VMEOF
#!/bin/bash
W=$W
VMEOF
cat >> "$W/vm.sh" <<'VMEOF'
modprobe hfs
mkdir -p /mnt/j
if mount -t hfs -o ro "$W/j.img" /mnt/j; then
    python3 "$W/verify.py" "$W/j.manifest" /mnt/j
    umount /mnt/j
else
    echo "MOUNT RO FAILED"
fi
if mount -t hfs -o rw "$W/j.img" /mnt/j; then
    mkdir /mnt/j/kernel
    cp "$W"/kernel-src/* /mnt/j/kernel/
    rm /mnt/j/many/f0002
    echo renamed > /mnt/j/renamed-by-kernel
    mv /mnt/j/renamed-by-kernel /mnt/j/kernel-renamed
    sync; umount /mnt/j && echo "KERNEL WROTE"
else
    echo "MOUNT RW FAILED"
fi
echo JUDGE-VM-DONE
VMEOF
chmod +x "$W/vm.sh"
"$JOB" "$W/vm.sh" | tee "$W/vm.log"
grep -q JUDGE-VM-DONE "$W/vm.log"
grep -q "VERIFY OK" "$W/vm.log"
grep -q "KERNEL WROTE" "$W/vm.log"
HFS_JUDGE_DIR="$W" cargo test --test all hfs_judge_check -- --ignored --nocapture
echo "kernel verify results:"; grep -E "^(VERIFY|MISMATCH|MOUNT|KERNEL)" "$W/vm.log"
