#!/usr/bin/env bash
# Kernel judge for the fscrypt+casefold writes of the ext4 and F2FS engines.
#   1. Host: the engine writes into the kernel's encrypted+casefolded folders
#      (test crypt_judge_prepare) and records what it sees through the key.
#   2. Linux VM: mount, load the key with the kernel's ioctl, compare every
#      name and byte, look names up by other spellings, create/remove files,
#      unmount, fsck.
#   3. Host: the engine reads the kernel's changes back (crypt_judge_readback).
# Usage: tools/judge_crypt.sh [WORKDIR]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(dirname "$HERE")"
DIR="$(realpath -m "${1:-/tmp/rawfs-crypt-judge}")"
JOB="${LINUX_JOB:-/home/claude/vmtools/linux_job.sh}"
rm -rf "$DIR"; mkdir -p "$DIR"; cd "$ROOT"
CRYPT_JUDGE_DIR="$DIR" RAWFS_SKIP_RESOURCES=1 cargo test --test all crypt_judge_prepare -- --nocapture --ignored 2>&1 | tail -3
cp "$HERE/judge_crypt_guest.py" "$DIR/"
cat > "$DIR/guest.sh" <<EOS
D="$DIR"
EOS
cat >> "$DIR/guest.sh" <<'EOS'
modprobe f2fs 2>/dev/null
fails=0
for fsn in ext4 f2fs; do
  python3 $D/judge_crypt_guest.py $fsn $D/$fsn-crypt-cf.img $D/$fsn-crypt-cf.expect || fails=$((fails+1))
done
echo "FAILS=$fails"
EOS
chmod +x "$DIR/guest.sh"
"$JOB" "$DIR/guest.sh" | tee "$DIR/linux-out.txt" | tail -30
grep -q "FAILS=0" "$DIR/linux-out.txt"
CRYPT_JUDGE_DIR="$DIR" RAWFS_SKIP_RESOURCES=1 cargo test --test all crypt_judge_readback -- --nocapture --ignored 2>&1 | tail -3
