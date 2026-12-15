#!/usr/bin/env bash
# Kernel judge for the encrypted ZFS writer.
#   1. Host: the engine writes into every encrypted dataset of the fixture
#      pool (test crypt_zfs_judge_prepare) and records what each must show.
#   2. Linux VM: import the pool with the OpenZFS module, load every key,
#      mount (the kernel checks the object set MACs), scrub, read every file
#      against the expectation (the kernel checks every data, dnode and
#      indirect MAC), write with the kernel, export, re-import, load the
#      keys, scrub again.
#   3. Host: zdb -bcc on the result and the engine reads the kernel's files.
# Usage: tools/judge_crypt_zfs.sh [WORKDIR]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(dirname "$HERE")"
DIR="$(realpath -m "${1:-/tmp/rawfs-crypt-judge}")"
JOB="${LINUX_JOB:-/home/claude/vmtools/linux_job.sh}"
rm -rf "$DIR"; mkdir -p "$DIR"
cd "$ROOT"
ZFS_JUDGE_DIR="$DIR" RAWFS_SKIP_RESOURCES=1 cargo test --test all crypt_zfs_judge_prepare -- --nocapture --ignored 2>&1 | tail -3
cat > "$DIR/guest.sh" <<EOS
D="$DIR"
EOS
cat >> "$DIR/guest.sh" <<'EOS'
set -u
fails=0; bad() { echo "FAIL: $*"; fails=$((fails+1)); }
echo "kernel $(uname -r)"
loadkeys() {
  while read -r ds kind secret; do
    fmt=$(zfs get -H -o value keyformat $ds)
    if [ "$fmt" = passphrase ]; then echo "$secret" | zfs load-key -L prompt $ds || bad "load-key $ds"
    elif [ "$fmt" = raw ]; then python3 -c "import sys;sys.stdout.buffer.write(bytes.fromhex('$secret'))" > /tmp/k.$$; zfs load-key -L file:///tmp/k.$$ $ds || bad "load-key $ds"
    else echo "$secret" > /tmp/k.$$; zfs load-key -L file:///tmp/k.$$ $ds || bad "load-key $ds"; fi
  done < $D/keys.txt
}
dev=$(losetup -f --show $D/zfs-enc.img)
zpool import -d $dev -R /mnt/j -f rfenc || { bad "import"; echo "FAILS=$fails"; exit 0; }
loadkeys
zfs mount -a || bad "mount -a"
zfs list -r -o name,encryption,keystatus,mounted rfenc
zpool scrub -w rfenc; zpool status -v rfenc
zpool status rfenc | grep -q "errors: No known data errors" && echo "ok: scrub clean" || bad "scrub errors"
while read -r ds name; do
  M=$(zfs get -H -o value mountpoint $ds)
  python3 $D/manifest.py $M $D/$name.kernel
  grep -v "^$" $D/$name.expect | sort > /tmp/e.txt; sort $D/$name.kernel > /tmp/k.txt
  if diff /tmp/e.txt /tmp/k.txt > /tmp/d.txt; then echo "ok: $ds every file as written ($(wc -l < /tmp/e.txt) entries)"; else bad "$ds: content differs"; head -5 /tmp/d.txt; fi
  echo kernel-wrote > $M/from-kernel.txt; mkdir -p $M/kdir; cp $M/from-kernel.txt $M/kdir/c.txt
  rm -rf $M/judge-victim
done < $D/datasets.txt
dmesg | grep -i -E "zfs|ecksum|mac" | tail -5 || true
sync; zpool export rfenc
zpool import -d $dev -R /mnt/j -f rfenc && loadkeys && zfs mount -a && zpool scrub -w rfenc && zpool status rfenc | grep -q "No known data errors" && echo "ok: re-import+scrub after kernel writes" || bad "second import"
while read -r ds name; do
  M=$(zfs get -H -o value mountpoint $ds)
  [ "$(cat $M/kdir/c.txt)" = kernel-wrote ] && echo "ok: $ds kernel file reads back" || bad "$ds kernel file"
done < $D/datasets.txt
zpool export rfenc; losetup -d $dev
echo "FAILS=$fails"
EOS
chmod +x "$DIR/guest.sh"
cp "$ROOT/fixtures/.zfs-work/manifest.py" "$DIR/"
"$JOB" "$DIR/guest.sh" | tee "$DIR/linux-out.txt" | tail -50
grep -q "FAILS=0" "$DIR/linux-out.txt"
ZFS_JUDGE_DIR="$DIR" RAWFS_SKIP_RESOURCES=1 cargo test --test all crypt_zfs_judge_readback -- --nocapture --ignored 2>&1 | tail -4
