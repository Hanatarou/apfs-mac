#!/bin/bash
# Demo disk, plus two ext4 volumes that were not cleanly unmounted.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); out=$1
mkdir -p "$out" /tmp/w/m && cd /tmp/w
python3 "$here/demo.py"
mke2fs -q -t ext4 -d demo -E root_owner=0:0 -L home "$out/home.img" 96M
# copied while mounted: the journal is still pending
cp "$out/home.img" live.img
sudo mount -o loop live.img m
echo "written just before the power cut" | sudo tee m/written-before-the-cut.txt >/dev/null
sync
cp live.img "$out/dirty-journal.img"
sudo umount m
dumpe2fs -h "$out/dirty-journal.img" 2>/dev/null | grep -E 'features|state'
echo "without the journal:"; debugfs -c -R 'ls -p /' "$out/dirty-journal.img" 2>/dev/null | grep -c written-before || true
# marked as not clean, nothing pending
cp "$out/home.img" "$out/unclean.img"
debugfs -w -R 'ssv state 0' "$out/unclean.img"
