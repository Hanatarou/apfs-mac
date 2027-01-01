#!/bin/bash
# Test disks for the screenshots, with made-up content. Runs on Ubuntu.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); rfs=$1; out=$2
mkdir -p "$out" /tmp/w && cd /tmp/w
python3 "$here/demo.py"
mke2fs -q -t ext4 -d demo -E root_owner=0:0 -L home "$out/home.img" 96M
qemu-img convert -O vhdx "$out/home.img" "$out/server-backup.vhdx"
# A virtual disk with an ext4 and a btrfs partition, for the start page.
truncate -s 270M disk.raw
sgdisk -n 1:2048:+96M -t 1:8300 -n 2:0:+160M -t 2:8300 disk.raw
dd if="$out/home.img" of=disk.raw bs=1M seek=1 conv=notrunc status=none
truncate -s 160M b.img && mkfs.btrfs -q -L data b.img
dd if=b.img of=disk.raw bs=1M seek=97 conv=notrunc status=none
qemu-img convert -O vpc -o subformat=fixed,force_size=on disk.raw "$out/disk.vhd"
# btrfs RAID1 over two LUKS2 containers.
head -c 15 /dev/urandom | base64 | tr -d '/+=\n' > "$out/pass.txt"
for n in 1 2; do
  truncate -s 216M "$out/vault-$n.img"
  sudo cryptsetup luksFormat --batch-mode --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --key-file "$out/pass.txt" "$out/vault-$n.img"
  sudo cryptsetup open --key-file "$out/pass.txt" "$out/vault-$n.img" v$n
done
sudo mkfs.btrfs -q -L lbm -d raid1 -m raid1 /dev/mapper/v1 /dev/mapper/v2
mkdir -p m && sudo mount /dev/mapper/v1 m && sudo mkdir m/sub && sudo cp demo/README.txt m/sub/ && sudo umount m
sudo cryptsetup close v1 && sudo cryptsetup close v2
mkdir -p big/Documents big/Videos
for i in $(seq -w 1 240); do { yes "video frame $i" 2>/dev/null || true; } | head -c 12582912 > big/Videos/clip-$i.mp4; done
mke2fs -q -t ext4 -d big -E root_owner=0:0 -L media "$out/media.img" 3600M
xz -dc "$here/apfs-snap.img.xz" > "$out/mac-disk.img"
# Files deleted from a copy of the demo disk, for the recovery window.
cp "$out/home.img" "$out/deleted.img"
for f in Documents/meeting-notes.md Documents/budget-2026.xlsx Documents/contract.pdf \
         Photos/mountain-sunset.jpg Photos/valley.png Photos/evening.jpg; do
  debugfs -w -R "rm $f" "$out/deleted.img"
done
# Volumes for the "check before writing" dialogs.
mke2fs -q -t ext4 -d demo -E root_owner=0:0 -L unclean "$out/unclean.img" 64M
cp "$out/unclean.img" "$out/badmaps.img"
debugfs -w -R "ssv state 0" "$out/unclean.img"
debugfs -w -R "ssv free_blocks_count 5" "$out/badmaps.img"
debugfs -w -R "ssv state 0" "$out/badmaps.img"
# A ZFS pool copied while imported: "not exported".
truncate -s 128M /tmp/w/pool.img
if sudo zpool create -f -m /tmp/w/pool-mnt rawfsdemo /tmp/w/pool.img; then
  sudo cp demo/README.txt /tmp/w/pool-mnt/ && sudo zpool sync rawfsdemo && sudo cp /tmp/w/pool.img "$out/zfs-busy.img"
  sudo zpool destroy rawfsdemo
fi
# Text in other encodings.
mkdir -p enc
printf 'Latin-1: a\xe7\xe3o, \xe9, \xfc \x96 fim\n' > enc/a-latin1.txt
printf '<?xml version="1.0" encoding="Shift_JIS"?>\n<a>\x93\xfa\x96\x7b</a>\n' > enc/b-sjis.xml
printf '<?xml version="1.0" encoding="koi8-r"?>\n<a>\xcd\xc9\xd2</a>\n' > enc/c-koi8.xml
printf 'linha um\r\na\xc3\xa7\xc3\xa3o\n' | iconv -f utf-8 -t utf-16le > enc/d-utf16.txt
mke2fs -q -t ext4 -d enc -E root_owner=0:0 -L text "$out/text.img" 16M
sudo chown -R "$(id -u)" "$out"
