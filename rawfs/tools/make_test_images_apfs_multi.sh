#!/bin/bash
# make_test_images_apfs_multi.sh — a TWO-VOLUME APFS container ("VolOne" + "Second"),
# 600 MiB sparse: fixtures/apfs-multi.img.
# mkapfs makes one volume only; a local patched copy (not shipped, GPL code stays
# outside the tree: /home/claude/vmtools/mkapfs-2vol.patch applied to
# apfsprogs/mkapfs) puts a second volume next to the first. apfsck -w judges it.
set -e
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SRC=/home/claude/ref/apfs/apfsprogs/mkapfs
W=$(mktemp -d /tmp/mkapfs2.XXXXXX)
cp -r "$SRC"/. "$W/"
# the patch is relative to apfsprogs/mkapfs vs mkapfs2
(cd "$W" && patch -p2 -s < /home/claude/vmtools/mkapfs-2vol.patch)
sed -i 's|LIBDIR = ../lib|LIBDIR = /home/claude/ref/apfs/apfsprogs/lib|; s|-I$(CURDIR)/../include|-I/home/claude/ref/apfs/apfsprogs/include|' "$W/Makefile"
(cd "$W" && make >/dev/null)
rm -f "$ROOT/fixtures/apfs-multi.img"
truncate -s 600M "$ROOT/fixtures/apfs-multi.img"
"$W/mkapfs" -L VolOne "$ROOT/fixtures/apfs-multi.img"
/home/claude/ref/apfs/apfsprogs/apfsck/apfsck -w "$ROOT/fixtures/apfs-multi.img"
rm -rf "$W"
