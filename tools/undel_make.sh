#!/bin/bash
# Recover-deleted images made by the real macOS (see undel_mac_lib.sh): APFS and HFS+ volumes
# with a wide set of files deleted by rm.
. "$(dirname "$0")/undel_mac_lib.sh"
is_kept() { case "$1" in ./keep/*|./d/clonesrc|./d/hard2) return 0;; *) return 1;; esac; }
populate() { # populate MOUNT  -- the files the scenarios delete or keep
  local M=$1
  $B put $M/keep/k1 keep1 50000; $B put $M/keep/k2 keep2 300
  $B put $M/d/small.txt small 100
  $B put $M/d/text.bin text 40000
  $B put $M/d/empty.bin e 0
  $B frag $M/d/big.bin $M/d/spacer big 48 65536
  mkdir -p $M/many; for i in $(seq 0 149); do $B put $M/many/e$(printf %03d $i) many$i $((300 + i * 17)); done
  $B put $M/tree/a/t0 t0 5000; $B put $M/tree/a/b/t1 t1 9000; $B put $M/tree/a/b/c/t2 t2 12000; $B put $M/tree/z/t3 t3 700
  yes "compress me please, this text is very repetitive" | head -c 300000 > $M/d/ctext.txt
  ditto --hfsCompression $M/d/ctext.txt $M/d/ctext.cmp 2>/dev/null; rm -f $M/d/ctext.txt
  $B put $M/d/clonesrc clonesrc 1000000
  cp -c $M/d/clonesrc $M/d/clonecopy 2>/dev/null || cp $M/d/clonesrc $M/d/clonecopy
  $B put $M/d/xattr.bin xa 3000; xattr -w user.test hello $M/d/xattr.bin
  $B put $M/d/hard1 hard 6000; ln $M/d/hard1 $M/d/hard2
  dd if=/dev/zero of=$M/d/sparse.bin bs=1 count=0 seek=3000000 2>/dev/null; $B put $M/d/spdata sp 8000
  dd if=$M/d/spdata of=$M/d/sparse.bin bs=1 seek=2000000 conv=notrunc 2>/dev/null; rm -f $M/d/spdata
}
remove() { # remove MOUNT
  local M=$1
  rm -rf $M/d/small.txt $M/d/text.bin $M/d/empty.bin $M/d/big.bin $M/d/spacer $M/many $M/tree $M/d/ctext.cmp \
         $M/d/clonecopy $M/d/xattr.bin $M/d/hard1 $M/d/sparse.bin
  # clonesrc, hard2 and keep/ stay
}
scenario apfs-clean   APFS 24m 0
scenario apfs-fill    APFS 24m 1
scenario hfsj-clean   "Journaled HFS+" 24m 0
scenario hfsj-fill    "Journaled HFS+" 24m 1
scenario hfs-clean    "HFS+" 24m 0
scenario hfsx-clean   "Case-sensitive HFS+" 24m 0
ls -la "$OUT"
