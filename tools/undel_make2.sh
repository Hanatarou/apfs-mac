#!/bin/bash
# Recover-deleted images made by the real macOS, one theme each (see undel_mac_lib.sh):
#   hfsj-ovf    Journaled HFS+: files with many extents (the extents overflow file), data and resource fork
#   hfsj-attr   Journaled HFS+: files with extended attributes, decmpfs inline and resource fork compressed files
#   apfs-fq0    APFS: big files removed and the container detached at once (blocks left in the free queue)
#   apfs-fq1    APFS: the same, but removed in several transactions, then a pause
#   apfs-fq3    APFS: the files removed one by one without a pause, detached at once without a sync
#   apfs-fqw    APFS: removed, then the free space written until full
. "$(dirname "$0")/undel_mac_lib.sh"
is_kept() { case "$1" in ./keep/*|./ovf/live*|./at/keep*) return 0;; *) return 1;; esac; }
populate() { # populate MOUNT  -- uses KIND
  local M=$1
  $B put $M/keep/k1 keep1 50000; $B put $M/keep/k2 keep2 300
  case $KIND in
  ovf)
    $B frag $M/ovf/frag12 $M/ovf/sp12 f12 12 16384
    $B frag $M/ovf/frag40 $M/ovf/sp40 f40 40 16384
    $B frag $M/ovf/frag150 $M/ovf/sp150 f150 150 8192
    $B frag $M/ovf/live40 $M/ovf/splive live40 40 16384
    # a file with a small data fork and a resource fork of 30 extents
    $B put $M/ovf/rsrc rs 3000
    $B frag $M/ovf/rsrc $M/ovf/sprs rsr 30 8192 /..namedfork/rsrc
    ls -lO $M/ovf; ls -l $M/ovf/rsrc/..namedfork/rsrc
    ;;
  attr)
    $B put $M/at/x5 x5 20000
    for k in a b c d e; do xattr -w user.$k "value of $k" $M/at/x5; done
    $B put $M/at/xbig xb 5000
    xattr -w user.big "$(head -c 40000 /dev/zero | tr '\0' q)" $M/at/xbig
    xattr -w user.mid "$(head -c 3000 /dev/zero | tr '\0' m)" $M/at/xbig
    $B put $M/at/keepx kx 4000; xattr -w user.k kept $M/at/keepx
    $B put $M/at/keepbig kb 3000; xattr -w user.big "$(head -c 30000 /dev/zero | tr '\0' k)" $M/at/keepbig
    # a folder with an attribute and a file inside
    mkdir -p $M/at/dir; xattr -w user.dir 1 $M/at/dir; $B put $M/at/dir/in din 7000
    yes "inline decmpfs text" | head -c 20000 > $M/at/c_inline.txt
    ditto --hfsCompression $M/at/c_inline.txt $M/at/c_inline.cmp; rm -f $M/at/c_inline.txt
    yes "compress me please, this text is very repetitive" | head -c 900000 > $M/at/c_rsrc.txt
    ditto --hfsCompression $M/at/c_rsrc.txt $M/at/c_rsrc.cmp; rm -f $M/at/c_rsrc.txt
    xattr -w user.onc "xattr on a compressed file" $M/at/c_rsrc.cmp
    yes "kept compressed text" | head -c 200000 > $M/at/keep_c.txt
    ditto --hfsCompression $M/at/keep_c.txt $M/at/keepc.cmp; rm -f $M/at/keep_c.txt
    ls -lO $M/at; for f in $M/at/*; do echo "== $f"; xattr -l "$f" | cut -c1-100 | head -8; done
    ;;
  fq*)
    for i in 1 2 3 4 5 6; do $B put $M/fq/a$i fqa$i 1000000; done
    $B put $M/fq/tiny fqt 200; $B put $M/fq/mid fqm 200000
    for i in $(seq 0 19); do $B put $M/fq/s$(printf %02d $i) fqs$i $((300 + 211 * i)); done
    ;;
  esac
}
remove() { # remove MOUNT  -- uses KIND
  local M=$1
  case $KIND in
  ovf) rm -rf $M/ovf/frag12 $M/ovf/frag40 $M/ovf/frag150 $M/ovf/rsrc $M/ovf/sp*;;
  attr) rm -rf $M/at/x5 $M/at/xbig $M/at/dir $M/at/c_inline.cmp $M/at/c_rsrc.cmp;;
  fq0|fqw) rm -rf $M/fq;;
  fq3) for i in 1 2 3 4 5 6; do rm -f $M/fq/a$i; done; rm -f $M/fq/tiny $M/fq/mid $M/fq/s*;;
  fq1) for i in 1 2 3 4 5 6; do rm -f $M/fq/a$i; sync; sleep 1; done; rm -f $M/fq/tiny $M/fq/mid $M/fq/s*;;
  esac
}
KIND=ovf  scenario hfsj-ovf  "Journaled HFS+" 24m 0
KIND=attr scenario hfsj-attr "Journaled HFS+" 24m 0
SETTLE=0 KIND=fq0 scenario apfs-fq0 APFS 24m 0
KIND=fq1  scenario apfs-fq1 APFS 24m 0
NOSYNC=1 SETTLE=0 KIND=fq3 scenario apfs-fq3 APFS 24m 0
SETTLE=0 KIND=fqw scenario apfs-fqw APFS 24m 1
ls -la "$OUT"
