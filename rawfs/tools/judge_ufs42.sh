#!/usr/bin/env bash
# Builds NetBSD's fsck_ffs for Linux (test-only; the NetBSD sources are
# fetched from GitHub and never shipped here) and runs the 4.2BSD UFS tests
# with it as the judge.
#
# Why NetBSD: it is the only maintained checker that knows the 4.2BSD inode
# format (newfs -O 0). FreeBSD's fsck_ffs and kernel refuse such a
# superblock; the Linux driver (ufstype=old) mounts it read-only.
#
# The fixture fixtures/ufs/ufs42.img.gz was made with NetBSD's makefs
# (-t ffs -o version=0 -f 3000 -s 16m), whose version-0 support was completed
# for it: the 4.3BSD directory format and the 16-bit owners, and the
# superblock keeps FS_42INODEFMT. Then `fsck_ffs -y` once fixed makefs'
# cylinder-group summaries.
#
# The WAPBL journal code (sys/kern/vfs_wapbl.c in its userland mode, and
# sbin/fsck_ffs/wapbl.c) is compiled in too, so the log of a NetBSD WAPBL
# volume is checked and replayed like NetBSD's own fsck_ffs does.
#
# Usage: tools/judge_ufs42.sh [workdir]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
W=${1:-/tmp/ufs42-judge}
mkdir -p "$W"
if [ ! -d "$W/nb/.git" ]; then
  git clone --depth 1 --filter=blob:none --sparse https://github.com/NetBSD/src.git "$W/nb"
fi
git -C "$W/nb" sparse-checkout set sbin/fsck_ffs sbin/fsck sbin/dump sys/ufs sys/sys sys/kern
N="$W/nb"; S="$HERE/ufs42"
mkdir -p "$W/inc"; cp -a "$S/inc/." "$W/inc/"
ln -sfn "$N/sys/ufs" "$W/inc/ufs"
cp "$N/sys/sys/quota.h" "$N/sys/sys/wapbl.h" "$N/sys/sys/wapbl_replay.h" "$N/sys/sys/bitops.h" "$W/inc/sys/"
cp "$S/util.h" "$S/snapshot.h" "$S/stubs.c" "$W/"
cd "$W"
for f in dir inode main pass1 pass1b pass2 pass3 pass4 pass5 pass6 setup utilities fsutil \
         ffs_subr ffs_tables ffs_bswap ffs_appleufs quota2 wapbl vfs_wapbl; do
  src=""
  for d in sbin/fsck_ffs sbin/fsck sys/ufs/ffs sys/ufs/ufs sys/kern; do [ -f "$N/$d/$f.c" ] && src="$N/$d/$f.c" && break; done
  gcc -c -O1 -w -DWAPBL_DEBUG_PRINT=0 -D_GNU_SOURCE -include "$W/inc/compat.h" -I"$W/inc" -I"$W" \
      -I"$N/sbin/fsck_ffs" -I"$N/sbin/fsck" "$src" -o "$f.o"
done
gcc -c -w stubs.c -o stubs.o -I"$W/inc"
gcc -o fsck_ffs ./*.o
echo "fsck_ffs: $W/fsck_ffs"
[ -z "${BUILD_ONLY:-}" ] || exit 0
cd "$ROOT"
RAWFS_NBSD_FSCK="$W/fsck_ffs" RAWFS_SKIP_RESOURCES=1 RAWFS_REQUIRE_FIXTURES=1 RAWFS_REQUIRE_TOOLS=1 \
  cargo test --test all ufs_old42
