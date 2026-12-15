#!/usr/bin/env bash
# Judge for UFS volumes with a NetBSD WAPBL journal: builds NetBSD's fsck_ffs
# for Linux (tools/judge_ufs42.sh does the build; run it once) and runs the
# tests of tests/all/ufs_wapbl.rs with it. Fixture: fixtures/ufs/wapbl.img.gz and wapbl_dirty.img.gz
# (tools/make_ufs_wapbl_netbsd.sh).
# Usage: tools/judge_ufs_wapbl.sh [workdir]   (workdir of judge_ufs42.sh)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(dirname "$HERE")"
W=${1:-/tmp/ufs42-judge}
[ -x "$W/fsck_ffs" ] || { echo "run tools/judge_ufs42.sh first (builds $W/fsck_ffs)"; exit 1; }
cd "$ROOT"
RAWFS_NBSD_FSCK="$W/fsck_ffs" RAWFS_SKIP_RESOURCES=1 RAWFS_REQUIRE_FIXTURES=1 RAWFS_REQUIRE_TOOLS=1 \
  cargo test --test all ufs_wapbl
