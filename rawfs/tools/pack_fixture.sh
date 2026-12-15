#!/bin/bash
# pack_fixture.sh WORKDIR FAMILY TARBALL REL...  — packs the files REL (paths under
# WORKDIR, as the tests expect them under fixtures/) into fixtures/FAMILY/TARBALL
# (deterministic tar.xz) and rewrites fixtures/FAMILY/MANIFEST.sha256
# (sha256 of every packed file and of the tarball).
set -e
W=$1; F=$2; T=$3; shift 3
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
D="$ROOT/fixtures/$F"; mkdir -p "$D"
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -C "$W" -cf - "$@" | xz -9e -T1 > "$D/$T"
M="$D/MANIFEST.sha256"
[ -f "$M" ] && grep -v "  $T\$" "$M" > "$M.new" || : > "$M.new"
# drop stale lines for the same files
for f in "$@"; do b=$(basename "$f"); grep -v "  $b\$" "$M.new" > "$M.n2" || true; mv "$M.n2" "$M.new"; done
( cd "$W" && sha256sum "$@" | sed 's#  .*/#  #' ) >> "$M.new"
( cd "$D" && sha256sum "$T" ) >> "$M.new"
mv "$M.new" "$M"
ls -l "$D/$T"
