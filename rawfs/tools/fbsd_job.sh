#!/usr/bin/env bash
# Runs JOBDIR/run.sh in a FreeBSD 15.1 VM (tools/fbsd_job.py); results come
# back in JOBDIR/res. Fetches and checks the VM image on first use.
# Usage: tools/fbsd_job.sh JOBDIR     (FBSD_DIR: where the image lives, default /home/claude/fbsdvm)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
D="${FBSD_DIR:-/home/claude/fbsdvm}"
if [ ! -f "$D/fbsd.raw" ]; then
  mkdir -p "$D/dl"
  U=https://download.freebsd.org/releases/VM-IMAGES/15.1-RELEASE/amd64/Latest
  N=FreeBSD-15.1-RELEASE-amd64-ufs.raw.xz
  [ -f "$D/dl/$N" ] || curl -sSf -o "$D/dl/$N" "$U/$N"
  curl -sSf -o "$D/dl/CHECKSUM.SHA256" "$U/CHECKSUM.SHA256"
  want=$(awk -v n="$N" '$2 == "(" n ")" {print $4}' "$D/dl/CHECKSUM.SHA256")
  got=$(sha256sum "$D/dl/$N" | cut -d' ' -f1)
  [ "$want" = "$got" ] || { echo "SHA256 mismatch: $want vs $got"; exit 1; }
  xz -dc "$D/dl/$N" | dd of="$D/fbsd.raw" bs=1M conv=sparse status=none
fi
export FBSD_IMG="$D/fbsd.raw"
exec python3 -I "$HERE/fbsd_job.py" "$1"
