#!/usr/bin/env bash
# Fetches the two NetBSD 1.6.2 i386 install floppies (serial console variant)
# from archive.netbsd.org and checks their MD5. tools/nbsd162_job.py boots them.
# Usage: tools/nbsd162_prep.sh [dir]   (default /home/claude/nbsdvm/n162)
set -euo pipefail
D="${1:-/home/claude/nbsdvm/n162}"; mkdir -p "$D"
U=https://archive.netbsd.org/pub/NetBSD-archive/NetBSD-1.6.2/i386/installation/floppy
for f in boot-com1.fs boot-com2.fs MD5; do [ -f "$D/$f" ] || curl -sSf -o "$D/$f" "$U/$f"; done
for f in boot-com1.fs boot-com2.fs; do
  want=$(awk -v f="($f)" '$2==f {print $4}' "$D/MD5"); got=$(md5sum "$D/$f" | cut -d' ' -f1)
  [ "$want" = "$got" ] || { echo "MD5 mismatch for $f"; exit 1; }
done
echo "$D"
