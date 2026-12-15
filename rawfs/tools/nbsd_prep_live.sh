#!/usr/bin/env bash
# Fetches the NetBSD 10.2 amd64 live image from cdn.netbsd.org, checks its MD5
# and patches the boot.cfg inside it so the boot loader and the kernel use the
# serial console (same file length, so nothing else in the image moves).
# Used by tools/nbsd_job.py (the NetBSD VM that makes and judges the UFS fixtures).
# Usage: tools/nbsd_prep_live.sh [dir]   -> dir/live.img (default /home/claude/nbsdvm)
set -euo pipefail
D="${1:-/home/claude/nbsdvm}"
mkdir -p "$D/dl"
U=https://cdn.netbsd.org/pub/NetBSD/images/10.2
[ -f "$D/dl/NetBSD-10.2-amd64-live.img.gz" ] || curl -sSf -o "$D/dl/NetBSD-10.2-amd64-live.img.gz" "$U/NetBSD-10.2-amd64-live.img.gz"
curl -sSf -o "$D/dl/MD5" "$U/MD5"
want=$(awk '/amd64-live.img.gz/ {print $4}' "$D/dl/MD5")
got=$(md5sum "$D/dl/NetBSD-10.2-amd64-live.img.gz" | cut -d' ' -f1)
[ "$want" = "$got" ] || { echo "MD5 mismatch: $want vs $got"; exit 1; }
gunzip -c "$D/dl/NetBSD-10.2-amd64-live.img.gz" > "$D/live.img"
python3 -I - "$D/live.img" <<'PY'
import sys
f = open(sys.argv[1], "r+b")
old = b"menu=Boot normally:rndseed /var/db/entropy-file;boot\n"
f.seek(0); blob = f.read()
off = blob.index(old)
f.seek(off); b = f.read(400)
end = b.index(b"clear=1\n") + len(b"clear=1\n")
cur = b[:end]
new = b"menu=Boot normally:consdev com0;boot\ndefault=1\ntimeout=1\nclear=0\n"
new = b"#" + b"-" * (len(cur) - len(new) - 2) + b"\n" + new
assert len(new) == len(cur)
f.seek(off); f.write(new)
print("boot.cfg patched at", off)
PY
echo "$D/live.img"
