#!/bin/bash
# Host: wraps plain images in LUKS2 containers, each with its own master key
# and the passphrase "correct horse battery" (PBKDF2, 1000 iterations). Only
# the 1 MiB chunks that hold something are encrypted (python `cryptography`,
# aes-xts-plain64, tools/luks_judge.py); the rest stays a hole.
#   luks_wrap.sh OUT.img IN.img [OUT2.img IN2.img ...]
# A container whose name contains $LUKS_WRAP_FULL gets every chunk encrypted:
# a hole decrypts to noise, which matters to a reader that scans zeroed areas
# (the log of an XFS volume).
set -e
TOOLS=$(cd "$(dirname "$0")" && pwd)
PASS="correct horse battery"
T=$(mktemp -d)
while [ $# -ge 2 ]; do
  lk=$1; img=$2; shift 2
  SIZE=$(stat -c %s "$img")
  rm -f "$lk" $T/mk; truncate -s $((SIZE + 20*1024*1024)) "$lk"
  printf %s "$PASS" | cryptsetup luksFormat --batch-mode --key-file - --type luks2 --luks2-keyslots-size 524288 --luks2-metadata-size 16384 --sector-size 512 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 "$lk"
  printf %s "$PASS" | cryptsetup luksDump --dump-volume-key --volume-key-file "$T/mk" --key-file - "$lk" >/dev/null
  poff=$(python3 -I - "$lk" <<'PY'
import sys,struct,json
b=open(sys.argv[1],'rb').read(1<<20)
hs=struct.unpack('>Q',b[8:16])[0]; j=b[4096:hs].split(b'\0')[0]
print(json.loads(j)['segments']['0']['offset'])
PY
)
  FULL=
  if [ -n "$LUKS_WRAP_FULL" ] && [[ "$lk" == *"$LUKS_WRAP_FULL"* ]]; then FULL=1; fi
  if [ -n "$FULL" ]; then
    # everything encrypted: one call over the whole image
    python3 -I "$TOOLS/luks_judge.py" enc "$lk" "$(od -An -tx1 -v "$T/mk" | tr -d ' \n')" xts-plain64 "$poff" 512 0 "$img" 0 "$SIZE"
    truncate -s $((poff + SIZE)) "$lk"
    continue
  fi
  for off in $(seq 0 $((SIZE / 1048576 - 1))); do
    dd if="$img" of="$T/chunk" bs=1048576 skip=$off count=1 2>/dev/null
    if [ -n "$(tr -d '\0' < "$T/chunk" | head -c1)" ]; then
      python3 -I "$TOOLS/luks_judge.py" enc "$lk" "$(od -An -tx1 -v "$T/mk" | tr -d ' \n')" xts-plain64 "$poff" 512 0 "$T/chunk" $((off * 1048576)) 1048576
    fi
  done
  truncate -s $((poff + SIZE)) "$lk"
done
rm -rf "$T"
