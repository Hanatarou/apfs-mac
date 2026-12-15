#!/bin/bash
# Host tools only (cryptsetup, mkfs.ext4, python3 with `cryptography`):
# small LUKS1/LUKS2 images holding an ext4 volume, for tests that must run
# without cryptsetup. Passphrase: "correct horse battery". Output:
# fixtures/luks/*.img.gz and fixtures/luks/EXPECT (name cipher sector sha256).
set -e
OUT=${OUT:-$(dirname "$0")/../fixtures/luks}
TOOLS=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$OUT"; T=$(mktemp -d); : > "$OUT/EXPECT"
PASS="correct horse battery"
python3 -I - "$T" <<'PY'
import random, sys, os
d = sys.argv[1] + "/tree"; os.makedirs(d + "/sub")
open(d + "/a.bin", "wb").write(random.Random(1).randbytes(300000))
open(d + "/sub/b.txt", "wb").write(b"hello luks")
PY
SHA=$(sha256sum "$T/tree/a.bin" | cut -d' ' -f1)
make() { # name cipherspec sector formatargs...
  local name=$1 cipher=$2 sector=$3; shift 3
  local img=$T/$name.img
  truncate -s 20M "$img"; rm -f "$T/mk"
  printf %s "$PASS" | cryptsetup luksFormat --batch-mode --key-file - "$@" "$img"
  printf %s "$PASS" | cryptsetup luksDump --dump-volume-key --volume-key-file "$T/mk" --key-file - "$img" >/dev/null
  local poff=$(python3 -I - "$img" <<'PY'
import sys,struct,json
b=open(sys.argv[1],'rb').read(1<<20)
if b[6:8]==b'\x00\x01': print(struct.unpack('>I',b[104:108])[0]*512)
else:
    hs=struct.unpack('>Q',b[8:16])[0]; j=b[4096:hs].split(b'\0')[0]
    print(json.loads(j)['segments']['0']['offset'])
PY
)
  local size=1048576
  rm -f "$T/p.img"; truncate -s $size "$T/p.img"
  mkfs.ext4 -q -F -O ^has_journal -b 1024 -d "$T/tree" "$T/p.img"
  python3 -I "$TOOLS/luks_judge.py" enc "$img" "$(od -An -tx1 -v "$T/mk" | tr -d ' \n')" "$cipher" "$poff" "$sector" 0 "$T/p.img" 0 "$size"
  truncate -s $((poff + size)) "$img"
  gzip -9 -c "$img" > "$OUT/$name.img.gz"
  echo "$name $cipher $sector $SHA" >> "$OUT/EXPECT"
}
make l1-xts-sha256 xts-plain64 512 --type luks1 --cipher aes-xts-plain64 --key-size 512 --hash sha256 --pbkdf-force-iterations 1000
make l1-cbc-essiv-sha1 cbc-essiv:sha256 512 --type luks1 --cipher aes-cbc-essiv:sha256 --key-size 256 --hash sha1 --pbkdf-force-iterations 1000
make l2-argon2id-xts xts-plain64 512 --type luks2 --luks2-keyslots-size 524288 --luks2-metadata-size 16384 --sector-size 512 --pbkdf argon2id --pbkdf-memory 16384 --pbkdf-parallel 2 --pbkdf-force-iterations 4
make l2-argon2i-4k xts-plain64 4096 --type luks2 --luks2-keyslots-size 524288 --luks2-metadata-size 16384 --sector-size 4096 --pbkdf argon2i --pbkdf-memory 16384 --pbkdf-parallel 1 --pbkdf-force-iterations 4
make l2-pbkdf2-cbc-plain64 cbc-plain64 512 --type luks2 --luks2-keyslots-size 524288 --luks2-metadata-size 16384 --sector-size 512 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --cipher aes-cbc-plain64 --key-size 256
rm -rf "$T"
