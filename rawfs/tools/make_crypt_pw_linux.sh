#!/bin/bash
# Run in the Linux VM: a v1 policy made by e4crypt from a passphrase.
set -x
T=$(dirname "$(realpath "$0")"); R=$(dirname "$T"); O=$R/fixtures/crypt
mkdir -p $O; I=$O/ext4-crypt-pw.img; M=/tmp/cpw-mnt; mkdir -p $M
rm -f $I; truncate -s 16M $I; mkfs.ext4 -q -F -O encrypt -b 4096 $I
mount -o loop $I $M
mkdir $M/secret
OUT=$(echo "correct horse battery" | e4crypt add_key -q $M 2>&1); echo "$OUT"
DESC=$(echo "$OUT" | grep -o '\[[0-9a-f]*\]' | tr -d '[]' | head -1)
[ -z "$DESC" ] && DESC=$(e4crypt get_policy $M 2>/dev/null)
e4crypt set_policy $DESC $M/secret
echo "policy desc $DESC"
printf 'passphrase file\n' > $M/secret/note.txt
mkdir $M/secret/sub; printf 'inner\n' > $M/secret/sub/in.txt
sync
python3 - <<PY
import hashlib
print("sha", hashlib.sha256(b"passphrase file\n").hexdigest())
PY
umount $M
echo "$DESC" > $O/ext4-crypt-pw.desc
