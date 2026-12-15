#!/bin/bash
# An APFS volume encrypted by a real macOS (passphrase rawfs-test-1), for
# tests/all/apfs_encrypted.rs (fixtures/apfs-mac/macos-encrypted.bin.gz).
# Run on the macOS runner like make_sample.sh; the volume holds secret.txt.
set -u
OUT="$PWD/out"; rm -rf "$OUT"; mkdir -p "$OUT"
D=$OUT/enc.dmg; M=/tmp/mnt-enc
hdiutil create -size 64m -fs APFS -volname enc -type UDIF "$D" || exit 1
hdiutil attach "$D" -mountpoint $M -nobrowse || exit 1
echo "rawfs encrypted sample" > $M/secret.txt
head -c 300000 /dev/urandom > $M/random.bin
sync; sleep 2
vol=$(diskutil info -plist $M | plutil -extract DeviceIdentifier raw -o - -)
diskutil apfs encryptVolume "$vol" -user disk -passphrase rawfs-test-1 || exit 1
# wait for the encryption to finish
for i in $(seq 1 120); do
  diskutil apfs list | grep -q "Encryption Progress" || break
  sleep 2
done
sync; sleep 2
hdiutil detach $M || hdiutil detach -force $M
hdiutil convert "$D" -format UDTO -o "$OUT/enc" && mv "$OUT/enc.cdr" "$OUT/enc.raw" && gzip -9 "$OUT/enc.raw"
dev=$(hdiutil attach "$D" -nomount | grep -i apfs | grep -v Container | awk '{print $1}' | head -1)
echo "== fsck"; fsck_apfs -n "$dev" 2>&1 | tail -4; hdiutil detach "$dev" >/dev/null
mv "$OUT/enc.raw.gz" "$OUT/macos-encrypted.bin.gz"
