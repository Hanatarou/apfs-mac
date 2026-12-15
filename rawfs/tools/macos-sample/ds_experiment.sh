#!/bin/bash
# Real macOS directory statistics, step by step: one image per phase.
set -u
OUT="$PWD/out"; rm -rf "$OUT"; mkdir -p "$OUT"
clang -O1 -Wno-implicit-function-declaration -o /tmp/dirstats dirstats1.c || exit 1
D=$OUT/ds.dmg; M=/tmp/mnt-ds
hdiutil create -size 128m -fs APFS -volname ds -type UDIF "$D" || exit 1
snap() { # phase
  sync; sleep 2
  ls -leO@R $M > "$OUT/ls-$1.txt" 2>&1
  hdiutil detach $M || hdiutil detach -force $M
  hdiutil convert "$D" -format UDTO -o "$OUT/ds-$1" && mv "$OUT/ds-$1.cdr" "$OUT/ds-$1.raw" && gzip -9 "$OUT/ds-$1.raw"
  dev=$(hdiutil attach "$D" -nomount | grep -i apfs | grep -v Container | awk '{print $1}' | head -1)
  echo "== fsck $1"; fsck_apfs -n "$dev" 2>&1 | tail -4; hdiutil detach "$dev" >/dev/null
  hdiutil attach "$D" -mountpoint $M -nobrowse
}
hdiutil attach "$D" -mountpoint $M -nobrowse || exit 1
cd $M
mkdir on off; /tmp/dirstats on; echo rc=$?
snap 0empty
cd $M/on
head -c 10000 /dev/urandom > f1; : > f2; dd if=/dev/zero of=f3 bs=1 count=0 seek=100000 2>/dev/null; head -c 3000000 /dev/urandom > f4
mkdir -p sub/deep sub/emptydir; head -c 70000 /dev/urandom > sub/deep/h; head -c 5000 /dev/urandom > sub/s1
ln -s f1 sl; ln f1 sub/hl; cp -c f4 sub/clone; head -c 100 /dev/urandom > xa; xattr -w user.a hello xa
head -c 40000 /dev/urandom > ../off/o1
cd /; snap 1files
cd $M/on
rm f2; echo more >> f1; head -c 20000 /dev/urandom > sub/s1; mv sub/deep sub/emptydir/moved; mv f3 sub/f3moved; rm sub/hl; truncate -s 1000 f4
cd /; snap 2changes
cd $M/on
mkdir n; /tmp/dirstats n; echo nested rc=$?; head -c 3000 /dev/urandom > n/x; mkdir n/m; head -c 3000 /dev/urandom > n/m/y
mv f1 n/f1in; mv ../off/o1 sub/o1in
cd /; snap 3nested
