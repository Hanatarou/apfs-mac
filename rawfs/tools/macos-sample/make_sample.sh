#!/bin/bash
# Makes small APFS images with the real macOS: directory statistics, ACLs,
# clones, hard links, compression, sparse files. Writes to ./out
set -u
OUT="$PWD/out"; rm -rf "$OUT"; mkdir -p "$OUT"
LOG="$OUT/log.txt"; exec > >(tee -a "$LOG") 2>&1
sw_vers; uname -a

make_image() {   # name size
  local name="$1" size="$2"
  rm -f "$OUT/$name.dmg"
  hdiutil create -size "$size" -fs APFS -volname "$name" -type UDIF "$OUT/$name.dmg" || return 1
  hdiutil attach "$OUT/$name.dmg" -mountpoint "/tmp/mnt-$name" -nobrowse || return 1
}
finish_image() { # name
  local name="$1"
  sync; sleep 2
  hdiutil detach "/tmp/mnt-$name" || hdiutil detach -force "/tmp/mnt-$name"
  # raw copy of the whole disk (partition map included)
  hdiutil convert "$OUT/$name.dmg" -format UDTO -o "$OUT/$name" && mv "$OUT/$name.cdr" "$OUT/$name.raw"
  gzip -9 "$OUT/$name.raw"
}

# ---------- 1. directory statistics ----------
if clang -O1 -Wno-implicit-function-declaration -o dirstats dirstats.c 2> "$OUT/dirstats-compile.txt"; then
  make_image dirstats 200m && {
    M=/tmp/mnt-dirstats
    mkdir -p $M/on
    ./dirstats $M > "$OUT/dirstats-probe.txt" 2>&1 || echo "probe ended $?"
    grep -c -- '-> 0' "$OUT/dirstats-probe.txt" || true
    for d in $M/p*; do head -c 5000 /dev/urandom > $d/f; done
    ls -leO@ $M > "$OUT/dirstats-ls.txt" 2>&1; ls -d $M/p* | head -0; true # > "$OUT/dirstats-listing.txt" 2>&1
    finish_image dirstats
  }
else
  echo "dirstats.c did not compile:"; cat "$OUT/dirstats-compile.txt"
  echo "--- SDK headers with 'apfs' in the name:"
  find "$(xcrun --show-sdk-path)" -iname '*apfs*' 2>/dev/null | head -20
fi

# ---------- 2. ACLs, clones, links, compression, sparse ----------
make_image misc 64m && {
  M=/tmp/mnt-misc
  mkdir -p $M/acl && cd $M/acl
  : > a1; chmod +a "everyone allow read" a1
  : > a2; chmod +a "everyone deny write" a2
  : > a3; chmod +a "everyone allow read,write,delete" a3; chmod +a "everyone deny execute" a3
  mkdir d4; chmod +a "everyone allow list,search,add_file,add_subdirectory,file_inherit,directory_inherit" d4
  : > a5; chmod +a "group:staff allow read" a5; chmod 600 a5
  ls -leO@ . > "$OUT/acl-listing.txt" 2>&1
  xattr -lx . a1 a2 a3 a5 > "$OUT/acl-xattrs.txt" 2>&1
  cd /
  mkdir -p $M/files && cd $M/files
  head -c 3000000 /dev/urandom > big
  cp -c big big-clone
  echo "edit" >> big-clone
  ln big hard1; ln -s big sym1
  yes "compress me please" | head -c 400000 > text
  ditto --hfsCompression text text-compressed 2>/dev/null || cp text text-compressed
  dd if=/dev/zero of=sparse bs=1 count=0 seek=5000000 2>/dev/null; echo end >> sparse
  xattr -w user.test hello text
  head -c 70000 /dev/urandom > withrsrc; cp withrsrc withrsrc/..namedfork/rsrc 2>/dev/null || true
  mkdir sub && cp text sub/t
  rm big-clone
  ls -leO@ . > "$OUT/files-listing.txt" 2>&1
  cd /
  finish_image misc
}

# ---------- 3. checker verdict of the system, for the record ----------
for n in dirstats misc; do
  [ -f "$OUT/$n.dmg" ] || continue
  dev=$(hdiutil attach "$OUT/$n.dmg" -nomount | grep -i apfs | grep -v Container | awk '{print $1}' | head -1)
  [ -n "$dev" ] && { echo "fsck_apfs -n $dev:"; fsck_apfs -n "$dev"; hdiutil detach "$dev"; }
done
ls -la "$OUT"
