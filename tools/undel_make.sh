#!/bin/bash
# Images of APFS and HFS+ volumes with deleted files, made by the real macOS:
# files are written, then deleted by the system (rm), then the disk image is
# detached and copied raw. Each image has a manifest (path, size, sha256) of
# every file at the moment before the deletion; D = deleted, K = kept.
set -u
OUT="$PWD/out"; rm -rf "$OUT"; mkdir -p "$OUT"
exec > >(tee "$OUT/log.txt") 2>&1
sw_vers
cat > /tmp/blob.py <<'PY'
import hashlib, os, sys
def blob(seed, n):
    seed = seed.encode()
    out = bytearray(); i = 0
    while len(out) < n:
        head = hashlib.sha256(seed + b":" + str(i).encode()).digest()
        fill = (b"RawFSManager fixture %d\n" % i) * 200
        out += head + fill[:4096 - len(head)]
        i += 1
    return bytes(out[:n])
def put(path, seed, n):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f: f.write(blob(seed, n))
def frag(path, spacer, seed, pieces, size):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as a, open(spacer, "wb") as b:
        for i in range(pieces):
            a.write(blob("%s-%d" % (seed, i), size)); a.flush(); os.fsync(a.fileno())
            b.write(blob("sp-%d" % i, 4096 * 3)); b.flush(); os.fsync(b.fileno())
if __name__ == "__main__":
    a = sys.argv
    if a[1] == "put": put(a[2], a[3], int(a[4]))
    elif a[1] == "frag": frag(a[2], a[3], a[4], int(a[5]), int(a[6]))
PY
B="python3 /tmp/blob.py"

populate() { # populate MOUNT  -- the files the scenarios delete or keep
  local M=$1
  $B put $M/keep/k1 keep1 50000; $B put $M/keep/k2 keep2 300
  $B put $M/d/small.txt small 100
  $B put $M/d/text.bin text 40000
  $B put $M/d/empty.bin e 0
  $B frag $M/d/big.bin $M/d/spacer big 48 65536
  mkdir -p $M/many; for i in $(seq 0 149); do $B put $M/many/e$(printf %03d $i) many$i $((300 + i * 17)); done
  $B put $M/tree/a/t0 t0 5000; $B put $M/tree/a/b/t1 t1 9000; $B put $M/tree/a/b/c/t2 t2 12000; $B put $M/tree/z/t3 t3 700
  yes "compress me please, this text is very repetitive" | head -c 300000 > $M/d/ctext.txt
  ditto --hfsCompression $M/d/ctext.txt $M/d/ctext.cmp 2>/dev/null; rm -f $M/d/ctext.txt
  $B put $M/d/clonesrc clonesrc 1000000
  cp -c $M/d/clonesrc $M/d/clonecopy 2>/dev/null || cp $M/d/clonesrc $M/d/clonecopy
  $B put $M/d/xattr.bin xa 3000; xattr -w user.test hello $M/d/xattr.bin
  $B put $M/d/hard1 hard 6000; ln $M/d/hard1 $M/d/hard2
  dd if=/dev/zero of=$M/d/sparse.bin bs=1 count=0 seek=3000000 2>/dev/null; $B put $M/d/spdata sp 8000
  dd if=$M/d/spdata of=$M/d/sparse.bin bs=1 seek=2000000 conv=notrunc 2>/dev/null; rm -f $M/d/spdata
}
manifest() { # manifest MOUNT FILE  -- every file with its flag
  (cd $1 && find . -type f ! -path './.*' | sort | while read -r f; do
     case "$f" in ./keep/*|./d/clonesrc|./d/hard2) fl=K;; *) fl=D;; esac
     printf '%s\t%s\t%s\t%s\n' "$fl" "${f#./}" "$(stat -f %z "$f")" "$(shasum -a 256 "$f" | cut -d' ' -f1)"
   done) > $2
}
remove() { # remove MOUNT
  local M=$1
  rm -rf $M/d/small.txt $M/d/text.bin $M/d/empty.bin $M/d/big.bin $M/d/spacer $M/many $M/tree $M/d/ctext.cmp \
         $M/d/clonecopy $M/d/xattr.bin $M/d/hard1 $M/d/sparse.bin
  # clonesrc, hard2 and keep/ stay
}
finish() { # finish NAME DMG MOUNT
  sync; sleep 3
  hdiutil detach $3 || hdiutil detach -force $3
  hdiutil convert "$2" -format UDTO -o "$OUT/$1" >/dev/null && mv "$OUT/$1.cdr" "$OUT/$1.raw"
  rm -f "$2"
  # The real checker of the system, on a copy (attaching changes a container).
  local C=/tmp/$1.check.raw DEV
  cp "$OUT/$1.raw" $C
  DEV=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage $C | awk '/Apple_APFS|Apple_HFS/ {print $1; exit}')
  case "$1" in
    apfs*) fsck_apfs -n "$DEV" > "$OUT/$1.verify" 2>&1;;
    *) fsck_hfs -fn "$DEV" > "$OUT/$1.verify" 2>&1;;
  esac
  echo "exit $?" >> "$OUT/$1.verify"
  hdiutil detach "${DEV%s*}" > /dev/null || hdiutil detach -force "${DEV%s*}" > /dev/null
  rm -f $C
  gzip -9 "$OUT/$1.raw"
}
scenario() { # scenario NAME FS SIZE FILL(0/1)
  local n=$1 fs=$2 size=$3 fill=$4 D=/tmp/$1.dmg M=/tmp/mnt-$1
  hdiutil create -size $size -fs "$fs" -volname undel -type UDIF $D >/dev/null || { echo "cannot create $n"; return; }
  hdiutil attach $D -mountpoint $M -nobrowse >/dev/null || return
  populate $M; sync; sleep 2
  manifest $M "$OUT/$n.manifest"
  remove $M
  if [ "$fill" = 1 ]; then sync; sleep 2; for i in $(seq 0 79); do $B put $M/fill/f$i fill$i 500000; done; fi
  finish $n $D $M
}
scenario apfs-clean   APFS 24m 0
scenario apfs-fill    APFS 24m 1
scenario hfsj-clean   "Journaled HFS+" 24m 0
scenario hfsj-fill    "Journaled HFS+" 24m 1
scenario hfs-clean    "HFS+" 24m 0
scenario hfsx-clean   "Case-sensitive HFS+" 24m 0
ls -la "$OUT"
