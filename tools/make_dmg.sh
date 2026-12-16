#!/bin/bash
# Makes disk images with the real hdiutil of macOS (GitHub runner), for the
# container tests of RawFSManager (fixtures/container-dmg). Output in ./out:
#   macos-dmg.tar.gz  the images (+ SOURCE.sha256, expected hashes, logs)
# Per image NAME: NAME.disk.sha256 = SHA-256 of the whole disk as the kernel
# reads it (dd of the attached device), NAME.udto.sha256 = SHA-256 of
# `hdiutil convert -format UDTO`, NAME.files.sha256 = SHA-256 of every file
# of the mounted volume, NAME.verify.txt = `hdiutil verify`.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
W="$PWD/work"; OUT="$PWD/out"; SRC="$W/src"; IMG="$W/img"
rm -rf "$W" "$OUT"; mkdir -p "$SRC" "$IMG" "$OUT"
sw_vers

python3 - "$SRC" "$HERE/base" <<'PY'
import os, sys
sys.path.insert(0, sys.argv[2])
from data import blob
root = sys.argv[1]
def put(p, b):
    p = os.path.join(root, p)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "wb").write(b)
for n in [0, 1, 511, 512, 4095, 4096, 4097, 65536, 1048579]:
    put("sizes/s%d" % n, blob("dmg-size-%d" % n, n))
put("big", blob("dmg-big", 3 * 1048576 + 17))
put("text.txt", b"DMG fixture\n" * 100)
for i in range(120):
    put("many/entry-%04d.txt" % i, ("entry %d\n" % i).encode() * (i + 1))
put("names/café", b"composed e-acute")
put("names/Mixed Case", b"case")
PY
(cd "$SRC" && find . -type f -print0 | sort -z | xargs -0 shasum -a 256) > "$OUT/SOURCE.sha256"

sha() { shasum -a 256 | awk '{print $1}'; }

# record NAME FILE: hashes of the whole disk, the udto and the files.
record() {
  name="$1"; file="$2"
  hdiutil verify "$file" > "$OUT/$name.verify.txt" 2>&1; echo "exit $?" >> "$OUT/$name.verify.txt"
  hdiutil imageinfo "$file" > "$OUT/$name.imageinfo.txt" 2>&1
  dev=$(hdiutil attach -nomount -readonly -noverify "$file" | head -1 | awk '{print $1}')
  echo "$name device $dev"
  sudo dd if="${dev/disk/rdisk}" bs=1m 2>/dev/null | sha > "$OUT/$name.disk.sha256"
  hdiutil detach "$dev" -force >/dev/null 2>&1
  mnt="$W/mnt-$name"; mkdir -p "$mnt"
  if hdiutil attach -readonly -noverify -mountpoint "$mnt" "$file" >/dev/null 2>&1; then
    (cd "$mnt" && find . -type f -not -path './.*' -print0 | sort -z | xargs -0 shasum -a 256) > "$OUT/$name.files.sha256"
    hdiutil detach "$mnt" -force >/dev/null 2>&1
  fi
  rm -f "$W/udto-$name.cdr"
  hdiutil convert "$file" -format UDTO -o "$W/udto-$name" >/dev/null 2>&1
  sha < "$W/udto-$name.cdr" > "$OUT/$name.udto.sha256"; rm -f "$W/udto-$name.cdr"
}

# A sparse image has no -srcfolder: made empty, then filled through a mount.
mks() { # NAME ARGS...
  name="$1"; shift
  hdiutil create "$@" -volname RFSDMG -ov "$IMG/$name" || { echo "FAILED create $name"; return; }
  f=$(ls -d "$IMG/$name".sparse* | head -1)
  mnt="$W/fill-$name"; mkdir -p "$mnt"
  hdiutil attach -mountpoint "$mnt" "$f" >/dev/null && cp -R "$SRC/." "$mnt/" && sync
  hdiutil detach "$mnt" -force >/dev/null 2>&1
  echo "created: $f"
}

mk() { # NAME ARGS...  (the image is IMG/NAME.<ext>)
  name="$1"; shift
  hdiutil create "$@" -srcfolder "$SRC" -volname RFSDMG -ov "$IMG/$name" || echo "FAILED create $name"
}

for fs in HFS+ APFS; do
  tag=$(echo "$fs" | tr 'A-Z+' 'a-z-' | sed 's/-$/p/'); size=40m
  mk "udrw-$tag" -size $size -fs "$fs" -format UDRW
  mk "udzo-$tag" -size $size -fs "$fs" -format UDZO
  mk "udzo9-$tag" -size $size -fs "$fs" -format UDZO -imagekey zlib-level=9
  mk "udbz-$tag" -size $size -fs "$fs" -format UDBZ
  mk "ulfo-$tag" -size $size -fs "$fs" -format ULFO
  mk "udto-$tag" -size $size -fs "$fs" -format UDTO
  mks "sb-$tag" -size $size -fs "$fs" -type SPARSEBUNDLE
  mks "sbsmall-$tag" -size $size -fs "$fs" -type SPARSEBUNDLE -imagekey sparse-band-size=2048
  mks "sparse-$tag" -size $size -fs "$fs" -type SPARSE
done
# A large sparse image: its band table is bigger than the first 4096 bytes.
mks sparse-big -size 3g -fs HFS+ -type SPARSE
mks sb-big -size 3g -fs HFS+ -type SPARSEBUNDLE
# Compressed with the ADC / LZMA codecs, if this hdiutil makes them.
mk ulmo -size 40m -fs HFS+ -format ULMO
# Several partitions and a plain data fork image.
mk udrw-multi -size 40m -layout SPUD -fs HFS+ -format UDRW
# Encrypted (only to see how it starts).
echo -n rfspass | hdiutil create -size 8m -fs HFS+ -encryption AES-128 -stdinpass -volname ENC -ov "$IMG/enc" >/dev/null 2>&1

ls -lR "$IMG" > "$OUT/ls.txt"
for f in "$IMG"/*; do
  b=$(basename "$f"); n="${b%%.*}"
  case "$n" in enc|ulmo) continue;; esac
  record "$n" "$f"
done
cp -R "$IMG" "$OUT/images"
tar -czf "$OUT/macos-dmg.tar.gz" -C "$OUT" images SOURCE.sha256 ls.txt $(cd "$OUT" && ls | grep -E '\.(sha256|txt)$' | grep -v -e '^SOURCE' -e '^ls.txt')
rm -rf "$OUT/images"
ls -l "$OUT"
