# Shared helpers of tools/undel_make_mac.sh and tools/undel_make_mac2.sh (sourced, runs on the macOS
# runner): the blob writer, the manifest, the clean detach with the system checker and `scenario`.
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
def frag(path, spacer, seed, pieces, size, fork=""):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + fork, "wb" if not fork else "ab") as a, open(spacer, "wb") as b:
        for i in range(pieces):
            a.write(blob("%s-%d" % (seed, i), size)); a.flush(); os.fsync(a.fileno())
            b.write(blob("sp-%d" % i, 4096 * 3)); b.flush(); os.fsync(b.fileno())
if __name__ == "__main__":
    a = sys.argv
    if a[1] == "put": put(a[2], a[3], int(a[4]))
    elif a[1] == "frag": frag(a[2], a[3], a[4], int(a[5]), int(a[6]), a[7] if len(a) > 7 else "")
PY
B="python3 /tmp/blob.py"


manifest() { # manifest MOUNT FILE  -- every file with its flag
  (cd $1 && find . -type f ! -path './.*' | sort | while read -r f; do
     if is_kept "$f"; then fl=K; else fl=D; fi
     printf '%s\t%s\t%s\t%s\n' "$fl" "${f#./}" "$(stat -f %z "$f")" "$(shasum -a 256 "$f" | cut -d' ' -f1)"
   done) > $2
}
finish() { # finish NAME DMG MOUNT
  [ -z "${NOSYNC:-}" ] && sync
  sleep "${SETTLE:-3}"
  # Wait until the system has really let go of the image (a detach can answer "busy" and finish later).
  local t; for t in $(seq 1 30); do
    mount | grep -q " on $3 " && hdiutil detach $3 > /dev/null 2>&1
    mount | grep -q " on $3 " || { hdiutil info | grep -q "$2" || break; }
    sleep 1
  done
  mount | grep -q " on $3 " && hdiutil detach -force $3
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
scenario() { # scenario NAME FS SIZE FILL(0/1)  (uses populate, remove and is_kept of the caller)
  local n=$1 fs=$2 size=$3 fill=$4 D=/tmp/$1.dmg M=/tmp/mnt-$1
  hdiutil create -size $size -fs "$fs" -volname undel -type UDIF $D >/dev/null || { echo "cannot create $n"; return; }
  hdiutil attach $D -mountpoint $M -nobrowse >/dev/null || return
  populate $M; sync; sleep 2
  manifest $M "$OUT/$n.manifest"
  remove $M
  if [ "$fill" = 1 ]; then sync; sleep 2; for i in $(seq 0 79); do $B put $M/fill/f$i fill$i 500000; done; fi
  finish $n $D $M
}
