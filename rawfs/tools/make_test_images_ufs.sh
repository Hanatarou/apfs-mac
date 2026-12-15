#!/usr/bin/env bash
# Builds the UFS1/UFS2 fixtures inside the FreeBSD 15.1 VM (newfs, the native
# kernel and the native tools), so every image is one FreeBSD itself made.
#
#   fixtures/ufs/<name>.img.gz    gzip -n of the image
#   fixtures/ufs/<name>.manifest  one line per object, written by FreeBSD:
#       T|path|mode-octal|uid|gid|flags-octal|size|nlink|ino|sha256|link
#     and one line per extended attribute:
#       X|path|namespace|name|hex value
#   fixtures/ufs/<name>.dumpfs    dumpfs header (for reference)
#   fixtures/ufs/<name>.fsck      fsck_ffs -n output after unmount
#
# Usage: tools/make_test_images_ufs.sh   (needs tools/fbsd_job.sh)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
OUT="$ROOT/fixtures/ufs"
JOB=$(mktemp -d /tmp/ufs-fixtures.XXXXXX)
mkdir -p "$OUT" "$JOB/out"
# The guest's job disk is sized from the job folder: room for the results.
dd if=/dev/zero of="$JOB/pad" bs=1M count=120 status=none

cat > "$JOB/run.sh" <<'EOS'
cd /job
rm -f pad
exec > /job/out/log.txt 2>&1
W=/tmp/w; mkdir -p $W /mnt/u

gen() { # gen SIZE FILE TAG  -- numbered text lines, different in every block
  yes "$3 ufs fixture line" | nl -ba | head -c $1 > $2
}

populate() { # populate DIR UFS-VERSION
  D=$1
  mkdir -p $D/files $D/sparse $D/links $D/deep/a/b/c/d/e/f/g/h/i/j $D/big $D/attrs $D/flags $D/perm
  for s in 0 1 511 512 513 2047 4095 4096 4097 8191 8192 8193 32767 32768 32769 65536 100000 393216 393217 1048579; do
    gen $s $D/files/f$s "s$s"
  done
  gen 5300007 $D/files/large "large"
  gen 300 $D/deep/a/b/c/d/e/f/g/h/i/j/leaf "leaf"
  # sparse files: a hole at the start, in the middle and past the double
  # indirect range of small blocks
  truncate -s 10000000 $D/sparse/hole
  printf 'middle' | dd of=$D/sparse/hole bs=1 seek=5000000 conv=notrunc 2>/dev/null
  printf 'tail' | dd of=$D/sparse/hole bs=1 seek=9999996 conv=notrunc 2>/dev/null
  truncate -s 3000000000 $D/sparse/far
  printf 'far-start' | dd of=$D/sparse/far bs=1 seek=0 conv=notrunc 2>/dev/null
  printf 'far-mid' | dd of=$D/sparse/far bs=1 seek=70000000 conv=notrunc 2>/dev/null
  printf 'far-end' | dd of=$D/sparse/far bs=1 seek=2999999993 conv=notrunc 2>/dev/null
  truncate -s 123457 $D/sparse/empty
  # links
  ln -s ../files/f100000 $D/links/fast
  ln -s "/$(printf 'long-target-%.0s' 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16)/end" $D/links/slow
  ln -s "$(printf 'x%.0s' $(jot 59))" $D/links/len59
  ln -s "$(printf 'y%.0s' $(jot 60))" $D/links/len60
  ln -s "$(printf 'z%.0s' $(jot 119))" $D/links/len119
  ln -s "$(printf 'w%.0s' $(jot 120))" $D/links/len120
  ln $D/files/f4097 $D/links/hard1
  ln $D/files/f4097 $D/links/hard2
  mkfifo $D/links/fifo
  # a directory of many blocks (and past the direct blocks for small ones)
  for i in $(jot 1500); do
    : > $D/big/entry-with-a-rather-long-name-number-$i
  done
  for i in $(jot 300 1 600 2); do
    rm $D/big/entry-with-a-rather-long-name-number-$i
  done
  # names
  gen 10 "$D/files/acentuação ção.txt" uni
  gen 10 "$D/files/$(printf 'n%.0s' $(jot 255))" longname
  # owners and modes
  gen 100 $D/perm/owned own; chown 1001:2002 $D/perm/owned
  gen 100 $D/perm/suid suid; chmod 4755 $D/perm/suid
  mkdir $D/perm/sticky; chmod 1777 $D/perm/sticky
  gen 100 $D/perm/none none; chmod 000 $D/perm/none
  # extended attributes (UFS2 keeps them in the inode's extattr area)
  if [ $2 = 2 ]; then
    gen 50 $D/attrs/one a1
    setextattr user greeting "hello world" $D/attrs/one
    setextattr user empty "" $D/attrs/one
    setextattr system sys.value "system data" $D/attrs/one
    gen 50 $D/attrs/big a2
    setextattr user big "$(printf 'B%.0s' $(jot 5000))" $D/attrs/big
    setextattr user more "$(printf 'M%.0s' $(jot 40000))" $D/attrs/big
    mkdir $D/attrs/dir
    setextattr user ondir "dir value" $D/attrs/dir
  fi
  # flags
  gen 10 $D/flags/uchg u1; chflags uchg $D/flags/uchg
  gen 10 $D/flags/uappnd u2; chflags uappnd $D/flags/uappnd
  gen 10 $D/flags/schg u3; chflags schg $D/flags/schg
  gen 10 $D/flags/sappnd u4; chflags sappnd $D/flags/sappnd
  gen 10 $D/flags/nodump u5; chflags nodump $D/flags/nodump
}

manifest() { # manifest MOUNTPOINT OUTFILE   (few forks: the guest is slow)
  ( cd $1
    find . -mindepth 1 -print0 | sort -z | xargs -0 stat -f '%HT|%N|%Op|%u|%g|%Of|%z|%l|%i'
    find . -type f -print0 | sort -z | xargs -0 sha256 -r | sed 's/^\([0-9a-f]*\) \(.*\)$/H|\2|\1/'
    find . -type l | sort | while IFS= read -r p; do echo "L|$p|$(readlink "$p")"; done
    for p in $(find ./attrs -mindepth 1 2>/dev/null); do
      for ns in user system; do
        for n in $(lsextattr -q $ns "$p" 2>/dev/null); do
          echo "X|$p|$ns|$n|$(getextattr -qx $ns $n "$p" | tr -d ' \n')"
        done
      done
    done ) > $2
}

mkimg() { # mkimg NAME MB NEWFS-ARGS...
  N=$1; MB=$2; shift 2
  V=2; case "$*" in *-O1*) V=1;; esac
  truncate -s ${MB}m $W/$N.img
  MD=$(mdconfig -a -t vnode -f $W/$N.img)
  newfs "$@" /dev/$MD > /job/out/$N.newfs 2>&1
  if ! mount /dev/$MD /mnt/u; then
    echo "mount failed for $N"; mdconfig -d -u $MD; rm -f $W/$N.img; return
  fi
  populate /mnt/u $V
  manifest /mnt/u /job/out/$N.manifest
  umount /mnt/u
  fsck_ffs -n /dev/$MD > /job/out/$N.fsck 2>&1; echo "fsck exit $?" >> /job/out/$N.fsck
  dumpfs /dev/$MD | head -60 > /job/out/$N.dumpfs
  mdconfig -d -u $MD
  gzip -n -9 -c $W/$N.img > /job/out/$N.img.gz
  rm -f $W/$N.img
}

mkimg u2su   96 -O2 -U
mkimg u2     96 -O2
mkimg u2j    96 -O2 -j
mkimg u2b4k  96 -O2 -U -b 4096 -f 512
mkimg u2b64k 128 -O2 -U -b 65536 -f 8192
mkimg u2f1   96 -O2 -b 8192 -f 8192
mkimg u1     96 -O1
mkimg u1su   96 -O1 -U
mkimg u1b4k  96 -O1 -b 4096 -f 512
mkimg u2gj   64 -O2 -J

# Empty volumes for the writer (and a small one to fill).
empty() { # empty NAME MB NEWFS-ARGS...
  N=$1; MB=$2; shift 2
  truncate -s ${MB}m $W/$N.img
  MD=$(mdconfig -a -t vnode -f $W/$N.img)
  newfs "$@" /dev/$MD > /job/out/$N.newfs 2>&1
  dumpfs /dev/$MD | head -60 > /job/out/$N.dumpfs
  mdconfig -d -u $MD
  gzip -n -9 -c $W/$N.img > /job/out/$N.img.gz
  rm -f $W/$N.img
}
empty e2su   32 -O2 -U
empty e2     32 -O2
empty e2b4k  32 -O2 -U -b 4096 -f 512
empty e2b64k 64 -O2 -b 65536 -f 8192
empty e1     32 -O1
empty e1b4k  32 -O1 -U -b 4096 -f 512
empty e2j    32 -O2 -j
empty e2tiny 4  -O2 -U -b 4096 -f 512
empty e1tiny 4  -O1 -b 4096 -f 512

# A volume left mounted (fs_clean = 0) and one with a snapshot.
truncate -s 32m $W/dirty.img
MD=$(mdconfig -a -t vnode -f $W/dirty.img)
newfs -O2 -U /dev/$MD > /dev/null
mount /dev/$MD /mnt/u
echo data > /mnt/u/inside; sync; sleep 2
cp $W/dirty.img $W/dirty-copy.img
umount /mnt/u; mdconfig -d -u $MD
gzip -n -9 -c $W/dirty-copy.img > /job/out/dirty.img.gz

truncate -s 32m $W/snap.img
MD=$(mdconfig -a -t vnode -f $W/snap.img)
newfs -O2 -U /dev/$MD > /dev/null
mount /dev/$MD /mnt/u
echo before > /mnt/u/kept
mksnap_ffs /mnt/u/.snap/s1
echo after > /mnt/u/later
umount /mnt/u
fsck_ffs -n /dev/$MD > /job/out/snap.fsck 2>&1
mdconfig -d -u $MD
gzip -n -9 -c $W/snap.img > /job/out/snap.img.gz

# FreeBSD makefs, native and big endian.
mkdir -p $W/tree
populate $W/tree 1
# makefs sizes the image from apparent size: drop the huge sparse files.
rm -f $W/tree/sparse/far $W/tree/sparse/hole
for v in 1 2; do
  for e in le be; do
    makefs -t ffs -B $e -o version=$v -s 64m $W/mk$v$e.img $W/tree > /job/out/mk$v$e.newfs 2>&1
    gzip -n -9 -c $W/mk$v$e.img > /job/out/mk$v$e.img.gz
  done
done
manifest $W/tree /job/out/mk.manifest
ls -l /job/out
EOS

"$HERE/fbsd_job.sh" "$JOB"
cp "$JOB"/out/* "$OUT"/
echo "results in $OUT; console in $JOB/console.log"
tail -5 "$OUT/log.txt" || true
