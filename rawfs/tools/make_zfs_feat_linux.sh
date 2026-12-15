#!/usr/bin/env bash
# Runs in the Linux VM (as root) with an OpenZFS build that has the features
# below (dRAID, RAID-Z expansion and fast_dedup need OpenZFS 2.3; block
# cloning 2.2 with zfs_bclone_enabled). Every pool is written by the kernel;
# each section is skipped, with a message, when the tools or the module do
# not know the feature. Output (images, manifests) goes to $OUT (fixtures/):
#   zfs-draid-{0..4}   rfdr    draid1:2d:5c:1s, files written, one deleted
#   zfs-draid2-{0..6}  rfdr2   draid2:3d:7c:0s
#   zfs-rzx-{0..3}     rfrzx   raidz1 of 3 disks, files, expanded to 4, more files
#   zfs-rm-{0,1}       rfrm    two disks, files on both, one disk removed, more files
#   zfs-brt-0          rfbrt   cloned files (cp --reflink=always)
#   zfs-dd-0           rfdd    dedup=sha256, identical files (legacy table)
#   zfs-fdt-0          rffdt   fast_dedup, dedup log flushed into the table
#   zfs-fdtl-0         rffdl   fast_dedup, dedup log left unflushed
#   zfs-rb-{0..2}      rfrb    mirror whose member was replaced by a sequential
#                              rebuild (member 1 is the detached old disk)
#   zfs-rd-0 (+ .redacted)  rfrd   a received redacted snapshot
#
# Pools that do not need a 2.3 feature are made with compatibility=openzfs-2.2
# (so that OpenZFS 2.2 reads them too); rzx and fdt/fdtl use openzfs-2.3.
# Judges (every image, on a copy, before it is kept): `zdb -e -bcc` (no leaks,
# every checksum), import + `zpool scrub` (no errors, nothing repaired) and the
# tree the kernel mounts equals the stored manifest. Failures end the script
# with FEAT-FAILED.
#
# Environment: OUT (default fixtures/ of the repo), ZFS_BUILD (prefix of a
# private OpenZFS build, e.g. /home/claude/zfsbuild/inst: its bin/sbin/lib are
# used and its spl.ko/zfs.ko, from $ZFS_BUILD/ko, are insmod'ed when the zfs
# module is not loaded).
set -x
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
OUT=${OUT:-$ROOT/fixtures}
mkdir -p "$OUT"
# The pools are built and judged on a tmpfs (the VM root is a 9p share: far
# too slow for 200 MB images); the finished images are copied, sparse, to $OUT.
W=${WORKDIR:-/tmp/featw}
mkdir -p "$W"
mountpoint -q "$W" || mount -t tmpfs -o size=${WORKSIZE:-1400m} tmpfs "$W"
P=/tmp/feat; mkdir -p $P
J=$W/j
FAILED=0

if [ -n "${ZFS_BUILD:-}" ]; then
  export PATH=$ZFS_BUILD/sbin:$ZFS_BUILD/bin:$PATH
  export LD_LIBRARY_PATH=$ZFS_BUILD/lib
  export ZPOOL_COMPAT_PATH=$ZFS_BUILD/share/zfs/compatibility.d
  grep -q '^zfs ' /proc/modules || {
    insmod $ZFS_BUILD/ko/spl.ko && insmod $ZFS_BUILD/ko/zfs.ko || echo "cannot load the zfs module"
  }
fi
echo "zfs: $(zpool version 2>&1 | tr '\n' ' ')"
echo 268435456 > /sys/module/zfs/parameters/zfs_arc_max 2>/dev/null

# deterministic, compressible content (tools/base/data.py)
cat > $P/wb.py <<EOF
import sys
sys.path.insert(0, "$ROOT/tools/base")
from data import blob
open(sys.argv[1], "wb").write(blob(sys.argv[2], int(sys.argv[3])))
EOF
w() { python3 -I $P/wb.py "$@" || { echo "WRITE-FAILED $*"; FAILED=1; }; }
# manifest.py DIR OUT [tolerant]: with a third argument files that cannot
# be read are left out (a redacted dataset is not mounted by the kernel; its redacted ranges are holes)
cat > $P/manifest.py <<'EOF'
# manifest.py DIR OUT — one line per entry: path type mode uid gid size nlink
# sha256|target xattrs(name=sha256,...). Paths are relative to DIR.
import hashlib, os, stat, sys
root, out = sys.argv[1], sys.argv[2]
tolerant = len(sys.argv) > 3
lines = []
for dp, dns, fns in os.walk(root):
    dns[:] = [d for d in dns if d != ".zfs"]
    for n in sorted(dns + fns):
        p = os.path.join(dp, n); rel = os.path.relpath(p, root)
        st = os.lstat(p)
        if stat.S_ISLNK(st.st_mode): t, h = "l", os.readlink(p).encode().hex()
        elif stat.S_ISDIR(st.st_mode): t, h = "d", "-"
        else:
            t = "f"; hh = hashlib.sha256()
            try:
                with open(p, "rb") as f:
                    for c in iter(lambda: f.read(1 << 20), b""): hh.update(c)
            except OSError:
                if tolerant: continue
                raise
            h = hh.hexdigest()
        xs = []
        try:
            if not hasattr(os, "listxattr"): raise OSError()
            for x in sorted(os.listxattr(p, follow_symlinks=False)):
                if x.startswith("system."): continue
                v = os.getxattr(p, x, follow_symlinks=False)
                xs.append("%s=%s" % (x, hashlib.sha256(v).hexdigest()))
        except OSError: pass
        size = st.st_size if t != "d" else 0
        lines.append("\t".join([rel.encode().hex(), t, "%o" % stat.S_IMODE(st.st_mode),
            str(st.st_uid), str(st.st_gid), str(size), str(st.st_nlink), h, ",".join(xs) or "-"]))
with open(out, "w") as f: f.write("\n".join(sorted(lines)) + "\n")
EOF
MAN=$P/manifest.py

want() { [ -z "${ONLY:-}" ] || case " $ONLY " in *" $1 "*) return 0;; esac; return 1; }  # ONLY="brt rd": a subset
has() { zpool upgrade -v 2>/dev/null | grep -q "^$1 "; }

# mk NAME COUNT SIZE -> loop devices in $L (images $W/NAME-i.img)
mk() {
  L=""
  for i in $(seq 0 $(($2 - 1))); do
    rm -f "${W:?}/${1:?}-${i:?}.img"; truncate -s $3 "$W/$1-$i.img"
    L="$L $(losetup -f --show "$W/$1-$i.img")"
  done
}
# fin POOL NAME [tolerant]: manifest, export, detach
fin() {
  python3 -I $MAN $P/m "$OUT/$2.manifest" ${3:-}
  zpool export $1
  for l in $L; do losetup -d $l; done
}
# keep NAME: the judged images go to $OUT (sparse) and leave the tmpfs
keep() {
  local f
  for f in "$W"/$1-*.img; do cp --sparse=always "$f" "$OUT/"; done
  chmod a+r "$OUT"/$1-*
  rm -f "${W:?}"/$1-*.img
}
# judge NAME POOL "IMAGE..." [tolerant]: the three judges on a copy (images
# are looked up in $W); on success the images are moved to $OUT
judge() {
  local name=$1 pool=$2 imgs=$3 f rc devs="" dargs="" l
  local ok=1
  rm -rf "${J:?}"; mkdir -p $J $J/root
  for f in $imgs; do cp --sparse=always "$W/$f" $J/; done
  zdb -e -p $J -bcc $pool > $J/zdb.out 2>&1; rc=$?
  tail -30 $J/zdb.out
  if [ $rc -ne 0 ] || ! grep -q "No leaks" $J/zdb.out; then echo "JUDGE-FAIL $name: zdb rc=$rc"; ok=0; fi
  # the kernel opens the members as loop devices (as the other judges do)
  for f in $imgs; do l=$(losetup -f --show $J/$f); devs="$devs $l"; dargs="$dargs -d $l"; done
  if zpool import $dargs -R $J/root -o cachefile=none $pool; then
    zpool scrub -w $pool; zpool status -v $pool
    zpool status $pool | grep -q "errors: No known data errors" || { echo "JUDGE-FAIL $name: scrub errors"; ok=0; }
    zpool status $pool | grep -q "scrub repaired 0B" || { echo "JUDGE-FAIL $name: scrub repaired data"; ok=0; }
    python3 -I $MAN $J/root$P/m $J/mounted.manifest ${4:-}
    cmp -s $J/mounted.manifest "$OUT/$name.manifest" || { echo "JUDGE-FAIL $name: manifest differs"; diff $J/mounted.manifest "$OUT/$name.manifest" | head; ok=0; }
    zpool export $pool
  else echo "JUDGE-FAIL $name: import"; ok=0; fi
  for l in $devs; do losetup -d $l; done
  zdb -e -p $J -bcc $pool > $J/zdb2.out 2>&1 || { echo "JUDGE-FAIL $name: zdb after scrub"; tail $J/zdb2.out; ok=0; }
  rm -rf "${J:?}"
  [ "$(awk -F'\t' '$2=="f" && $6>0' "$OUT/$name.manifest" | wc -l)" -ge 3 ] || { echo "JUDGE-FAIL $name: manifest has too few files"; ok=0; }
  if [ $ok = 1 ]; then echo "JUDGE-OK $name"; keep $name; else FAILED=1; mkdir -p "$OUT/.failed"; cp --sparse=always "$W"/$name-*.img "$OUT/.failed/"; fi
}
fill() { # DIR: files of several sizes, small and large
  mkdir -p $1/d
  for i in $(seq 1 10); do w $1/d/f$i.bin $i $((50000 + i * 40000)); done
  w $1/big.bin 90 3000000
  for i in $(seq 1 20); do echo "small file $i" > $1/d/small$i.txt; done
  echo kept > $1/keep.txt
}
C22="-o compatibility=openzfs-2.2"
C23="-o compatibility=openzfs-2.3"
COMMON="-f -o ashift=12 -o cachefile=none -O mountpoint=$P/m"

if want draid && has draid; then
  mk zfs-draid 5 200M
  zpool create $COMMON $C22 rfdr draid1:2d:5c:1s $L
  fill $P/m; sync; rm $P/m/d/f3.bin; w $P/m/d/new.bin 77 300000; sync
  zpool status rfdr
  fin rfdr zfs-draid; judge zfs-draid rfdr "$(cd "$W"; ls zfs-draid-?.img)"
  mk zfs-draid2 7 200M
  zpool create $COMMON $C22 rfdr2 draid2:3d:7c:0s $L
  fill $P/m; sync
  zpool status rfdr2
  fin rfdr2 zfs-draid2; judge zfs-draid2 rfdr2 "$(cd "$W"; ls zfs-draid2-?.img)"
else echo "skip: draid"; fi

if want rzx && has raidz_expansion; then
  mk zfs-rzx 4 200M
  set -- $L
  zpool create $COMMON $C23 rfrzx raidz1 $1 $2 $3
  fill $P/m; sync
  zpool attach -w rfrzx raidz1-0 $4
  zpool status rfrzx
  mkdir -p $P/m/after; for i in $(seq 1 8); do w $P/m/after/g$i.bin $((100 + i)) $((90000 + i * 31000)); done
  echo after > $P/m/after/note.txt; sync
  fin rfrzx zfs-rzx; judge zfs-rzx rfrzx "$(cd "$W"; ls zfs-rzx-?.img)"
else echo "skip: raidz_expansion"; fi

if want rm && has device_removal; then
  mk zfs-rm 2 300M
  set -- $L
  zpool create $COMMON $C22 rfrm $1 $2
  fill $P/m; sync
  zpool remove -w rfrm $2
  zpool status rfrm
  mkdir -p $P/m/after; for i in $(seq 1 6); do w $P/m/after/g$i.bin $((200 + i)) $((70000 + i * 11000)); done; sync
  fin rfrm zfs-rm; judge zfs-rm rfrm "$(cd "$W"; ls zfs-rm-?.img)"
else echo "skip: device_removal"; fi

if want brt && has block_cloning; then
  echo 1 > /sys/module/zfs/parameters/zfs_bclone_enabled 2>/dev/null
  mk zfs-brt 1 200M
  zpool create $COMMON $C22 rfbrt $L
  w $P/m/orig.bin 5 1500000
  sync; zpool sync rfbrt; sleep 6   # a block can only be cloned once it is on disk
  cp --reflink=always $P/m/orig.bin $P/m/clone1.bin
  cp --reflink=always $P/m/orig.bin $P/m/clone2.bin
  w $P/m/plain.bin 6 200000
  echo keep > $P/m/keep.txt
  sync
  zpool sync rfbrt; sleep 6; zpool sync rfbrt
  zpool get bcloneused,bclonesaved,bcloneratio rfbrt
  [ "$(zpool get -Hp -o value bcloneused rfbrt)" -gt 0 ] || { echo "JUDGE-FAIL zfs-brt: nothing cloned"; FAILED=1; }
  fin rfbrt zfs-brt; judge zfs-brt rfbrt "zfs-brt-0.img"
else echo "skip: block_cloning"; fi

# legacy dedup table
if want dd; then
mk zfs-dd 1 200M
zpool create $COMMON $C22 -O dedup=sha256 rfdd $L
w $P/m/same1.bin 9 800000; cp $P/m/same1.bin $P/m/same2.bin; cp $P/m/same1.bin $P/m/same3.bin
w $P/m/other.bin 10 300000; echo keep > $P/m/keep.txt; sync
zdb -DD rfdd
fin rfdd zfs-dd; judge zfs-dd rfdd "zfs-dd-0.img"
fi

if want fdt && has fast_dedup; then
  PRM=/sys/module/zfs/parameters
  # flush the dedup log into the table every txg
  echo 1 > $PRM/zfs_dedup_log_txg_max
  mk zfs-fdt 1 200M
  zpool create $COMMON $C23 -O dedup=sha256 rffdt $L
  w $P/m/same1.bin 9 800000; cp $P/m/same1.bin $P/m/same2.bin; cp $P/m/same1.bin $P/m/same3.bin
  w $P/m/other.bin 10 300000; echo keep > $P/m/keep.txt
  # the dedup log must be flushed into the table objects before export
  for i in $(seq 1 30); do touch $P/m/t$i; sync; zpool sync rffdt; done
  rm -f $P/m/t*; sync; zpool sync rffdt; sleep 2; zpool sync rffdt
  zdb -DDDD rffdt
  fin rffdt zfs-fdt; judge zfs-fdt rffdt "zfs-fdt-0.img"
  # the same, with the log left unflushed (a long log lifetime)
  echo 100000 > $PRM/zfs_dedup_log_txg_max
  echo 100000000 > $PRM/zfs_dedup_log_flush_entries_min
  mk zfs-fdtl 1 200M
  zpool create $COMMON $C23 -O dedup=sha256 rffdl $L
  w $P/m/same1.bin 9 800000; cp $P/m/same1.bin $P/m/same2.bin; cp $P/m/same1.bin $P/m/same3.bin
  w $P/m/other.bin 10 300000; echo keep > $P/m/keep.txt; sync
  zdb -DDDD rffdl
  fin rffdl zfs-fdtl; judge zfs-fdtl rffdl "zfs-fdtl-0.img"
else echo "skip: fast_dedup"; fi

if want rb && has device_rebuild; then
  mk zfs-rb 3 200M
  set -- $L
  zpool create $COMMON $C22 rfrb mirror $1 $2
  fill $P/m; sync
  zpool replace -s -w rfrb $2 $3
  zpool detach rfrb $2 2>/dev/null
  zpool status rfrb
  fin rfrb zfs-rb; judge zfs-rb rfrb "zfs-rb-0.img zfs-rb-2.img"
else echo "skip: device_rebuild"; fi

if want rd && has redaction_bookmarks; then
  mk zfs-rd 1 200M
  zpool create $COMMON $C22 rfrd $L
  zfs create rfrd/src
  w $P/m/src/a.bin 31 300000; w $P/m/src/b.bin 32 300000; w $P/m/src/c.bin 33 300000
  zfs snapshot rfrd/src@S
  zfs clone rfrd/src@S rfrd/c
  w $P/m/c/b.bin 99 300000
  zfs snapshot rfrd/c@C
  zfs redact rfrd/src@S book1 rfrd/c@C
  zfs send --redact book1 rfrd/src@S | zfs recv rfrd/recv
  zfs list -t all -r rfrd
  printf '/recv/.zfs/snapshot/S/b.bin\n' > "$OUT/zfs-rd.redacted"
  fin rfrd zfs-rd tolerant; judge zfs-rd rfrd "zfs-rd-0.img" tolerant
else echo "skip: redacted datasets"; fi
chmod a+r "$OUT"/zfs-rd.* 2>/dev/null
umount "$W" 2>/dev/null
[ $FAILED = 0 ] && echo FEAT-DONE || echo FEAT-FAILED
