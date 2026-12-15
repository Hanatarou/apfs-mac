#!/usr/bin/env bash
# Builds the ZFS fixture images with the native tools: OpenZFS in the Linux
# VM (`zpool create`, kernel writes) and FreeBSD (`makefs -t zfs` and
# `zpool create`). Output goes to fixtures/zfs-*.img plus a manifest of what
# the kernel sees (fixtures/zfs-*.manifest) that the read tests compare with.
#
#   zfs-basic.img        rfbasic: every ZPL layout (SA, fat/micro ZAP, holes,
#                        embedded, gang, spill, links, xattrs), child datasets,
#                        a snapshot, xattr=dir, encrypted and dedup datasets
#   zfs-comp.img         rfcomp: one dataset per compression and checksum
#   zfs-mirror-{0,1}     rfmirror (2-way mirror)
#   zfs-raidz1-{0..2}    rfraidz1 (ashift 9), zfs-raidz2-{0..3}, zfs-raidz3-{0..4}
#   zfs-legacy.img       rflegacy: pool version 28, ZPL version 4 (znode bonus)
#   zfs-w-*.img          write targets (default features, no features,
#                        snapshot, mirror) with a few kernel-written files
#   zfs-fbsd-*.img       FreeBSD: makefs -t zfs and zpool create
#
# Usage: tools/make_test_images_zfs.sh [linux|fbsd|all]   (default all)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
OUT="$ROOT/fixtures"
VMT=/home/claude/vmtools
WHAT="${1:-all}"
mkdir -p "$OUT"
WORK="$OUT/.zfs-work"
rm -rf "$WORK"; mkdir -p "$WORK"

# ---- content generator and manifest (run in the guests) ----------------------
cat > "$WORK/fill.py" <<'EOF'
# fill.py DIR KIND — deterministic content. KIND: full, small, comp.
import os, random, sys
root, kind = sys.argv[1], sys.argv[2]
def blob(n, seed):
    return random.Random(seed).randbytes(n)
def text(n):
    out, i = [], 0
    while sum(map(len, out)) < n:
        out.append(("line %d of a file that compresses well\n" % i).encode()); i += 1
    return b"".join(out)[:n]
def setx(p, n, v):
    if not hasattr(os, "setxattr"): raise OSError("no xattrs here")
    os.setxattr(p, n, v)
def w(p, data):
    os.makedirs(os.path.dirname(os.path.join(root, p)) or root, exist_ok=True)
    with open(os.path.join(root, p), "wb") as f: f.write(data)
if kind in ("full", "small"):
    w("tiny.txt", b"hello\n")
    w("empty", b"")
    w("text.txt", text(300_000))
    w("noise.bin", blob(700_000, 1))
    w("Documentos/anotacoes.txt", "Reunião 11/12: aprovar orçamento\n".encode())
    w("Documentos/contrato.pdf", blob(313_000, 2))
    os.makedirs(os.path.join(root, "vazia"), exist_ok=True)
    os.symlink("tiny.txt", os.path.join(root, "link-short"))
    os.symlink("/" + "x" * 200 + "/" + "y" * 300, os.path.join(root, "link-long"))
    os.link(os.path.join(root, "tiny.txt"), os.path.join(root, "hard-tiny"))
    os.makedirs(os.path.join(root, "few"), exist_ok=True)
    for i in range(10):
        w("few/f%d" % i, ("%d\n" % i).encode() * (i * 7))
    w("few/" + "n" * 200, b"long name\n")
    w("unicode/ação-日本語-ü.txt", "olá\n".encode())
    os.chmod(os.path.join(root, "few/f3"), 0o4751)
    os.chown(os.path.join(root, "few/f4"), 1234, 5678)
    with open(os.path.join(root, "sparse.bin"), "wb") as f:
        f.seek(5_000_000); f.write(b"middle"); f.seek(20_000_000); f.write(b"tail")
    with open(os.path.join(root, "holes.bin"), "wb") as f:
        for i in range(0, 4_000_000, 1_000_000):
            f.seek(i); f.write(blob(131072, i))
    for name, val in [("user.small", b"value"), ("user.empty", b""),
                      ("user.mid", blob(3000, 9)), ("trusted.t", b"trust")]:
        try: setx(os.path.join(root, "tiny.txt"), name, val)
        except OSError as e: print("xattr", name, e)
    try: setx(os.path.join(root, "few"), "user.dir", b"on a folder")
    except OSError as e: print("xattr dir", e)
if kind == "full":
    w("big/random-20m.bin", blob(20_000_000, 3))
    w("big/text-3m.txt", text(3_000_000))
    os.makedirs(os.path.join(root, "many"), exist_ok=True)
    for i in range(3000):
        w("many/entry-%05d.txt" % i, ("%d\n" % i).encode())
    for i in range(40):
        try: setx(os.path.join(root, "noise.bin"), "user.x%02d" % i, blob(200, i))
        except OSError as e: print("xattr", i, e); break
    try: setx(os.path.join(root, "text.txt"), "user.huge", blob(70_000, 5))
    except OSError as e: print("huge xattr", e)
if kind == "comp":
    w("text.txt", text(400_000))
    w("noise.bin", blob(200_000, 4))
    w("zeros.bin", bytes(300_000))
    w("tiny.txt", b"tiny\n")
    w("mixed.bin", text(100_000) + blob(100_000, 5) + bytes(100_000))
EOF

cat > "$WORK/manifest.py" <<'EOF'
# manifest.py DIR OUT — one line per entry: path type mode uid gid size nlink
# sha256|target xattrs(name=sha256,...). Paths are relative to DIR.
import hashlib, os, stat, sys
root, out = sys.argv[1], sys.argv[2]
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
            with open(p, "rb") as f:
                for c in iter(lambda: f.read(1 << 20), b""): hh.update(c)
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

# ---- Linux (OpenZFS kernel module) -------------------------------------------
cat > "$WORK/linux.sh" <<EOF
set -x
OUT=$OUT
W=$WORK
EOF
cat >> "$WORK/linux.sh" <<'EOF'
cd $W
zfs version
mk() { rm -f $OUT/$1; truncate -s $2 $OUT/$1; losetup -f --show $OUT/$1; }
man() { python3 $W/manifest.py "$1" "$OUT/$2.manifest"; }
P=/tmp/m; mkdir -p $P

# rfbasic -----------------------------------------------------------------
L=$(mk zfs-basic.img 320M)
zpool create -f -o ashift=12 -O compression=lz4 -O xattr=sa -O mountpoint=$P/basic rfbasic $L
python3 $W/fill.py $P/basic full
zfs snapshot rfbasic@snap1
rm $P/basic/noise.bin; echo changed > $P/basic/text.txt; echo new > $P/basic/after-snap.txt
zfs create -o recordsize=4K rfbasic/child
python3 $W/fill.py $P/basic/child small
python3 -c "import random;open('$P/basic/child/rs4k.bin','wb').write(random.Random(8).randbytes(10_000_000))"
zfs create rfbasic/child/grand; echo grand > $P/basic/child/grand/g.txt
zfs create -o mountpoint=$P/elsewhere rfbasic/other; echo other > $P/elsewhere/o.txt
zfs create -o xattr=dir rfbasic/xdir; python3 $W/fill.py $P/basic/xdir small
zfs create -o recordsize=1M rfbasic/big1m
python3 -c "import random;open('$P/basic/big1m/r3m.bin','wb').write(random.Random(9).randbytes(3_000_000))"
zfs create -o recordsize=512 -o compression=off rfbasic/rs512
python3 -c "import random;open('$P/basic/rs512/r.bin','wb').write(random.Random(10).randbytes(300_000))"
zfs create -o dnodesize=auto rfbasic/dnauto; python3 $W/fill.py $P/basic/dnauto small
for i in $(seq 1 30); do setfattr -n user.long$i -v $(printf 'v%.0s' $(seq 1 60)) $P/basic/dnauto/tiny.txt; done
zfs create -o compression=off rfbasic/gang
echo 16385 > /sys/module/zfs/parameters/metaslab_force_ganging
[ -e /sys/module/zfs/parameters/metaslab_force_ganging_pct ] && echo 100 > /sys/module/zfs/parameters/metaslab_force_ganging_pct
python3 -c "import random;open('$P/basic/gang/g.bin','wb').write(random.Random(11).randbytes(400_000))"
sync; zpool sync rfbasic
echo 16777217 > /sys/module/zfs/parameters/metaslab_force_ganging
zfs create -o dedup=on rfbasic/dedup
python3 -c "
import random
b=random.Random(12).randbytes(262144)
for i in range(4): open('$P/basic/dedup/d%d.bin'%i,'wb').write(b)"
echo secretpass | zfs create -o encryption=on -o keyformat=passphrase rfbasic/enc
echo hidden > $P/basic/enc/secret.txt
zfs list -r -t all rfbasic
zpool sync rfbasic
man $P/basic basic
man $P/basic/.zfs/snapshot/snap1 basic-snap1
man $P/basic/child basic-child
man $P/basic/xdir basic-xdir
man $P/basic/dnauto basic-dnauto
man $P/basic/gang basic-gang
man $P/basic/big1m basic-big1m
man $P/basic/rs512 basic-rs512
man $P/basic/dedup basic-dedup
zdb -bbb rfbasic | tail -40
zpool export rfbasic; losetup -d $L

# rfcomp --------------------------------------------------------------------
L=$(mk zfs-comp.img 256M)
zpool create -f -O mountpoint=$P/comp rfcomp $L
for c in off lzjb gzip-1 gzip-9 zle lz4 zstd zstd-19 zstd-fast; do
  zfs create -o compression=$c rfcomp/c-$c; python3 $W/fill.py $P/comp/c-$c comp; man $P/comp/c-$c comp-c-$c
done
for k in fletcher2 fletcher4 sha256 sha512 skein edonr blake3; do
  zfs create -o checksum=$k -o compression=lz4 rfcomp/k-$k; python3 $W/fill.py $P/comp/k-$k comp; man $P/comp/k-$k comp-k-$k
done
zfs create -o checksum=sha512 -o compression=gzip -o recordsize=8K rfcomp/mix
python3 $W/fill.py $P/comp/mix comp; man $P/comp/mix comp-mix
zpool export rfcomp; losetup -d $L

# mirror / raidz ------------------------------------------------------------
lay() { # name count ashift vdevtype
  local devs=""
  for i in $(seq 0 $(($2-1))); do devs="$devs $(mk zfs-$1-$i.img 96M)"; done
  zpool create -f -o ashift=$3 -O mountpoint=$P/$1 rf$1 $4 $devs
  python3 $W/fill.py $P/$1 small
  python3 -c "import random;open('$P/$1/r5m.bin','wb').write(random.Random(13).randbytes(5_000_000))"
  python3 -c "open('$P/$1/odd.bin','wb').write(bytes(range(256))*1001)"
  zfs create -o compression=off -o recordsize=16K rf$1/plain
  python3 -c "import random;open('$P/$1/plain/p.bin','wb').write(random.Random(14).randbytes(1_234_567))"
  man $P/$1 $1; man $P/$1/plain $1-plain
  zpool status rf$1
  zpool export rf$1
  for d in $devs; do losetup -d $d; done
}
lay mirror 2 12 mirror
lay raidz1 3 9 raidz1
lay raidz2 4 12 raidz2
lay raidz3 5 12 raidz3

# legacy: pool v28, ZPL v4 -------------------------------------------------------
L=$(mk zfs-legacy.img 128M)
zpool create -f -o version=28 -O version=4 -O compression=lzjb -O mountpoint=$P/legacy rflegacy $L
python3 $W/fill.py $P/legacy small
man $P/legacy legacy
zpool get version rflegacy; zfs get version rflegacy
zpool export rflegacy; losetup -d $L

# write targets --------------------------------------------------------------
L=$(mk zfs-w-default.img 128M)
zpool create -f -O mountpoint=$P/wd rfwd $L
echo kept > $P/wd/kept.txt; mkdir $P/wd/dir; echo inner > $P/wd/dir/inner.txt
zfs create rfwd/sub; echo sub > $P/wd/sub/s.txt
zpool export rfwd; losetup -d $L

L=$(mk zfs-w-nofeat.img 128M)
zpool create -f -d -O compression=off -O mountpoint=$P/wn rfwn $L
echo kept > $P/wn/kept.txt; mkdir $P/wn/dir
zpool get all rfwn | grep feature@ | head -3
zpool export rfwn; losetup -d $L

L=$(mk zfs-w-snap.img 128M)
zpool create -f -O mountpoint=$P/ws rfws $L
python3 -c "import random;open('$P/ws/old.bin','wb').write(random.Random(15).randbytes(1_000_000))"
echo kept > $P/ws/kept.txt
zfs snapshot rfws@s1
echo after > $P/ws/after.txt
zpool export rfws; losetup -d $L

A=$(mk zfs-w-mirror-0.img 96M); B=$(mk zfs-w-mirror-1.img 96M)
zpool create -f -O mountpoint=$P/wm rfwm mirror $A $B
echo kept > $P/wm/kept.txt
zpool export rfwm; losetup -d $A; losetup -d $B

L=$(mk zfs-w-legacy.img 128M)
zpool create -f -o version=28 -O version=4 -O mountpoint=$P/wl rfwl $L
echo kept > $P/wl/kept.txt
zpool export rfwl; losetup -d $L
chmod a+r $OUT/zfs-*
echo LINUX-FIXTURES-DONE
EOF

if [ "$WHAT" = all ] || [ "$WHAT" = linux ]; then
  "$VMT/linux_job.sh" "$WORK/linux.sh" | tee "$OUT/zfs-linux.log" | tail -5
fi

# ---- FreeBSD ----------------------------------------------------------------
if [ "$WHAT" = all ] || [ "$WHAT" = fbsd ]; then
  J="$WORK/fbsd"; mkdir -p "$J"
  cp "$WORK/fill.py" "$WORK/manifest.py" "$J/"
  fallocate -l 260M "$J/pad.bin"
  cat > "$J/run.sh" <<'EOF'
cd /job
rm -f pad.bin
PY=$(command -v python3 || command -v python3.11 || command -v python3.12 || echo none)
echo "python: $PY"; zfs version
# manifest without python: manifest.sh DIR OUT (same columns as manifest.py,
# no extended attributes)
manifest() {
  ( cd "$1" && find . -mindepth 1 ! -path './.zfs*' | sed 's|^\./||' | while IFS= read -r p; do
    hex=$(printf %s "$p" | od -An -tx1 | tr -d ' \n')
    st=$(stat -f '%Lp %u %g %z %l' "$p")
    set -- $st
    if [ -L "$p" ]; then t=l; h=$(readlink "$p" | tr -d '\n' | od -An -tx1 | tr -d ' \n'); sz=$4
    elif [ -d "$p" ]; then t=d; h=-; sz=0
    else t=f; h=$(sha256 -q "$p"); sz=$4; fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t-\n' "$hex" $t $1 $2 $3 $sz $5 "$h"
  done | sort > "$2" )
}
mkdir -p /tmp/src
if [ "$PY" != none ]; then $PY fill.py /tmp/src small; else
  echo hello > /tmp/src/tiny.txt; mkdir /tmp/src/d; jot -b line 20000 > /tmp/src/d/lines.txt
  dd if=/dev/random of=/tmp/src/r.bin bs=1k count=700 2>/dev/null; ln -s tiny.txt /tmp/src/l
fi
makefs -t zfs -s 96m -o poolname=rfmk zfs-fbsd-makefs.img /tmp/src
truncate -s 96m zfs-fbsd-zpool.img
MD=$(mdconfig -a -t vnode -f /job/zfs-fbsd-zpool.img)
zpool create -f -O mountpoint=/mnt/fz rffz /dev/$MD
cp -a /tmp/src/ /mnt/fz/
if [ "$PY" != none ]; then $PY manifest.py /mnt/fz zfs-fbsd-zpool.manifest; else manifest /mnt/fz /job/zfs-fbsd-zpool.manifest; fi
zpool export rffz; mdconfig -d -u $MD
MD=$(mdconfig -a -t vnode -f /job/zfs-fbsd-makefs.img)
zpool import -d /dev/$MD -R /mnt rfmk && zpool scrub -w rfmk && zpool status -v rfmk
if [ "$PY" != none ]; then $PY manifest.py /mnt/rfmk zfs-fbsd-makefs.manifest; else manifest /mnt/rfmk /job/zfs-fbsd-makefs.manifest; fi
zpool export rfmk; mdconfig -d -u $MD
rm -rf /tmp/src
echo FBSD-FIXTURES-DONE
EOF
  "$VMT/fbsd_job.sh" "$J"
  cp "$J"/zfs-fbsd-* "$OUT/" 2>/dev/null || true
  cp "$J/out.txt" "$OUT/zfs-fbsd.log" 2>/dev/null || true
  tail -5 "$OUT/zfs-fbsd.log" || true
fi
