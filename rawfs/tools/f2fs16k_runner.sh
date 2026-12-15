#!/bin/bash
# Runs judge_f2fs_16k.sh on a Linux runner: downloads a Debian arm64 16k kernel
# and busybox, builds the initramfs it needs and calls the judge. Third-party
# material is fetched for testing only and is not shipped.
#   usage: f2fs16k_runner.sh WORKDIR     (needs qemu-system-arm, kmod, xz, python3, curl, dpkg-deb)
set -euo pipefail
W=$(realpath -m "${1:?workdir}"); HERE="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$W/dl" "$W/k" "$W/b" "$W/rd/m" "$W/rd/sums" "$W/rd/bin" "$W/rd/proc" "$W/rd/sys" "$W/rd/dev" "$W/rd/mnt"
M=https://deb.debian.org/debian
curl -fsSL "$M/dists/sid/main/binary-arm64/Packages.xz" | xz -dc > "$W/dl/Packages"
echo "16k packages in the index:"; grep -E "^Package: .*16k" "$W/dl/Packages" | head -20
pick() { # newest package whose name matches $1: prints "name filename"
    python3 - "$1" "$W/dl/Packages" <<'PY'
import re, sys
pat, path = sys.argv[1], sys.argv[2]
best = None
for blk in open(path, encoding='utf-8', errors='replace').read().split("\n\n"):
    f = dict(l.split(": ", 1) for l in blk.splitlines() if ": " in l and not l.startswith(" "))
    n = f.get("Package", "")
    if re.fullmatch(pat, n) and 'dbg' not in n:
        key = [int(x) if x.isdigit() else 0 for x in re.findall(r"\d+", n)]
        if best is None or key > best[0]:
            best = (key, n, f["Filename"])
if best is None:
    names = [l[9:] for l in open(path, encoding="utf-8", errors="replace").read().splitlines() if l.startswith("Package: ") and "16k" in l]
    raise SystemExit("no package matches " + pat + "; 16k packages: " + " ".join(names))
print(best[1], best[2])
PY
}
read -r KPKG KFILE < <(pick 'linux-image-[0-9][^ ]*-arm64-16k')
read -r BPKG BFILE < <(pick 'busybox-static')
echo "kernel package $KPKG ($KFILE), $BPKG ($BFILE)"
curl -fsSL "$M/$KFILE" -o "$W/dl/kernel.deb"; curl -fsSL "$M/$BFILE" -o "$W/dl/busybox.deb"
dpkg-deb -x "$W/dl/kernel.deb" "$W/k"; dpkg-deb -x "$W/dl/busybox.deb" "$W/b"
if [ ! -e "$W/k/lib/modules" ] && [ ! -e "$W/k/usr/lib/modules" ]; then
    KV0=${KPKG#linux-image-}
    for pat in "linux-modules-$KV0" "linux-image-$KV0-unsigned" "linux-modules-extra-$KV0"; do
        if read -r MPKG MFILE < <(pick "$(python3 -c 'import re,sys;print(re.escape(sys.argv[1]))' "$pat")" 2>/dev/null); then
            echo "modules from $MPKG"; curl -fsSL "$M/$MFILE" -o "$W/dl/mod.deb"; dpkg-deb -x "$W/dl/mod.deb" "$W/k"
        fi
    done
fi
[ -e "$W/k/lib/modules" ] || { mkdir -p "$W/k/lib"; ln -s ../usr/lib/modules "$W/k/lib/modules"; }
VER=$(ls "$W/k/lib/modules/" | head -1); echo "kernel $VER"
depmod -b "$W/k" "$VER"
# the kernel: an EFI zboot image is unpacked to the plain arm64 Image
KIMG=$(find "$W/k" \( -name "vmlinuz*" -o -name "vmlinux*" \) \( -type f -o -type l \) | head -1)
[ -n "$KIMG" ] || { echo "no kernel image in the packages:"; find "$W/k" -maxdepth 4 | head -40; exit 2; }
echo "kernel image $KIMG"
python3 - "$KIMG" "$W/vmlinuz73" <<'PY'
import gzip, subprocess, sys
d = open(sys.argv[1], "rb").read()
if d[:2] == b"MZ" and d[4:8] == b"zimg":
    off = int.from_bytes(d[8:12], "little"); size = int.from_bytes(d[12:16], "little")
    alg = d[24:32].split(b"\0")[0].decode()
    pl = d[off:off + size]
    if alg == "gzip": d = gzip.decompress(pl)
    elif alg == "zstd": d = subprocess.run(["zstd", "-dc"], input=pl, capture_output=True, check=True).stdout
    elif alg == "xz": d = subprocess.run(["xz", "-dc"], input=pl, capture_output=True, check=True).stdout
    else: raise SystemExit("unknown zboot compression " + alg)
elif d[:2] == b"\x1f\x8b":
    d = gzip.decompress(d)
open(sys.argv[2], "wb").write(d)
PY
# the modules, in load order (builtin ones are skipped by modprobe)
: > "$W/rd/mods"
for m in crc32-cryptoapi crc32c-cryptoapi lz4_compress lz4hc_compress virtio_pci virtio_blk f2fs; do
    modprobe -d "$W/k" -S "$VER" --show-depends "$m" 2>/dev/null | sed -n 's/^insmod //p' >> "$W/rd/mods" || true
done
awk '!seen[$0]++' "$W/rd/mods" > "$W/rd/mods.u"; : > "$W/rd/mods"
i=0
while read -r p; do
    i=$((i+1)); o="$W/rd/m/$(printf %02d $i)-$(basename "${p%%.xz}")"
    case "$p" in *.xz) xz -dc "$p" > "$o";; *.zst) zstd -dc "$p" > "$o";; *.gz) gzip -dc "$p" > "$o";; *) cp "$p" "$o";; esac
    basename "$o" >> "$W/rd/mods"
done < "$W/rd/mods.u"
cat "$W/rd/mods"
cp "$W/b/usr/bin/busybox" "$W/rd/bin/busybox" 2>/dev/null || cp "$W/b/bin/busybox" "$W/rd/bin/busybox"
cat > "$W/rd/init" <<'INIT'
#!/bin/busybox sh
/bin/busybox --install -s /bin
export PATH=/bin
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
for m in $(cat /mods); do insmod /m/$m 2>&1 | tail -n 1; done
n=0
for t in plain packed; do
    dev=/dev/vda; [ $t = packed ] && dev=/dev/vdb
    if mount -t f2fs $dev /mnt; then
        sed 's| /| /mnt/|' /sums/$t.sha256 > /tmp/s
        if sha256sum -c /tmp/s; then echo "VERIFY OK $t"; else echo "VERIFY FAIL $t"; fi
        echo "hello from the 16k kernel" > /mnt/from-kernel.txt
        mkdir /mnt/kdir; dd if=/dev/urandom of=/mnt/kdir/k1 bs=1000000 count=3 2>/dev/null
        rm -f /mnt/d/s5; sync
        umount /mnt && echo "KERNEL WROTE $t"
    else
        echo "MOUNT FAIL $t"; dmesg | tail -n 5
    fi
done
poweroff -f
INIT
chmod +x "$W/rd/init"
# the sums come from the images the judge writes: build the initramfs after them
mkdir -p "$W/img"
cd "$HERE/.."
RAWFS_F2FS16_KEEP="$W/img" RAWFS_SKIP_RESOURCES=1 cargo test --test all f2fs_with_16_kib_blocks_ 2>&1 | tail -n 4
cp "$W/img/plain.sha256" "$W/img/packed.sha256" "$W/rd/sums/"
(cd "$W/rd" && find . | cpio -o -H newc 2>/dev/null | gzip -9 > "$W/initrd73.gz")
exec bash "$HERE/judge_f2fs_16k.sh" "$W"
