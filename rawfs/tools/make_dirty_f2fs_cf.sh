#!/usr/bin/env bash
# Dirty F2FS volumes (data fsynced after the last checkpoint, shutdown, no
# checkpoint) with casefolded and encrypted folders, written by the Linux
# kernel. Run as root inside the VM:  /home/claude/vmtools/vmq.sh tools/make_dirty_f2fs_cf.sh
#   fixtures/f2fs-dirty-cf-*.img/.manifest    casefold, no key (read by tests/all/f2fs_recover.rs)
#   fixtures/f2fs-dcrypt-*.img/.manifest/.key encrypted (folder /enc, key in .key):
#       the manifest is what the kernel sees after its own roll-forward with the key loaded
# Encrypted names are never fsynced into a folder (the kernel checkpoints instead),
# so the encrypted cases overwrite and append to files that exist.
[ -n "${BASH_VERSION:-}" ] || exec bash "$0" "$@"
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
OUT="$ROOT/fixtures"
mkdir -p "$OUT"
MNT=/tmp/f2fs-dirty-cf-mnt
mkdir -p "$MNT"
modprobe f2fs 2>/dev/null || true

# the same manifest format as make_dirty_f2fs.sh
sed -n '/^manifest() {/,/^}/p' "$HERE/make_dirty_f2fs.sh" > /tmp/dirty-manifest-fn.sh
source /tmp/dirty-manifest-fn.sh

cat > /tmp/dirty-cf.py <<'PY'
import fcntl, hashlib, os, random, struct, subprocess, sys
root, kind, phase = sys.argv[1:4]
KEY = hashlib.sha512(b"rawfs-dirty-crypt-v2").digest()
def pat(n, seed): return random.Random(seed).randbytes(n)
def sync_write(p, data, mode="wb"):
    with open(p, mode) as f:
        f.write(data); f.flush(); os.fsync(f.fileno())
def add_key(fd):
    spec = struct.pack("<II", 2, 0) + b"".ljust(32, b"\0")
    arg = bytearray(spec + struct.pack("<II", len(KEY), 0) + b"\0" * 32 + KEY)
    fcntl.ioctl(fd, 0xC0506617, arg, True)
    return bytes(arg[8:24])
def policy(path, ident):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    fcntl.ioctl(fd, 0x800C6613, struct.pack("<BBBBB3s16s", 2, 1, 4, 0, 0, b"\0\0\0", ident))
    os.close(fd)
def key_in():
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY); add_key(fd); os.close(fd)
if phase == "key":
    key_in(); sys.exit(0)
if kind.startswith("cf-"):
    d = root + "/cf"
    if phase == "base":
        os.mkdir(d); subprocess.check_call(["chattr", "+F", d]); os.mkdir(d + "/Sub")
        sync_write(d + "/Existing.TXT", pat(50000, 1)); sync_write(d + "/Sub/Inner.bin", pat(9000, 2))
        sync_write(d + "/big.DAT", pat(2 << 20, 3)); sync_write(root + "/plain.txt", b"plain\n")
    elif kind == "cf-newfile":
        sync_write(d + "/New-File.TXT", pat(30000, 4))
        sync_write(d + "/CAFÉ-ótimo.bin", pat(70000, 5))
        sync_write(d + "/Sub/MiXeD.case", pat(3000, 6))
        sync_write(d + "/ZÜRICH.txt", b"z\n" * 100)
        sync_write(d + "/empty-new", b"")
    elif kind == "cf-overwrite":
        fd = os.open(d + "/Existing.TXT", os.O_WRONLY); os.pwrite(fd, pat(8192, 7), 4096); os.fsync(fd); os.close(fd)
        sync_write(d + "/big.DAT", pat(1 << 20, 8), "ab")
        sync_write(d + "/Sub/Inner.bin", pat(5000, 9), "ab")
        os.chmod(d + "/Sub/Inner.bin", 0o600)
        fd = os.open(d + "/Sub/Inner.bin", os.O_WRONLY); os.fsync(fd); os.close(fd)
else:
    d = root + "/enc"
    if phase == "base":
        os.mkdir(d)
        if kind == "cfcrypt-overwrite": subprocess.check_call(["chattr", "+F", d])
        policy(d, add_key(os.open(root, os.O_RDONLY | os.O_DIRECTORY)))
        sync_write(d + "/Alpha.TXT", pat(60000, 11)); sync_write(d + "/beta.bin", pat(1 << 20, 12))
        os.mkdir(d + "/Dir"); sync_write(d + "/Dir/gamma", pat(7000, 13)); sync_write(root + "/plain.txt", b"plain\n")
    else:
        fd = os.open(d + "/Alpha.TXT", os.O_WRONLY); os.pwrite(fd, pat(8192, 14), 8192); os.fsync(fd); os.close(fd)
        sync_write(d + "/beta.bin", pat(500000, 15), "ab")
        sync_write(d + "/Dir/gamma", pat(4000, 16), "ab")
        os.truncate(d + "/Dir/gamma", 5000)
        fd = os.open(d + "/Dir/gamma", os.O_WRONLY); os.fsync(fd); os.close(fd)
PY

make_one() {
    local name=$1 kind=$2 prefix=$3
    shift 3
    local img="$OUT/$prefix-$name.img"
    rm -f "$img"
    truncate -s 128M "$img"
    mkfs.f2fs -q -f "$@" "$img"
    mount -o loop "$img" "$MNT"
    python3 /tmp/dirty-cf.py "$MNT" "$kind" base
    sync
    python3 /tmp/dirty-cf.py "$MNT" "$kind" work
    f2fs_io shutdown 2 "$MNT" || echo "shutdown failed"
    umount "$MNT"
    local cp=/tmp/f2fs-dirty-copy.img
    cp --sparse=always "$img" "$cp"
    mount -o loop "$cp" "$MNT"
    if [ "$prefix" = f2fs-dcrypt ]; then
        python3 /tmp/dirty-cf.py "$MNT" "$kind" key
        python3 -c "import hashlib;print(hashlib.sha512(b'rawfs-dirty-crypt-v2').hexdigest())" > "$OUT/$prefix-$name.key"
    fi
    manifest "$MNT" "$OUT/$prefix-$name.manifest"
    umount "$MNT"
    rm -f "$cp"
    echo "made $img ($(wc -l < "$OUT/$prefix-$name.manifest") entries)"
}

F="-O extra_attr,inode_checksum"
make_one newfile cf-newfile f2fs-dirty-cf $F,casefold -C utf8
make_one overwrite cf-overwrite f2fs-dirty-cf $F,casefold -C utf8
make_one overwrite crypt-overwrite f2fs-dcrypt $F,encrypt
make_one cf-overwrite cfcrypt-overwrite f2fs-dcrypt $F,encrypt,casefold -C utf8
ls -la "$OUT"/f2fs-dirty-cf-* "$OUT"/f2fs-dcrypt-*
