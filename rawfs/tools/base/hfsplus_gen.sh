#!/usr/bin/env bash
# Builds the HFS+ fixtures in fixtures/ (read tests in tests/all/hfsplus_*).
#
# Needs: hfsprogs (mkfs.hfsplus), python3, the lzfse CLI (LZFSE=path, for
# the LZVN/LZFSE decmpfs files) and the Linux VM job runner
# (/home/claude/vmtools/linux_job.sh, LINUX_JOB=path): the volumes are
# filled by the Linux kernel's hfsplus driver, so their layout is a real
# driver's, not this program's.
#
#   fixtures/hfsplus-tree/           the source tree (what every image holds)
#   fixtures/hfsplus-linux.img       HFS+, no journal, 4 KiB blocks
#   fixtures/hfsplus-linux-x.img     HFSX (case-sensitive)
#   fixtures/hfsplus-linux-j.img     HFS+ journaled (journal never used)
#   fixtures/hfsplus-linux-w.img     HFS+ journaled inside an HFS wrapper
#   fixtures/hfsplus-linux-512.img   512-byte blocks, 8 KiB catalog nodes
#   fixtures/hfsplus-linux-16k.img   16 KiB blocks, 32 KiB catalog nodes
#   fixtures/hfsplus-decmpfs.img     decmpfs files of every kind (journaled)
#   fixtures/hfsplus-mac.img         made by macOS (dfvfs test data), if
#                                    HFSPLUS_MAC_IMAGE points at it
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
OUT="${BASE_OUT:-$ROOT/.base-work/hfsplus}"
export BASE_TOOLS="${BASE_TOOLS:-$ROOT/tools/base}"
JOB="${LINUX_JOB:-/home/claude/vmtools/linux_job.sh}"
LZFSE="${LZFSE:-/home/claude/ref/lzfse-build/lzfse}"
mkdir -p "$OUT"
TREE="$OUT/hfsplus-tree"
WORK="$OUT/.hfsplus-work"
ONLY="${ONLY:-all}"
if [ "$ONLY" = all ]; then rm -rf "$TREE"; fi
rm -rf "$WORK"
mkdir -p "$TREE" "$WORK"

# ---- the source tree -------------------------------------------------------
if [ "$ONLY" = all ]; then
python3 - "$TREE" <<'EOF'
import os, sys
sys.path.insert(0, os.environ["BASE_TOOLS"])
from data import blob
root = sys.argv[1]
def data(n):
    return blob("hfs-size-%d" % n, n)
def put(p, b):
    p = os.path.join(root, p)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(b)
for n in [0, 1, 511, 512, 4095, 4096, 4097, 65536, 1048579]:
    put(f"sizes/s{n}", data(n))
put("sizes/big", blob("hfs-big", 9 * 1048576 + 1))
put("text.txt", b"HFS+ fixture\n" * 100)
for i in range(3000):
    put(f"many/entry-{i:05d}.txt", f"entry {i}\n".encode())
put("names/" + "L" * 255, b"long name")
put("names/café", b"composed e-acute")
put("names/한글", b"hangul")
put("names/emoji-\U0001f600", b"astral")
put("names/Mixed Case", b"case")
put("names/colon:name", b"colon")
for d in range(12):
    put("deep/" + "/".join(f"d{k}" for k in range(d + 1)) + "/leaf", f"depth {d}".encode())
put("frag-big.bin", blob("hfs-frag", 3 * 1048576 + 123))
put("links/target", b"hard linked content\n")
os.makedirs(os.path.join(root, "empty-dir"), exist_ok=True)
os.symlink("../text.txt", os.path.join(root, "links/rel-link"))
os.symlink("/absolute/elsewhere", os.path.join(root, "links/abs-link"))
os.symlink("names/" + "L" * 200, os.path.join(root, "links/long-link"))
EOF
ln "$TREE/links/target" "$TREE/links/hard2"
ln "$TREE/links/target" "$TREE/hard3"
fi

# ---- decmpfs payloads --------------------------------------------------------
python3 - "$WORK" "$LZFSE" <<'EOF'
import os, struct, subprocess, sys, zlib
work, lzfse = sys.argv[1], sys.argv[2]
os.makedirs(f"{work}/dec", exist_ok=True)
text = b"".join(b"line %06d of a compressible file\n" % i for i in range(6000))  # ~210 KB
small = text[:3000]
def hdr(kind, size):
    return struct.pack("<IIQ", 0x636D7066, kind, size)
def save(name, xattr, rsrc, plain):
    open(f"{work}/dec/{name}.xattr", "wb").write(xattr)
    if rsrc is not None:
        open(f"{work}/dec/{name}.rsrc", "wb").write(rsrc)
    open(f"{work}/dec/{name}.plain", "wb").write(plain)
def lz(data, raw_lzvn=False):
    i, o = f"{work}/lz.in", f"{work}/lz.out"
    open(i, "wb").write(data)
    subprocess.run([lzfse, "-encode", "-i", i, "-o", o], check=True)
    out = open(o, "rb").read()
    if raw_lzvn:
        assert out[:4] == b"bvxn", out[:4]
        n_raw, n_payload = struct.unpack("<II", out[4:12])
        assert n_raw == len(data)
        return out[12:12 + n_payload]
    return out
def chunks(data):
    return [data[i:i + 65536] for i in range(0, len(data), 65536)]
def table(parts):
    # Types 8/10/12: LE offsets (chunks + 1), from the start of the fork.
    off = 4 * (len(parts) + 1)
    offs = []
    for p in parts:
        offs.append(off)
        off += len(p)
    offs.append(off)
    return struct.pack("<%dI" % len(offs), *offs) + b"".join(parts)
def rsrc_zlib(parts):
    # Type 4: a classic resource fork holding one 'cmpf' resource.
    body = struct.pack("<I", len(parts))
    off = 4 + 8 * len(parts)
    for p in parts:
        body += struct.pack("<II", off, len(p))
        off += len(p)
    body += b"".join(parts)
    data = struct.pack(">I", len(body)) + body
    rmap = bytearray(50)
    head = struct.pack(">IIII", 0x100, 0x100 + len(data), len(data), len(rmap))
    rmap[:16] = head
    struct.pack_into(">HH", rmap, 24, 28, 50 - 2)
    return head + bytes(0x100 - 16) + data + bytes(rmap)
# 3: zlib in the attribute; and the stored-raw variant (0xFF... low nibble F).
save("t3", hdr(3, len(small)) + zlib.compress(small), None, small)
save("t3raw", hdr(3, 11) + b"\x0fhello world", None, b"hello world")
# 4: zlib chunks in the resource fork, the last one stored raw.
parts = [zlib.compress(c) for c in chunks(text)]
parts[-1] = b"\xff" + chunks(text)[-1]
save("t4", hdr(4, len(text)), rsrc_zlib(parts), text)
# 7: LZVN in the attribute; and the raw variant (0x06).
save("t7", hdr(7, len(small)) + lz(small, True), None, small)
save("t7raw", hdr(7, 5) + b"\x06hello", None, b"hello")
# 8: LZVN chunks: first stored raw (0x06), then LZVN.
mixed = text[:65536] + small
save("t8", hdr(8, len(mixed)), table([b"\x06" + text[:65536], lz(small, True)]), mixed)
# 9 / 10: uncompressed data (0xCC marker) in the attribute / the fork.
save("t9", hdr(9, 5) + b"\xcchello", None, b"hello")
save("t10", hdr(10, len(text)), table([b"\xcc" + c for c in chunks(text)]), text)
# 11: LZFSE in the attribute; 12: LZFSE chunks, the last stored raw (0xFF).
save("t11", hdr(11, len(small)) + lz(small), None, small)
parts = [lz(c) for c in chunks(text)]
parts[-1] = b"\xff" + chunks(text)[-1]
save("t12", hdr(12, len(text)), table(parts), text)
EOF

# ---- the images, filled by the Linux kernel ---------------------------------
mk() { # name size args...
    local f="$OUT/$1"; shift; local mib="$1"; shift
    rm -f "$f"; truncate -s "${mib}M" "$f"
    mkfs.hfsplus "$@" "$f" >/dev/null
}
# ONLY=decmpfs rebuilds just the decmpfs image.
ONLY="${ONLY:-all}"
if [ "$ONLY" = all ]; then
mk hfsplus-linux.img 48 -v Linux
mk hfsplus-linux-j.img 48 -J -v LinuxJ
fi
if [ "$ONLY" = all ] || [ "$ONLY" = more ]; then
mk hfsplus-linux-x.img 48 -s -v LinuxX
mk hfsplus-linux-w.img 48 -w -J -v LinuxW
mk hfsplus-linux-512.img 48 -b 512 -n c=8192,e=1024,a=4096 -J -v Small
mk hfsplus-linux-16k.img 160 -b 16384 -n c=32768,e=4096,a=32768 -J -v Big16k
fi
mk hfsplus-decmpfs.img 16 -J -v Decmpfs

cat > "$WORK/setx.py" <<'PYEOF'
# setx.py PATH NAME VALUE | setx.py PATH NAME @FILE [LIMIT]: sets an xattr.
import os, sys
v = sys.argv[3]
if v.startswith("@"):
    b = open(v[1:], "rb").read()
    if len(sys.argv) > 4:
        b = b[:int(sys.argv[4])]
else:
    b = v.encode()
os.setxattr(sys.argv[1], sys.argv[2], b)
PYEOF
cat > "$WORK/fill.sh" <<EOF
#!/bin/bash
set -u
OUT=$OUT
TREE=$TREE
WORK=$WORK
ONLY=$ONLY
EOF
cat >> "$WORK/fill.sh" <<'EOF'
mkdir -p /mnt/h
fill() { # image, mount options
    mount -t hfsplus -o "$2" "$OUT/$1" /mnt/h || { echo "MOUNT FAILED $1"; return; }
    # Fragment the free space first, so frag/big needs overflow extents.
    mkdir /mnt/h/frag
    for i in $(seq 0 399); do head -c 12288 /dev/zero > /mnt/h/frag/f$i; done
    sync
    for i in $(seq 0 2 399); do rm /mnt/h/frag/f$i; done
    sync
    cp "$TREE/frag-big.bin" /mnt/h/frag/big
    (cd "$TREE" && cp -a . /mnt/h/)
    chown 501:20 /mnt/h/text.txt
    chmod 0600 /mnt/h/text.txt
    chown -h 502:12 /mnt/h/links/rel-link
    chmod 0750 /mnt/h/sizes
    chattr +i /mnt/h/sizes/s1 || echo "chattr +i failed"
    chattr +a /mnt/h/sizes/s511 || echo "chattr +a failed"
    python3 "$WORK/setx.py" /mnt/h/text.txt user.small "small value"
    python3 "$WORK/setx.py" /mnt/h/text.txt user.big "@$TREE/sizes/s4095" 3000
    python3 "$WORK/setx.py" /mnt/h/text.txt osx.com.example.mac "mac name space"
    python3 "$WORK/setx.py" /mnt/h/names user.dir "on a folder"
    printf 'the resource fork' > /mnt/h/text.txt/rsrc
    cp "$TREE/sizes/s65536" /mnt/h/sizes/s4096/rsrc 2>/dev/null || cat "$TREE/sizes/s65536" > /mnt/h/sizes/s4096/rsrc
    sync
    df /mnt/h | tail -1
    umount /mnt/h
    echo "FILLED $1"
}
if [ "$ONLY" = all ]; then
fill hfsplus-linux.img rw
fill hfsplus-linux-j.img rw,force
fi
if [ "$ONLY" = all ] || [ "$ONLY" = more ]; then
fill hfsplus-linux-x.img rw
fill hfsplus-linux-w.img rw,force
fill hfsplus-linux-512.img rw,force
fill hfsplus-linux-16k.img rw,force
fi

# decmpfs: data fork empty, payload in the attribute and/or resource fork;
# the compressed flag is set afterwards on the host.
mount -t hfsplus -o rw,force "$OUT/hfsplus-decmpfs.img" /mnt/h || echo "MOUNT FAILED decmpfs"
for x in "$WORK"/dec/*.xattr; do
    n=$(basename "$x" .xattr)
    : > /mnt/h/$n
    python3 "$WORK/setx.py" /mnt/h/$n osx.com.apple.decmpfs "@$x" || echo "setxattr $n failed"
done
ls -la /mnt/h
umount /mnt/h
echo "FILLED decmpfs"
EOF
chmod +x "$WORK/fill.sh"
"$JOB" "$WORK/fill.sh" | tee "$WORK/fill.log"
grep -q "FILLED decmpfs" "$WORK/fill.log"

# ---- resource forks: the Linux driver cannot create them, this engine can -----
# (the journaled volumes only; the two non-journaled ones have none)
HFSPLUS_FIXTURE_DIR="$OUT" HFSPLUS_WORK="$WORK" RAWFS_SKIP_RESOURCES=1 \
    cargo test --manifest-path "$ROOT/Cargo.toml" --test all hfsplus_fixture_finish -- --ignored

# ---- the compressed flag (UF_COMPRESSED) on the decmpfs files --------------
python3 - "$OUT/hfsplus-decmpfs.img" <<'EOF'
import struct, sys
path = sys.argv[1]
d = bytearray(open(path, "rb").read())
vh = 1024
bs = struct.unpack_from(">I", d, vh + 40)[0]
cat = vh + 0x110
exts = [struct.unpack_from(">II", d, cat + 16 + 8 * i) for i in range(8)]
runs = [(s * bs, c * bs) for s, c in exts if c]
def cat_bytes():
    return b"".join(bytes(d[s:s + n]) for s, n in runs)
blob = bytearray(cat_bytes())
ns = struct.unpack_from(">H", blob, 14 + 18)[0]
done = 0
for n in range(len(blob) // ns):
    node = n * ns
    if blob[node + 8] != 0xFF:
        continue
    count = struct.unpack_from(">H", blob, node + 10)[0]
    for i in range(count):
        off = struct.unpack_from(">H", blob, node + ns - 2 * (i + 1))[0]
        rec = node + off
        klen = struct.unpack_from(">H", blob, rec)[0]
        nlen = struct.unpack_from(">H", blob, rec + 6)[0]
        name = blob[rec + 8:rec + 8 + 2 * nlen].decode("utf-16-be")
        body = rec + 2 + klen
        if struct.unpack_from(">h", blob, body)[0] == 2 and name.startswith("t"):
            blob[body + 32 + 9] |= 0x20  # bsd.ownerFlags |= UF_COMPRESSED
            done += 1
at = 0
for s, n in runs:
    d[s:s + n] = blob[at:at + n]
    at += n
open(path, "wb").write(d)
print("compressed flags set on", done, "files")
EOF

if [ -n "${HFSPLUS_MAC_IMAGE:-}" ] && [ -f "$HFSPLUS_MAC_IMAGE" ]; then
    cp "$HFSPLUS_MAC_IMAGE" "$OUT/hfsplus-mac.img"
fi
for f in "$OUT"/hfsplus-*.img; do
    printf '%s: ' "$(basename "$f")"
    fsck.hfsplus -f -n "$f" | tail -1
done
rm -rf "$WORK"
