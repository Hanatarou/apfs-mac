#!/usr/bin/env bash
# F2FS fixtures made by the Linux kernel. Output goes to fixtures/.
#
#   tools/make_test_images_f2fs.sh              boots the Linux VM
#                                               (/home/claude/vmtools/linux_job.sh,
#                                               or LINUX_JOB=...) and builds:
#   fixtures/f2fs-kernel.img         extra_attr, inode_checksum, sb_checksum,
#                                    flexible_inline_xattr, inode_crtime,
#                                    lost_found: the source tree, xattrs
#                                    (inline and in a node), ACLs, hard links,
#                                    immutable/append-only files
#   fixtures/f2fs-plain.img          no optional feature, same tree
#   fixtures/f2fs-comp-<alg>.img     compression (lzo, lz4, zstd, lzo-rle):
#                                    the tree, compressed with chattr +c
#   fixtures/f2fs-casefold.img       casefold (utf8), a +F folder
#   fixtures/f2fs-encrypted.img      encrypt: a folder under an fscrypt
#                                    policy (when the key can be added)
#   fixtures/f2fs-fsync-pending.img  data fsynced after the last checkpoint,
#                                    then shut down: roll-forward pending
#   fixtures/f2fs-orphan.img         an open, unlinked file at shutdown
#   fixtures/f2fs-fixtures.log       what the guest did
#
#   tools/make_test_images_f2fs.sh --tree DIR   only writes the source tree
#                                               (the tests rebuild it to
#                                               compare with the fixtures)
#
# Requires f2fs-tools (mkfs.f2fs, f2fs_io, f2fscrypt), python3, setfacl,
# chattr, and a Linux kernel with f2fs (in the VM).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SELF="$(readlink -f "$0")"
ROOT="$(cd "$HERE/../.." && pwd)"
OUT="${BASE_OUT:-$ROOT/.base-work/f2fs}"

make_tree() {
    python3 - "$1" <<'EOF'
import os, sys
root = sys.argv[1]
os.makedirs(root, exist_ok=True)

def pattern(n, seed):
    return bytes(((i % 251) ^ seed ^ ((i // 4096) & 0xFF)) & 0xFF for i in range(n))

def put(rel, n, seed):
    with open(os.path.join(root, rel), "wb") as f:
        f.write(pattern(n, seed))

put("empty", 0, 0)
put("small", 100, 1)
put("inline-max", 3000, 2)
put("block4k", 4096, 3)
put("medium", 300_000, 4)
put("big", 5 * 1024 * 1024 + 123, 5)
# A sparse file: holes at the start, in the middle and at the end.
with open(os.path.join(root, "sparse"), "wb") as f:
    f.seek(1 << 20); f.write(pattern(8192, 6))
    f.seek(5 << 20); f.write(pattern(5000, 7))
    f.truncate(9 << 20)
d = root
for i in range(10):
    d = os.path.join(d, f"deep{i}")
    os.makedirs(d, exist_ok=True)
with open(os.path.join(d, "leaf"), "wb") as f:
    f.write(pattern(5000, 8))
os.makedirs(os.path.join(root, "many"), exist_ok=True)
for i in range(1500):
    with open(os.path.join(root, "many", f"n-{i}"), "wb") as f:
        f.write(pattern(i % 700, i & 0xFF))
put(os.path.join("many", "L" * 255), 10, 9)
put("unicode-ção-日本", 33, 10)
os.symlink("small", os.path.join(root, "link-short"))
os.symlink("x/" * 600 + "end", os.path.join(root, "link-long"))
EOF
}

if [ "${1:-}" = "--tree" ]; then
    make_tree "$2"
    exit 0
fi

if [ "${1:-}" = "--guest" ]; then
    # Inside the VM, as root.
    OUT="$2"
    W=/tmp/f2fs-fx
    rm -rf "$W"; mkdir -p "$W/tree" "$W/mnt"
    make_tree "$W/tree"
    log() { echo "--- $*"; }

    fill_common() { # $1 = mount point
        cp -a "$W/tree/." "$1/"
        python3 - "$1" <<'EOF'
import os, sys
m = sys.argv[1]
os.setxattr(f"{m}/small", "user.small", b"value")
os.setxattr(f"{m}/small", "user.big", bytes(i % 251 for i in range(3000)))
os.setxattr(f"{m}/medium", "trusted.t", b"trusted value")
os.link(f"{m}/medium", f"{m}/medium-hard")
EOF
        setfacl -m u:1234:rw "$1/block4k" || log "setfacl failed"
        chown 1234:5678 "$1/inline-max"
        chmod 0640 "$1/inline-max"
        mkdir "$1/prot"
        echo immutable > "$1/prot/immutable"
        echo append > "$1/prot/append"
        chattr +i "$1/prot/immutable"
        chattr +a "$1/prot/append"
    }

    make_img() { # name, MiB, mkfs args...
        local name="$1" mib="$2"; shift 2
        rm -f "$W/$name.img"
        truncate -s "${mib}M" "$W/$name.img"
        mkfs.f2fs -q -f "$@" "$W/$name.img"
    }

    finish() { # name
        umount "$W/mnt"
        fsck.f2fs -f --dry-run "$W/$1.img" | tail -3
        cp "$W/$1.img" "$OUT/$1.img"
        log "made $1.img"
    }

    log "kernel $(uname -r)"
    # ONLY=more builds just the cases the first compact base left out.
    if [ "${ONLY:-all}" != more ]; then
    make_img f2fs-plain 128
    mount -o loop "$W/f2fs-plain.img" "$W/mnt"
    fill_common "$W/mnt"
    finish f2fs-plain
    else
    make_img f2fs-kernel 128 -O extra_attr,inode_checksum,sb_checksum,flexible_inline_xattr,inode_crtime,lost_found
    mount -o loop "$W/f2fs-kernel.img" "$W/mnt"
    fill_common "$W/mnt"
    finish f2fs-kernel
    fi

    if [ "${ONLY:-all}" = more ]; then ALGS="lzo lz4 lzo-rle"; else ALGS="zstd"; fi
    for alg in $ALGS; do
        make_img "f2fs-comp-$alg" 128 -O extra_attr,compression
        if mount -o loop,compress_algorithm=$alg,compress_extension='*' "$W/f2fs-comp-$alg.img" "$W/mnt"; then
            mkdir "$W/mnt/c"
            chattr +c "$W/mnt/c" || true
            cp -a "$W/tree/." "$W/mnt/c/"
            sync
            # Report how many files really got compressed.
            n=0
            for f in "$W"/mnt/c/big "$W"/mnt/c/medium; do
                f2fs_io get_cblocks "$f" 2>/dev/null && n=$((n+1))
            done
            log "$alg: get_cblocks answered for $n files"
            finish "f2fs-comp-$alg"
        else
            log "kernel cannot mount with compress_algorithm=$alg"
        fi
    done

    if [ "${ONLY:-all}" = more ]; then
    make_img f2fs-casefold 64 -O casefold -C utf8
    mount -o loop "$W/f2fs-casefold.img" "$W/mnt"
    mkdir "$W/mnt/cf"
    chattr +F "$W/mnt/cf" || log "chattr +F failed"
    echo "mixed" > "$W/mnt/cf/MiXeD.txt"
    mkdir "$W/mnt/cf/SubDir"
    for i in $(seq 0 299); do echo "$i" > "$W/mnt/cf/File-$i"; done
    echo plain > "$W/mnt/plain.txt"
    finish f2fs-casefold

    # fsync after the last checkpoint, then a shutdown without one.
    make_img f2fs-fsync-pending 64 -O extra_attr,inode_checksum
    mount -o loop "$W/f2fs-fsync-pending.img" "$W/mnt"
    echo before > "$W/mnt/before.txt"
    sync
    python3 - "$W/mnt" <<'PYEOF'
import os, sys
fd = os.open(f"{sys.argv[1]}/fsynced.txt", os.O_CREAT | os.O_WRONLY, 0o644)
os.write(fd, b"after the checkpoint\n" * 100)
os.fsync(fd)
os.close(fd)
PYEOF
    f2fs_io shutdown 2 "$W/mnt" || log "shutdown failed"
    umount "$W/mnt"
    cp "$W/f2fs-fsync-pending.img" "$OUT/"
    log "made f2fs-fsync-pending.img"

    # An unlinked file still open at shutdown: an orphan in the checkpoint.
    make_img f2fs-orphan 64 -O extra_attr,inode_checksum
    mount -o loop "$W/f2fs-orphan.img" "$W/mnt"
    echo keep > "$W/mnt/keep.txt"
    python3 - "$W/mnt" <<'PYEOF'
import os, subprocess, sys
m = sys.argv[1]
fd = os.open(f"{m}/orphan", os.O_CREAT | os.O_WRONLY, 0o644)
os.write(fd, b"x" * 100000)
os.fsync(fd)
os.unlink(f"{m}/orphan")
os.sync()
subprocess.run(["f2fs_io", "shutdown", "1", m])
os.close(fd)
PYEOF
    umount "$W/mnt"
    cp "$W/f2fs-orphan.img" "$OUT/"
    log "made f2fs-orphan.img"
    exit 0
    fi

    make_img f2fs-encrypted 64 -O encrypt
    mount -o loop "$W/f2fs-encrypted.img" "$W/mnt"
    echo clear > "$W/mnt/clear.txt"
    mkdir "$W/mnt/secret"
    if desc=$(echo -n "rawfs test passphrase" | f2fscrypt add_key -S 0x1234 "$W/mnt" 2>&1 | grep -o '\[[0-9a-f]*\]' | tr -d '[]') \
        && [ -n "$desc" ] && f2fscrypt set_policy "$desc" "$W/mnt/secret"; then
        echo hidden > "$W/mnt/secret/hidden.txt"
        mkdir "$W/mnt/secret/sub"
        log "encrypted folder made with key $desc"
    else
        log "could not set an encryption policy: $desc"
    fi
    finish f2fs-encrypted

    exit 0
fi

mkdir -p "$OUT"
JOB="${LINUX_JOB:-/home/claude/vmtools/linux_job.sh}"
GUEST="$(mktemp /tmp/f2fs-guest-XXXXXX.sh)"
cat > "$GUEST" <<EOF
ONLY=${ONLY:-all} bash "$SELF" --guest "$OUT" 2>&1
EOF
"$JOB" "$GUEST" | tee "$OUT/f2fs-fixtures.log"
rm -f "$GUEST"
ls -l "$OUT"/f2fs-*.img
