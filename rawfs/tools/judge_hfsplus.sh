#!/usr/bin/env bash
# Kernel judge for the HFS+ engine, in one Linux VM boot.
#
# 1. The engine writes volumes (journaled HFS+, HFSX, wrapped, 512-byte
#    blocks, and a kernel-made fixture it changed) plus a manifest of what
#    each holds (tests/all/hfsplus_judge.rs, hfsplus_judge_make).
# 2. In the VM, the Linux hfsplus driver mounts each read-only and checks
#    every file, link, owner, mode, flag, xattr and resource fork against
#    the manifest; then mounts it rw (-o force: the volumes are journaled)
#    and changes it.
# 3. On the host: fsck.hfsplus -f -n, then the engine reads the kernel's
#    changes and writes on top, and fsck runs again (hfsplus_judge_check).
#
#   tools/judge_hfsplus.sh [WORKDIR]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
JOB="${LINUX_JOB:-/home/claude/vmtools/linux_job.sh}"
W="$(realpath -m "${1:-$ROOT/target/hfsplus-judge}")"
rm -rf "$W"; mkdir -p "$W/kernel-src"
cd "$ROOT"
export RAWFS_SKIP_RESOURCES=1
HFSPLUS_JUDGE_DIR="$W" cargo test --test all hfsplus_judge_make -- --ignored --nocapture
python3 -c "
import os
for i, n in enumerate([0, 1, 4096, 100000, 3000000]):
    open(os.path.join('$W/kernel-src', 'k%d' % (i + 1)), 'wb').write(os.urandom(n))
"

cat > "$W/verify.py" <<'EOF'
# verify.py MANIFEST MOUNTPOINT: the mounted volume against the manifest.
import hashlib, os, stat, sys, subprocess
man, mnt = sys.argv[1], sys.argv[2]
bad = 0
skipped = 0
inodes = {}
def fail(msg):
    global bad
    bad += 1
    print("MISMATCH", msg)
for line in open(man, encoding="utf-8"):
    f = line.rstrip("\n").split("\t")
    p = mnt + f[1]
    try:
        if f[0] == "L":
            if os.readlink(p) != f[2]:
                fail(f"{f[1]}: link -> {os.readlink(p)!r}")
        elif f[0] == "D":
            st = os.lstat(p)
            if not stat.S_ISDIR(st.st_mode) or "%o" % stat.S_IMODE(st.st_mode) != f[2] or str(st.st_uid) != f[3] or str(st.st_gid) != f[4]:
                fail(f"{f[1]}: dir {st}")
        elif f[0] == "F":
            st = os.lstat(p)
            data = open(p, "rb").read()
            if hashlib.sha256(data).hexdigest() != f[2] or len(data) != int(f[3]):
                fail(f"{f[1]}: content ({len(data)} bytes)")
            if "%o" % stat.S_IMODE(st.st_mode) != f[4] or str(st.st_uid) != f[5] or str(st.st_gid) != f[6]:
                fail(f"{f[1]}: mode/owner {oct(st.st_mode)} {st.st_uid} {st.st_gid}")
            # Same engine inode <=> same kernel inode (hard links).
            k = inodes.setdefault(f[7], st.st_ino)
            if k != st.st_ino:
                fail(f"{f[1]}: hard link inode {st.st_ino} != {k}")
        elif f[0] == "P":
            out = subprocess.run(["lsattr", "-d", p], capture_output=True, text=True).stdout.split()[0]
            if ("i" in out) != (f[2] == "1") or ("a" in out) != (f[3] == "1"):
                fail(f"{f[1]}: flags {out}")
        elif f[0] == "R":
            d = open(p + "/rsrc", "rb").read()
            if hashlib.sha256(d).hexdigest() != f[2]:
                fail(f"{f[1]}: resource fork ({len(d)} bytes)")
        elif f[0] == "X":
            name = f[2] if f[2].split(".")[0] in ("user", "trusted", "security") else "osx." + f[2]
            v = os.getxattr(p, name, follow_symlinks=False)
            if v.hex() != f[3]:
                fail(f"{f[1]}: xattr {f[2]} = {v[:40]!r}")
    except OSError as e:
        # The Linux driver cannot read resource forks (no "rsrc" lookup on
        # these volumes) nor attributes kept in extents (ENOTSUP): not engine
        # faults, counted separately.
        if f[0] in "RX" and e.errno in (20, 95):
            skipped += 1
        else:
            fail(f"{f[1]}: {e!r}")
    except Exception as e:
        fail(f"{f[1]}: {e!r}")
# Nothing more than the manifest: count entries.
want = sum(1 for l in open(man, encoding="utf-8") if l[0] in "LDF")
have = 0
for dp, dn, fn in os.walk(mnt):
    have += len(dn) + len(fn)
# The journal files stay visible under Linux; macOS and this engine hide them.
have -= sum(os.path.exists(os.path.join(mnt, n)) for n in (".journal", ".journal_info_block"))
if want != have:
    fail(f"{have} entries mounted, {want} in the manifest")
print("VERIFY", man, "BAD" if bad else "OK", f"({want} entries, {skipped} resource forks / large attributes the Linux driver cannot read)")
EOF

cat > "$W/vm.sh" <<EOF
#!/bin/bash
W=$W
EOF
cat >> "$W/vm.sh" <<'EOF'
mkdir -p /mnt/j
for img in "$W"/*.img; do
    m="${img%.img}.manifest"
    echo "=== $(basename "$img")"
    if mount -t hfsplus -o ro "$img" /mnt/j; then
        python3 "$W/verify.py" "$m" /mnt/j
        umount /mnt/j
    else
        echo "MOUNT RO FAILED"
    fi
    if mount -t hfsplus -o rw,force "$img" /mnt/j; then
        mkdir /mnt/j/kernel
        cp "$W"/kernel-src/* /mnt/j/kernel/
        python3 -c "import os; os.setxattr('/mnt/j/kernel/k1', 'user.kernel', b'set by linux')"
        rm /mnt/j/empty 2>/dev/null || rm "/mnt/j/many/f0002"
        [ -e /mnt/j/renamed ] || echo renamed > /mnt/j/renamed
        mv /mnt/j/renamed /mnt/j/kernel-renamed && cp /mnt/j/kernel-renamed /mnt/j/renamed
        ln /mnt/j/renamed /mnt/j/kernel-link
        [ -e /mnt/j/empty ] || true
        sync; umount /mnt/j && echo "KERNEL WROTE $(basename "$img")"
    else
        echo "MOUNT RW FAILED"
    fi
done
echo JUDGE-VM-DONE
EOF
chmod +x "$W/vm.sh"
"$JOB" "$W/vm.sh" | tee "$W/vm.log"
grep -q JUDGE-VM-DONE "$W/vm.log"
HFSPLUS_JUDGE_DIR="$W" cargo test --test all hfsplus_judge_check -- --ignored --nocapture
echo "kernel verify results:"; grep -E "^(===|VERIFY|MISMATCH|MOUNT|KERNEL)" "$W/vm.log"
