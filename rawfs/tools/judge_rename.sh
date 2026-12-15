#!/usr/bin/env bash
# Kernel judge for images written through `rename_over`. Run in the Linux VM:
#   RAWFS_KEEP_DIR=/tmp/ar-b-judge cargo test --test all rename_   (host)
#   /home/claude/vmtools/vmq.sh tools/judge_rename.sh /tmp/ar-b-judge  (VM)
# For each DIR/NAME.img the kernel mounts the image, walks it and compares
# "path, type, sha256" with DIR/NAME.manifest, then unmounts. NAME starts with
# the format (ext4, btrfs, xfs, f2fs, hfsplus, ufs, zfs, apfs).
[ -n "${BASH_VERSION:-}" ] || exec bash "$0" "$@"
set -u
D="${1:-/tmp/ar-b-judge}"
MNT=/tmp/rename-judge-mnt
mkdir -p "$MNT"
walk() {
    python3 - "$1" <<'PY'
import os, sys, stat, hashlib
root = sys.argv[1]
out = []
def go(d):
    for n in sorted(os.listdir(d)):
        if n in ("lost+found", ".fseventsd", ".Trashes", ".HFS+ Private Directory Data\r", ".journal", ".journal_info_block"):
            continue
        p = os.path.join(d, n)
        rel = "/" + os.path.relpath(p, root)
        m = os.lstat(p).st_mode
        if stat.S_ISLNK(m):
            out.append(rel + "\tl\t-")
        elif stat.S_ISDIR(m):
            out.append(rel + "\td\t-")
            go(p)
        else:
            h = hashlib.sha256(open(p, "rb").read()).hexdigest()
            out.append(rel + "\tf\t" + h)
go(root)
print("\n".join(sorted(out)))
PY
}
fail=0
for img in "$D"/*.img; do
    [ -e "$img" ] || continue
    name=$(basename "$img" .img)
    fmt=${name%%-*}
    case "$fmt" in
        hfsplus|hfsx) opts="-t hfsplus -o loop,force,ro" ;;
        ufs)     opts="-t ufs -o loop,ro,ufstype=ufs2" ;;
        apfs)    opts="-t apfs -o loop,ro" ;;
        zfs)     opts="" ;;
        *)       opts="-t $fmt -o loop,ro" ;;
    esac
    if [ "$fmt" = zfs ]; then
        echo "$name: skipped here (the VM kernel has no ZFS); judged on the host by zdb"; continue
        L=$(losetup -f --show "$img")
        pool=$(zpool import -d /dev 2>/dev/null | awk '/pool:/{print $2; exit}')
        zpool import -f -N -R "$MNT" -d /dev "$pool" >/dev/null 2>&1 && zfs mount -a >/dev/null 2>&1
        root="$MNT/$pool"; [ -d "$root" ] || root="$MNT"
    else
        mount $opts "$img" "$MNT" 2>/tmp/rj.err || { echo "$name: MOUNT FAILED $(cat /tmp/rj.err)"; fail=1; continue; }
        root="$MNT"
    fi
    walk "$root" > /tmp/rj.got
    if [ "$fmt" = zfs ]; then zpool export "$pool" >/dev/null 2>&1; losetup -d "$L"; else umount "$MNT"; fi
    if diff "$D/$name.manifest" /tmp/rj.got >/tmp/rj.diff; then
        echo "$name: kernel mount OK, $(wc -l < /tmp/rj.got) entries match"
    else
        echo "$name: DIFFERENT"; head -20 /tmp/rj.diff; fail=1
    fi
done
exit $fail
