#!/usr/bin/env bash
# FreeBSD judge for UFS2 with NFSv4 ACLs: the engine writes the volume (test
# nfs4_volumes_are_written_where_no_acl_is_involved, kept via UFS_JUDGE_DIR);
# FreeBSD runs fsck_ffs -n, mounts it, shows the ACLs (they must be as FreeBSD
# made them) and the contents, creates a file under the inheriting folder
# (the ACL it gets is the kernel's) and runs fsck_ffs -n again.
# Usage: tools/judge_ufs_nfs4.sh [WORKDIR]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(dirname "$HERE")"
DIR="$(realpath -m "${1:-/tmp/rawfs-ufs-nfs4-judge}")"
rm -rf "$DIR"; mkdir -p "$DIR"
cd "$ROOT"
UFS_JUDGE_DIR="$DIR" RAWFS_SKIP_RESOURCES=1 cargo test --test all nfs4_volumes_are_written -- --nocapture 2>&1 | tail -3
cat > "$DIR/run.sh" <<'EOS'
cd /job
mkdir -p /job/res /mnt/u
exec > /job/res/log.txt 2>&1
gunzip -c /job/nfs4-written.img.gz > /tmp/n.img
md=$(mdconfig -a -t vnode -f /tmp/n.img)
fsck_ffs -n /dev/$md; echo FSCK1=$?
mount /dev/$md /mnt/u
cd /mnt/u
for p in acl/f inh plain/a; do echo "== $p"; getfacl -n $p; ls -ldo $p; done
cat acl/f; echo; cat plain/dir/moved; echo; ls -l plain top
echo kernel > inh/by-kernel; getfacl -n inh/by-kernel
cd /; umount /mnt/u
fsck_ffs -n /dev/$md; echo FSCK2=$?
mdconfig -d -u $md
echo ALL-DONE
EOS
FBSD_TIMEOUT=600 "$HERE/fbsd_job.sh" "$DIR"
tail -50 "$DIR/res/log.txt"
grep -q "FSCK1=0" "$DIR/res/log.txt" && grep -q "FSCK2=0" "$DIR/res/log.txt"
