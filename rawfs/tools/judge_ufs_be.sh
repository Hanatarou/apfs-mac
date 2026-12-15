#!/usr/bin/env bash
# NetBSD judge for the big-endian UFS images the engine wrote (*be in the
# work folder of tools/judge_ufs.sh). FreeBSD cannot judge them (fsck_ffs and
# the kernel stop at "UFS superblock failed due to endian mismatch between
# machine and filesystem"), NetBSD's kernel mounts byte-swapped volumes
# read-write. In the NetBSD 10.2 VM (tools/nbsd_job.py), per image:
#   fsck_ffs -n -f clean (Phase 5, exit 0); mount ro and write the manifest
#   (same format as the FreeBSD one: res/<name>.manifest); mount rw, let the
#   kernel write (kernel-dir, 20 x 64 KiB of zeros, remove /w/d0), unmount,
#   fsck_ffs -n -f clean again; the image comes back as res/kw-<name>.img.gz.
# Images with extended attributes or ACLs (acl-*, ufs2ea-*) cannot be judged by
# fsck_ffs of either system: FreeBSD's stops at the byte order, NetBSD's does not
# know FreeBSD's extended attributes (pass1.c "NON-ZERO EXTATTR FIELDS": it says
# that of the untouched FreeBSD fixtures u2 and acl-ref as well, with or without
# -c ea) and so also finds their blocks "missing in the bit maps". For those the
# NetBSD fsck verdict in the VM is waived and replaced by: the NetBSD fsck (the
# Linux build, $RAWFS_NBSD_FSCK) must report exactly the same on the image as on
# its little-endian twin (acl-mk2le, ufs2ea-mk2le: same engine run, same content,
# which FreeBSD judged clean), and the NetBSD kernel must still mount it rw and
# read and write it.
# Usage: tools/judge_ufs_be.sh [WORKDIR]     (default /tmp/ufs-judge, as judge_ufs.sh)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
W="${1:-${UFS_JUDGE_WORK:-/tmp/ufs-judge}}"
mkdir -p "$W/job/res"
mapfile -t imgs < <(cd "$W/job/imgs" && ls | grep -E 'be\.img\.gz$' | sed 's/\.img\.gz$//')
[ ${#imgs[@]} -gt 0 ] || { echo "no big-endian images in $W/job/imgs"; exit 1; }
rc=0
for ((i = 0; i < ${#imgs[@]}; i += 2)); do
  J="$W/be-job-$i"; rm -rf "$J"; mkdir -p "$J/job"
  args=(); names=(); d=2
  for n in "${imgs[@]:i:2}"; do
    gunzip -c "$W/job/imgs/$n.img.gz" > "$J/$n.img"
    args+=(--rw "$n=$J/$n.img"); names+=("$n:wd$d"); d=$((d + 1))
  done
  {
    echo 'cd /job; mkdir -p /mnt/j; FAIL=0'
    cat <<'EOS'
one() { # one NAME DEVICE EA(0|1)
  n=$1; dv=$2; ea=$3
  echo "@@BEGIN $n.log"
  fsck_ffs -n -f /dev/r${dv}a > /tmp/f1 2>&1; r=$?; cat /tmp/f1; echo "exit $r"
  if grep -q "Phase 5" /tmp/f1 && grep -q "Swapped byte order" /tmp/f1 && [ $r = 0 ]; then :
  elif [ $ea = 1 ] && grep -q "Phase 5" /tmp/f1; then echo "WAIVED fsck (extended attributes, see tools/judge_ufs_be.sh)"
  else echo "JUDGE-FAIL fsck"; FAIL=1; fi
  echo "@@END $n.log"
  if mount -t ffs -o ro /dev/${dv}a /mnt/j; then
    echo "@@BEGIN $n.manifest"
    ( cd /mnt/j
      find . -mindepth 1 -print0 | sort -z | xargs -0 stat -f '%HT|%N|%Op|%u|%g|%Of|%z|%l|%i'
      find . -type f -print0 | sort -z | xargs -0 cksum -a sha256 -n | sed 's/^\([0-9a-f]*\) \(.*\)$/H|\2|\1/'
      find . -type l | sort | while IFS= read -r p; do echo "L|$p|$(readlink "$p")"; done )
    echo "@@END $n.manifest"
    umount /mnt/j
  else echo "JUDGE-FAIL mount ro $n"; FAIL=1; fi
  echo "@@BEGIN $n.kernel"
  if mount -t ffs /dev/${dv}a /mnt/j; then
    mkdir /mnt/j/kernel-dir && cp /etc/rc /mnt/j/kernel-dir/copyright \
      && dd if=/dev/zero of=/mnt/j/kernel-dir/zeros bs=64k count=20 2>/dev/null \
      && rm -rf /mnt/j/w/d0; sync
    umount /mnt/j || FAIL=1
    fsck_ffs -n -f /dev/r${dv}a > /tmp/f2 2>&1; r=$?; cat /tmp/f2; echo "exit $r"
    if grep -q "Phase 5" /tmp/f2 && [ $r = 0 ]; then :
    elif [ $ea = 1 ] && grep -q "Phase 5" /tmp/f2; then echo "WAIVED fsck after kernel writes (extended attributes)"
    else echo "JUDGE-FAIL fsck after kernel writes"; FAIL=1; fi
  else echo "JUDGE-FAIL mount rw $n"; FAIL=1; fi
  echo "@@END $n.kernel"
}
EOS
    for nd in "${names[@]}"; do
      ea=0; case "${nd%%:*}" in acl-*|ufs2ea-*) ea=1;; esac
      echo "one ${nd%%:*} ${nd##*:} $ea"
    done
    echo 'echo "@@BEGIN judge.result"; echo FAIL=$FAIL; echo "@@END judge.result"; exit $FAIL'
  } > "$J/job/run.sh"
  python3 -I "$HERE/nbsd_job.py" "$J/job" "${args[@]}" --timeout 3000 || rc=1
  grep -q '^FAIL=0' "$J/job/res/judge.result" || rc=1
  for nd in "${names[@]}"; do
    n="${nd%%:*}"
    cp "$J/job/res/$n.manifest" "$W/job/res/$n.manifest"
    gzip -n -c "$J/$n.img" > "$W/job/res/kw-$n.img.gz"
    cat "$J/job/res/$n.log" "$J/job/res/$n.kernel"
    case "$n" in acl-*|ufs2ea-*)
      twin="${n%be}le"
      tool="${RAWFS_NBSD_FSCK:?RAWFS_NBSD_FSCK (NetBSD fsck_ffs, tools/judge_ufs42.sh) is needed for $n}"
      gunzip -c "$W/job/imgs/$twin.img.gz" > "$J/twin.img"; gunzip -c "$W/job/imgs/$n.img.gz" > "$J/orig.img"
      "$tool" -n -f "$J/twin.img" < /dev/null 2>&1 | grep -v -e '^\*\* ' -e 'byte order' > "$J/twin.out"
      "$tool" -n -f "$J/orig.img" < /dev/null 2>&1 | grep -v -e '^\*\* ' -e 'byte order' > "$J/orig.out"
      if cmp -s "$J/twin.out" "$J/orig.out" && grep -q "files," "$J/orig.out"; then echo "$n: NetBSD fsck says the same as on $twin (FreeBSD: clean)"
      else echo "JUDGE-FAIL $n differs from $twin"; diff "$J/twin.out" "$J/orig.out" | head; rc=1; fi;;
    esac
  done
done
echo "NetBSD big-endian judge: $([ $rc = 0 ] && echo PASS || echo FAIL)"
exit $rc
