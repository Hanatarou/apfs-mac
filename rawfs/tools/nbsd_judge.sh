#!/usr/bin/env bash
# Judges UFS images with NetBSD's own tools inside the NetBSD 10.2 VM
# (tools/nbsd_job.py; boot ~4 minutes under qemu TCG, then seconds per image).
# For each image (at most two per run; raw UFS at offset 0, the image is attached
# on a throw-away overlay, so the file is never changed):
#   1. fsck_ffs -n -f           must end in "Phase 5" with exit status 0
#   2. mount -o ro, listing     the NetBSD kernel mounts it
#   3. mount -o rw[,log] + umount + fsck_ffs -n -f   (the kernel replays a WAPBL
#      log at the mount; the volume must be clean afterwards)
# Writes DIR/res/<name>.judge and prints it. Exit status 0 when every image passed.
# Usage: tools/nbsd_judge.sh image.img[.gz] [image2.img[.gz]]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
[ $# -ge 1 ] && [ $# -le 2 ] || { echo "usage: $0 image [image2]"; exit 2; }
JOB="$(mktemp -d /tmp/nbsd-judge.XXXXXX)"
args=(); names=()
i=0
for f in "$@"; do
  n="$(basename "${f%.gz}" .img)"
  if [[ "$f" == *.gz ]]; then gunzip -c "$f" > "$JOB/$n.img"; else cp "$f" "$JOB/$n.img"; fi
  args+=(--judge "$n=$JOB/$n.img"); names+=("$n")
done
mkdir -p "$JOB/job"
{
  echo 'cd /job; mkdir -p /mnt/j; FAIL=0'
  echo 'one() { # one NAME DEVICE'
  cat <<'EOS'
  echo "@@BEGIN $1.judge"
  echo "== fsck_ffs -n -f"
  fsck_ffs -n -f /dev/r${2}a > /tmp/f1 2>&1; r1=$?; cat /tmp/f1; echo "exit $r1"
  grep -q "Phase 5" /tmp/f1 && [ $r1 = 0 ] || { echo "JUDGE-FAIL fsck"; FAIL=1; }
  echo "== dumpfs -s"; dumpfs -s /dev/r${2}a 2>&1 | egrep 'magic|format|inodes|cpg|nrpos|flags|wapbl|clean'
  echo "== mount -o ro"
  if mount -t ffs -o ro /dev/${2}a /mnt/j; then ls -la /mnt/j | head -12; df /mnt/j | tail -1; umount /mnt/j; else echo "JUDGE-FAIL mount ro"; FAIL=1; fi
  echo "== mount -o rw,log (replays a WAPBL log), write, umount"
  if mount -t ffs -o log /dev/${2}a /mnt/j || mount -t ffs /dev/${2}a /mnt/j; then
    echo judged > /mnt/j/judge-file; ls /mnt/j | head -5; umount /mnt/j
    fsck_ffs -n -f /dev/r${2}a > /tmp/f2 2>&1; r2=$?; tail -4 /tmp/f2; echo "exit $r2"
    grep -q "Phase 5" /tmp/f2 && [ $r2 = 0 ] || { echo "JUDGE-FAIL fsck after rw mount"; FAIL=1; }
  else echo "JUDGE-FAIL mount rw"; FAIL=1; fi
  echo "@@END $1.judge"
EOS
  echo '}'
  d=2
  for n in "${names[@]}"; do echo "one $n wd$d"; d=$((d+1)); done
  echo 'echo "@@BEGIN judge.result"; echo FAIL=$FAIL; echo "@@END judge.result"; exit $FAIL'
} > "$JOB/job/run.sh"
rc=0
python3 -I "$HERE/nbsd_job.py" "$JOB/job" "${args[@]}" --timeout 1800 || rc=$?
cat "$JOB"/job/res/*.judge 2>/dev/null || true
grep -q '^FAIL=0' "$JOB/job/res/judge.result" || rc=1
echo "judge result: $([ $rc = 0 ] && echo PASS || echo FAIL) (work: $JOB)"
exit $rc
