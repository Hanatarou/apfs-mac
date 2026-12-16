#!/bin/bash
# Probe: how to make a snapshot of a volume of a mounted disk image.
OUT="$PWD/out"; rm -rf "$OUT"; mkdir -p "$OUT"
exec > >(tee "$OUT/probe.txt") 2>&1
sw_vers
D=$OUT/p.dmg; M=/tmp/mnt-p
hdiutil create -size 32m -fs APFS -volname probe -type UDIF "$D" >/dev/null || exit 1
hdiutil attach "$D" -mountpoint $M -nobrowse
echo hello > $M/a.txt
mount | grep mnt-p
echo "--- tmutil localsnapshot"; sudo tmutil localsnapshot 2>&1 | head -5
echo "--- tmutil listlocalsnapshots"; tmutil listlocalsnapshots $M 2>&1 | head
echo "--- diskutil apfs list snapshots"; diskutil apfs listSnapshots $M 2>&1 | head -20
echo "--- diskutil apfs help"; diskutil apfs 2>&1 | head -50
cat > $OUT/snap.c <<'EOC'
#include <stdio.h>
#include <fcntl.h>
#include <errno.h>
#include <string.h>
#include <sys/snapshot.h>
int main(int c, char **v) {
  int fd = open(v[1], O_RDONLY);
  if (fd < 0) { perror("open"); return 1; }
  int r = fs_snapshot_create(fd, v[2], 0);
  printf("fs_snapshot_create -> %d errno %d %s\n", r, errno, strerror(errno));
  return r != 0;
}
EOC
clang -o $OUT/snap $OUT/snap.c && { echo "--- C api as user"; $OUT/snap $M s1; echo "--- C api as root"; sudo $OUT/snap $M s2; }
echo "--- listing"; diskutil apfs listSnapshots $M 2>&1 | head -20
mount_apfs -s s1 /dev/null /tmp/x 2>&1 | head -3
echo "--- csrutil"; csrutil status 2>&1
hdiutil detach $M
rm -f "$D"
