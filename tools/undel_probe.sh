#!/bin/bash
OUT="$PWD/out"; rm -rf "$OUT"; mkdir -p "$OUT"
exec > >(tee "$OUT/probe.txt") 2>&1
sw_vers
D=$OUT/p.dmg; M=/tmp/mnt-p
hdiutil create -size 32m -fs APFS -volname probe -type UDIF "$D" >/dev/null || exit 1
hdiutil attach "$D" -mountpoint $M -nobrowse >/dev/null
echo hello > $M/a.txt
echo "--- boot-args"; nvram boot-args 2>&1; csrutil status; csrutil authenticated-root status 2>&1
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
cat > $OUT/ent.plist <<'EOC'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>com.apple.developer.vfs.snapshot</key><true/>
<key>com.apple.private.apfs.revert-to-snapshot</key><true/>
</dict></plist>
EOC
clang -o $OUT/snap $OUT/snap.c
codesign -s - --entitlements $OUT/ent.plist --force $OUT/snap 2>&1
echo "--- signed, as root"; sudo $OUT/snap $M s1; echo "rc=$?"
echo "--- listing"; diskutil apfs listSnapshots $M 2>&1 | head -20
echo "--- tmutil snapshot variants"
sudo tmutil snapshot 2>&1 | head -3
sudo tmutil localsnapshot $M 2>&1 | head -3
echo "--- tmutil enable/destination"
sudo tmutil enablelocal 2>&1 | head -2
sudo launchctl list 2>&1 | grep -i -E "backupd|tm" | head
sudo log show --last 1m --predicate 'eventMessage CONTAINS "snapshot" || eventMessage CONTAINS "entitle"' 2>&1 | tail -5
hdiutil detach $M >/dev/null; rm -f "$D"
