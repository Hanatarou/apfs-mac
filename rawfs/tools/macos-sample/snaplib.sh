# shared helpers: build a dmg, snapshot phases as raw images + fsck
APFSU=/System/Library/Filesystems/apfs.fs/Contents/Resources/apfs.util
OUT="$PWD/out"; rm -rf "$OUT"; mkdir -p "$OUT"
D=$OUT/x.dmg; M=/tmp/mnt-x
newvol() { hdiutil create -size 128m -fs APFS -volname x -type UDIF "$D" >/dev/null || exit 1; hdiutil attach "$D" -mountpoint $M -nobrowse >/dev/null || exit 1; }
snap() { # phase
  sync; sleep 2
  hdiutil detach $M >/dev/null || hdiutil detach -force $M >/dev/null
  hdiutil convert "$D" -format UDTO -o "$OUT/x-$1" >/dev/null && mv "$OUT/x-$1.cdr" "$OUT/x-$1.raw" && gzip -9 "$OUT/x-$1.raw"
  dev=$(hdiutil attach "$D" -nomount | grep -i apfs | grep -v Container | awk '{print $1}' | head -1)
  echo "== fsck $1"; fsck_apfs -n "$dev" 2>&1 | tail -3; hdiutil detach "$dev" >/dev/null
  hdiutil attach "$D" -mountpoint $M -nobrowse >/dev/null
}
