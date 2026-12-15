#!/bin/bash
# Kernel judge of the writes through an md array: the program writes files
# into arrays made by tools/make_md_linux.sh (test md_judge_prepare), then the
# Linux kernel assembles the members, must find the array clean with no parity
# or mirror mismatch (a `check` pass), and every file must read back with the
# hash the program recorded. Needs root, loop devices, mdadm, e2fsck, cargo.
set -e
for t in mdadm e2fsck losetup sha256sum cargo; do
  command -v $t >/dev/null || { echo "skipping: $t is missing"; exit 0; }
done
[ "$(id -u)" = 0 ] || { echo "skipping: needs root"; exit 0; }
J=$(mktemp -d /tmp/mdjudge.XXXXXX)
MD=/dev/md/rawfs_judge
loops=()
cleanup() {
  umount "$J/mnt" 2>/dev/null || true
  mdadm --stop "$MD" 2>/dev/null || true
  for l in "${loops[@]}"; do losetup -d "$l" 2>/dev/null || true; done
  rm -rf "$J"
}
trap cleanup EXIT
MD_JUDGE_DIR=$J cargo test --test all md_judge_prepare -- --ignored --nocapture
fail=0
for dir in "$J"/*/; do
  tag=$(basename "$dir")
  loops=()
  for img in $(ls "$dir"m*.img | sort -V); do loops+=("$(losetup -f --show "$img")"); done
  mdadm --assemble --run "$MD" "${loops[@]}" >/dev/null
  if [ -e /sys/block/$(basename "$(readlink -f $MD)")/md/sync_action ]; then
    s=/sys/block/$(basename "$(readlink -f $MD)")/md
    echo check > $s/sync_action
    while [ "$(cat $s/sync_action)" != idle ]; do sleep 0.2; done
    mm=$(cat $s/mismatch_cnt)
    [ "$mm" = 0 ] || { echo "FAIL $tag: mismatch_cnt=$mm"; fail=1; }
  fi
  e2fsck -fn "$MD" >/dev/null || { echo "FAIL $tag: e2fsck"; fail=1; }
  mkdir -p "$J/mnt"; mount -o ro "$MD" "$J/mnt"
  while read -r name sum; do
    got=$(sha256sum "$J/mnt$name" | cut -d' ' -f1)
    [ "$got" = "$sum" ] || { echo "FAIL $tag: $name"; fail=1; }
  done < "$dir/expect"
  umount "$J/mnt"
  mdadm --stop "$MD"
  for l in "${loops[@]}"; do losetup -d "$l"; done
  loops=()
  echo "checked $tag"
done
exit $fail
