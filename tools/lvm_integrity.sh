#!/bin/bash
# The dm-integrity case of fixtures/lvm_cow, on a Linux runner. Reuses the helpers of
# make_lvm_cow_fixtures.sh and runs only its last block.
set -ex
cd "$(dirname "$0")/.."
python3 - <<'PY'
s = open("tools/make_lvm_cow_fixtures.sh").read()
a = s.index("# old-style snapshot"); b = s.index("# dm-integrity under raid1")
open("/tmp/int_only.sh", "w").write(s[:a] + s[b:])
PY
HERE="$PWD/tools" OUT="$PWD/out" bash /tmp/int_only.sh
cat out/EXPECT
