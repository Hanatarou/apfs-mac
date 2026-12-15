#!/bin/sh
KV=6.19.14-061914-generic
mkdir -p /lib/modules; [ -e /lib/modules/$KV ] || ln -s /home/claude/vm2/x/usr/lib/modules/$KV /lib/modules/$KV
[ -f /home/claude/vm2/.depmod-done ] || { depmod $KV && touch /home/claude/vm2/.depmod-done; }
for m in loop nls_utf8 xfs btrfs f2fs; do modprobe -S $KV $m 2>&1 | head -2; done
echo "=== GUEST READY ==="
[ -n "$1" ] && { sh "$1"; echo "=== GUEST EXIT $? ==="; }
