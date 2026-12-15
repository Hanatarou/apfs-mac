# Second judge VM: Linux 6.19 (Ubuntu mainline)

The first VM (`/home/claude/vm`, Ubuntu 6.8) predates XFS metadir/realtime
groups and has no CONFIG_XFS_RT in the host kernel. This one boots a mainline
6.19 kernel (CONFIG_XFS_RT=y, f2fs/btrfs/xfs as modules) with the same
mechanism: the host root is shared over 9p and a tiny initrd chroots into it.

Set-up (all outside the zip; nothing here is shipped):

1. Download `linux-image-unsigned-6.19.14-061914-generic_*.deb` and
   `linux-modules-6.19.14-061914-generic_*.deb` from
   https://kernel.ubuntu.com/mainline/v6.19.14/amd64/ and `dpkg-deb -x` both
   into `/home/claude/vm2/x`.
2. Copy `/home/claude/vm/ir` to `/home/claude/vm2/ir`, replace `ir/mods/*` with
   the decompressed `netfs`, `9pnet`, `9pnet_virtio`, `9p` modules of the new
   kernel (`zstd -d`), and rebuild `initrd.gz` (`find . | cpio -o -H newc | gzip`).
3. Copy the scripts of this folder to `/home/claude/vm2/` and run
   `vmserve.sh`; jobs go through `vmq.sh SCRIPT` (same protocol as the first VM).

Notes: the guest sees the host's `/var/tmp` (9p); put loop images on a tmpfs
inside the guest. xfsprogs >= 6.14 (built from git.kernel.org, tests only) is
needed for realtime groups. The kernel prints a harmless "Bad page state" oops
once while XFS clears stale log blocks on the first mount.
