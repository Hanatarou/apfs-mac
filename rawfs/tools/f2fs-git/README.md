# f2fs-tools from git (tests only, never in the zip's binaries)
Built in the VM host from https://git.kernel.org/pub/scm/linux/kernel/git/jaegeuk/f2fs-tools.git (1.17.0):
  ./autogen.sh && ./configure --prefix=/home/claude/f2fsb/inst --without-selinux && make install
The tests use RAWFS_F2FSTOOLS_NEW (default /usr/local/sbin, installed by tools/install_judges.sh f2fs) and skip when absent
(fail under RAWFS_REQUIRE_TOOLS=1). Notes: the device_alias feature is set by mkfs itself with
`-c dev@dev` (the alias name must equal the device name; `-O device_alias` is "Wrong features").
packed_ssa only exists for block sizes above 4 KiB (mkfs turns it off for 4 KiB), and the
Linux 6.19 x86 kernel mounts only 4 KiB blocks, so packed_ssa has no kernel judge here.
