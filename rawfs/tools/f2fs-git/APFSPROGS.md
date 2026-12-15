# apfsprogs from git (tests only)
Built from https://github.com/linux-apfs/apfsprogs (mkapfs with `-F tier2 -B blocks`, apfsck with `-F tier2`):
  cd mkapfs && make; cd ../apfsck && make   (in /home/claude/apfsb/src)
Tests use RAWFS_APFSPROGS_NEW (default /home/claude/apfsb/src); they skip when absent
(fail under RAWFS_REQUIRE_TOOLS=1). The Fusion container block count is main + tier 2; the tier 2
device starts at block address 0x4000000000000000 / block size.
