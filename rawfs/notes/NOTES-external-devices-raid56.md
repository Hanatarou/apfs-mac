# Devices apart from the volume, and RAID 5/6 (zip bj)

What the engines now do, how it was checked, and what stays out.

## ext4: journal on another device (P7)
- `Ext4Fs::open_with_journal(src, base, Some((journal_device, offset)), opts)`.
- Journal device = ext superblock (INCOMPAT_JOURNAL_DEV), then the journal superblock at
  block `sb_block + 1` (1 for 4 KiB blocks, 2 for 1 KiB). The log's block numbers are the
  device's own block numbers, so the journal superblock is block `start`, not block 0
  (`Journal::with_sb_at`).
- The volume's `s_journal_uuid` must equal the device's UUID; block sizes must match.
- Replay of a pending log, commit and the "recovering" flags all use the journal device
  (`Ext4Fs::jio`). Without the device a volume that needs recovery is refused.
- Judge: `e2fsck -fn -j JOURNAL FS`; power cut at every write (one shared counter over both
  devices), replayed here and by `e2fsck -E journal_only -j`. Control: with the journal at
  block 0 the cut test failed.

## XFS: log on another device (P21) and realtime device (P20)
- `XfsFs::open_with_log(..)`, `XfsFs::open_with_devices(src, base, log, rt, writable)`.
- The external log starts at byte 0 of the log device; every log read/write goes through
  `Vol::log_raw_read/log_raw_write`; flushes cover all devices (`flush_all`).
- Realtime: file data is read from the rt device (block numbers in the bmbt count blocks from
  its start). Writes (`fs_xfs_rt.rs`): bitmap (1 = free, 32-bit little-endian words), summary
  (rebuilt from the bitmap after every change, so the two cannot disagree) and the
  superblock `frextents`. A realtime file is rewritten (new space taken before the old is
  given back) and freed; blocks are rounded up to whole rt extents. The kernel leaves a written
  part and an unwritten rest in one rt extent; `rt_free` merges such ranges.
- New files in an rtinherit folder are created as ordinary files (valid). Creating a file
  that is itself realtime is not done.
- Without the needed device: external log = read-only; realtime volume = writes refused.
- Judge: `xfs_repair -n -l LOG -r RT DATA`; bitmap against the kernel's summary
  (`XfsFs::rt_problems`); cut at every write. Control: dropping the `frextents` update fails
  `rt_problems`.
- Fixtures: `fixtures/xfs/xfs-images-rt.tar.xz` (kernel; `tools/make_xfs_rt_linux.sh`).

## btrfs: RAID 5/6 writes (P10)
- `write_logical` on a parity chunk: the whole row is read, the written strips patched,
  P (XOR) and Q (g = 2, polynomial 0x11d, Horner) recomputed; touched data strips and parity
  are written. New RAID 5/6 block groups can be created (data stripes = n-1 / n-2).
- Superblock copies at 64 MiB / 256 GiB are written straight to the devices and are never in the
  parity; a row holding one is kept out of allocation (`Chunk::logical_over`). Found by the
  kernel's checksum error on one 4 KiB block of a 300 MiB file.
- Judge: the Linux kernel on the host (mount, `btrfs check`, `scrub` which verifies parity,
  mount `degraded` with one device gone so its data is rebuilt from the engine-written
  parity). `BtrfsFs::raid56_problems` compares parity with data; kernel-written images agree
  except in the superblock-copy bytes. Control: changing the polynomial fails the check on
  kernel-written RAID 6.
- Open: the RAID 5/6 write hole (a cut between data and parity writes) is the same as in
  btrfs itself; a read with a device missing is not rebuilt by this code.

## F2FS: several devices (P15)
- `F2fsFs::open_devices(sources, writable)`: block addresses run on from device to device, so
  the devices put end to end (`fs_f2fs_devs.rs`; lengths from the superblock device list, the
  first one includes segment 0) are one device.
- Judge: `fsck.f2fs -f --dry-run`, run in the images' folder (the superblock holds the names
  given to mkfs).

## Not wired into the application
ext4 journal device, XFS log/rt device and F2FS multi-device are library features
(`open_with_journal`, `open_with_devices`, `open_devices`). btrfs RAID 5/6 works through the
existing multi-device opening.
