# UFS engine notes (format `ufs`)

Files: `src/fs_ufs.rs` (+ `fs_ufs_super.rs`, `_inode.rs`, `_dir.rs`, `_alloc.rs`, `_write.rs`),
tests `tests/all/ufs_*.rs`, tools `tools/make_test_images_ufs.sh`, `tools/judge_ufs.sh`.

## Reads
UFS1 and UFS2, little-endian (big-endian is read-only). Superblock searched at 64K, 8K, 0, 256K
(a UFS1 with bsize 64K at 64K is a backup and is skipped). All block/fragment sizes, direct,
single/double/triple indirect, fragment tails, fast and slow symlinks, hard links, sparse files,
directories of any size, old 4.2BSD directory format, UFS2 extattr area (user/system namespaces),
owner/mode, flags (UF/SF_IMMUTABLE and APPEND -> protection marks). FreeBSD, NetBSD, OpenBSD
and 4.4BSD layouts. `Entry.inode` is the 32-bit inode number. Path lookup does not follow symlinks.

## Writes
Ordered, soft-updates style: allocate in the cg and flush, initialise data/pointer/dir blocks and
the inode, then make it visible with one atomic write (a 512-byte directory chunk or one inode),
then unlink and free. Link counts rise before a name appears and fall after it disappears.
`fs_clean=0` is written before the first metadata write; `finish()` writes the cs array and then the
superblock with clean=1, cstotal, time and check hash. Cg bitmaps, frsum, cluster map/sum, cs totals,
dirpref, UFS2 lazy inode init (`initediblk`), crc32c hashes (superblock, cg, inode) are maintained.
Worst case after a power cut: leaked blocks/inodes that `fsck_ffs -p` clears.
Caveat: on a volume without soft updates, a cut between "inode written" and "dirent written" for a new
file leaves an orphan inode that `fsck -p` reconnects to lost+found (not fatal).
After an error following the first write the volume stays dirty and further writes are refused.

Semantics: `write_from` over an existing file rewrites the same inode atomically (keeps inode number,
hard links, extattrs) then frees old blocks. **Rename replaces an existing non-directory target
(POSIX)**; the ext4/btrfs engines refuse. Recursive delete is bottom-up, atomic per entry, not per tree.
Missing attribute removal returns NotFound. `ownership` returns `mode & 0o7777`.
Minfree reserve is respected; space is checked before any change.

## Refused (volume opens read-only, image untouched)
Big-endian; UFS2 NetBSD `ufs2ea` magic; old UFS1 4.2/4.4 layouts and `old_fields`; no FS_FLAGS_UPDATED
(pre-FreeBSD 5); SU+J (`FS_SUJ`) and gjournal; NFS4ACLS bit (0x100, ambiguous with NetBSD WAPBL);
unknown flag bits; unsupported/stale check-hash bits; snapshots; sujfree; not clean / FS_UNCLEAN /
NEEDSFSCK; wrong hashes; cg counts or summaries disagreeing with bitmaps (detected before any write);
read-only source (probed by rewriting the superblock's own bytes).

## Finding a BSD partition inside an MBR slice (for the app)
The app only scans GPT/MBR; the engine takes a byte offset. A BSD slice is MBR type 0xA5 (FreeBSD),
0xA6 (OpenBSD), 0xA9 (NetBSD). Its disklabel is at sector 1 of the slice: magic `0x82564557` (LE u32)
at byte 0 and again at byte 132 (for 512-byte sectors; label is at offset 512 of the slice); u16
partition count at 138; entries of 16 bytes from byte 148: size u32, offset u32 (sectors, absolute
on the disk for FreeBSD/NetBSD, absolute too in OpenBSD), fsize u32, fstype u8 (7 = 4.2BSD, i.e. UFS),
frag u8, cpg u16. Offset to pass to the engine = offset_sectors * 512 (use the slice start + offset
only if the label offsets are slice-relative; FreeBSD labels are absolute from disk start in practice,
check `offset >= slice_start`). Skip partition c (whole slice, fstype unused/0). A GPT `freebsd-ufs`
partition needs no label. `disk_probe.rs` currently checks the superblock magic only at 65536 and 8192
(either byte order); UFS can also sit at offset 0 (old) or 262144 (rare).

## Shared-file needs
None known: no lang keys, Cargo, README or app.rs changes required beyond registering the engine and
the disklabel scan above, which are the integrator's decision.

## Tests
`RAWFS_SKIP_RESOURCES=1 CARGO_BUILD_JOBS=1 cargo test --test all ufs` : read (byte-for-byte vs
manifests of FreeBSD fixtures), round trip with an independent fsck-pass1-5 model (`ufs_util::check`),
power cut (`cut_everywhere`), safety refusals, stress and fuzz, and `ufs_judge_results`.
Fixtures: `tools/make_test_images_ufs.sh` (FreeBSD VM `newfs`).
Status of judge runs: see the "Judge results" section below.

## Judge results (run of `tools/judge_ufs.sh`, 2026-12-08)
Fixtures: made by FreeBSD 15.1 `newfs` in the VM (UFS1/UFS2, with/without -U, -j, gjournal, 4K/32K/64K
blocks, one fragment per block, snapshot, dirty) plus FreeBSD `makefs` (le/be, v1/v2); the baseline
`fsck_ffs -n` of every populated fixture is clean (`fixtures/ufs/*.fsck`). Note: FreeBSD's crc32c has
no final inversion (verified against newfs images).
- Host: `cargo test --test all ufs` : 41 passed, 0 failed (read, round trip, power cut, safety,
  stress, fuzz, judge comparison).
- FreeBSD VM, 884 engine-written images (round trips, stress, full volume, every power-cut state):
  878 pass, 6 fail. Pass means `fsck_ffs -n` clean (cut images: `fsck_ffs -p` exit 0 and then `-n`
  clean), mount, read all files; non-cut images also took kernel writes (mkdir, copy, rm -rf), unmount
  and a clean `fsck_ffs -n` again (17 kernel-written images are read back by the engine).
- The 6 failures are all power-cut states on the non-soft-updates UFS1 volume `e1tiny` (no
  lost+found): `mkdir` cuts 006/007 and `rmtree` cuts 007/008/175/176. In each, a directory inode is
  live but unnamed (new directory before its name, or deleted directory after its name is gone). On a
  non-SU volume fsck reconnects it, has to create lost+found, and `fsck_ffs -p` then stops with
  "LINK COUNT INCREASING / UNEXPECTED INCONSISTENCY" (or leaves root's count off by one); a plain
  `fsck_ffs -y` repairs it. No pointer or data is dangling and the FreeBSD kernel has the same window in
  its own non-SU mkdir/rmdir. The same states on soft-updates volumes (e2tiny) are cleared silently.
  I did not find a write order that removes the window (live inode with nlink>0 and no name).
- Linux 6.8 ufs module (read only): mounted and hashed 10 round-trip images, 9996 files, all equal to
  the engine (UFS1 `44bsd`, UFS2 4K and default). Linux refused the 64K-block image (rt-e2b64k,
  "wrong fs type"), and the VM hit its time limit before rt-u2b64k, rt-u2f1, rt-u2su were hashed.
- `ufs_judge_results`: engine agrees with FreeBSD's manifest of 18840 objects, with Linux on 9996
  files, and reads 17 kernel-written images.
Not covered: gjournal/SU+J write (refused), big-endian write (refused), NetBSD/OpenBSD volumes were
read-tested only on host `makefs` images (NetBSD makefs) not native systems.
