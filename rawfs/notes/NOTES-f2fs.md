# F2FS engine notes

Files: `src/fs_f2fs.rs` (open, read path, Engine glue) and the submodules
`fs_f2fs_layout.rs` (superblock, checkpoint, checksums), `fs_f2fs_node.rs`
(NAT, nodes, inodes, xattrs), `fs_f2fs_dir.rs` (dentry hash and blocks),
`fs_f2fs_compress.rs` (LZO, LZO-RLE, LZ4, ZSTD), `fs_f2fs_write.rs`
(segments, SIT, checkpoint commit), `fs_f2fs_ops.rs` (the changes).
Tests: `tests/all/f2fs_*.rs`. Tools: `tools/make_test_images_f2fs.sh`,
`tools/judge_f2fs.sh`.

No shared file needs a change: no new dependency (LZO, LZO-RLE and LZ4 are
decoded by local code; `lzokay` is only used by a unit test to produce
input), no new language key
(all messages are plain English strings in errors and `FsInfo.warnings`).
The engine is reached through `fs_f2fs::open(src, base, writable)`; the
app side only has to call it for volumes whose magic is 0xF2F52010 at byte
1024 (that detection is not in this tree's scope).

## Reads

* Superblock (copy 0, else copy 1; crc when `sb_checksum`), both checkpoint
  packs (newest valid; crc; `cp_payload`; large NAT bitmap), NAT (with the
  NAT journal of the checkpoint summary) and SIT journal, the two-copy NAT
  and SIT layout chosen by the bitmaps.
* Direct, indirect and double indirect nodes, holes, `NEW_ADDR`, inline
  data, inline dentries, multi level hashed folders, `extra_attr`,
  `flexible_inline_xattr`, `inode_checksum` (written exactly; not enforced
  when reading), project quota ids, `inode_crtime`,
  `lost_found`, `sb_checksum`, casefold folders (ASCII case folding for
  lookup), xattrs inline and in the xattr node, ACLs as
  `system.posix_acl_*` attributes, symlinks (inline and block), hard links,
  sparse files, orphan lists (carried verbatim).
* Compressed files: LZO, LZO-RLE, LZ4 and ZSTD clusters (any cluster size
  the volume declares). Checked on kernel 6.8 made volumes for the four
  algorithms.
* 4 KiB blocks only. Other block sizes open with `Unsupported` (the host
  mkfs.f2fs 1.16 cannot make them and the kernel 6.8 VM only mounts 4 KiB
  on x86, so there was nothing to verify against).
* Encrypted folders and files: every access to names or content gives
  `Unsupported`; the rest of the volume stays readable.
* Multi device volumes: `Unsupported`.

## Writes

Everything goes out of place and becomes visible with one checkpoint:

1. data, node, NAT, SIT and SSA blocks are written to free blocks of
   segments that the old checkpoint does not use (the logs keep to the
   free positions of the segments they write in, LFS first, SSR into holes
   of same type segments when free segments run low);
2. the other checkpoint pack is written with `version + 1`: all of it but
   its last block, a flush, then the last block (the commit point) and a
   flush. A cut before the last block leaves the old pack as the newest
   valid one, and the kernel and fsck.f2fs skip the unfinished pack.

What the checkpoint keeps exact: valid block/node/inode counts, per
segment valid counts and bitmaps (SIT), the summaries (compact summaries
are rewritten as normal ones, SSA of segments left behind), NAT/SIT
journals folded into their blocks (the other copy is written and the bitmap
bit flips), `next_free_nid`, free segment count, the current segment
positions, cp version, `cp_pack_total_block_count`, the crc, orphan blocks
(carried over unchanged), `UMOUNT` set, `NAT_BITS`/`COMPACT_SUM`/`TRIMMED`/
`FASTBOOT` cleared (nat_bits are dropped; the kernel builds them again).
Node footers get `cp_ver = version + 1` and never the fsync mark. Inodes
get the checksum when `inode_checksum` is on.

Operations: `write_from` (streaming, bounded memory, new or replacing the
content of an existing file in place, inline data for small files, blocks
that are all zeros stay holes), `make_dir`, `delete` (recursive: one
checkpoint per entry, so a cut leaves any prefix of the work done),
`rename` (moves between folders; replaces an existing file or empty folder
like POSIX rename, which differs from the ext4/btrfs engines of this
project that refuse an existing target), `hard_link`, `symlink`,
`set_permissions`, `set_owner`, `ownership`, `protection`/
`set_protection` (immutable and append only flags), `attributes`/
`set_attribute` (`user.`, `trusted.`, `security.` and the ACL names;
inline xattr area first, then the xattr node).

Free space: before writing anything a change counts blocks the logs, the
free segments above the reserve and (when needed) SSR holes can give; if
it does not surely fit it is refused before the first write, so a refusal
leaves the image byte-identical. The writer does no garbage collection: a
heavily fragmented, nearly full volume can refuse a write that the kernel
(which cleans) would accept.

## Refused

Open succeeds read only, `writable() == false`, and writes give
`WriteRefused` (or `Dirty` where noted):

* Source that cannot be written (probed with an empty write), `writable`
  not asked for.
* Checkpoint without `UMOUNT` when a node written by fsync after the
  checkpoint is found in the warm node chain (roll-forward recovery would
  be needed): `Dirty`. A plain no-UMOUNT checkpoint without such nodes is
  accepted (the compact summaries are read).
* Checkpoint flags `CP_ERROR`, `CP_FSCK`, `QUOTA_NEED_FSCK`, `RESIZEFS`,
  `DISABLED`: `Dirty`.
* Features the writer does not keep: `blkzoned`, `readonly`, `device_alias`, `packed_ssa`, unknown feature
  bits, block size other than 4096, volumes over 8 TiB, the deprecated
  large NAT layout.
* Inside a writable volume: encrypted files and folders, compressed files
  (rewriting them, or adding to a folder flagged to compress new files),
  fs-verity files, immutable and append only targets, non-ASCII names in
  casefolded folders, special files (fifo, device).

## Evidence

Counts are from `RAWFS_SKIP_RESOURCES=1 cargo test --test all f2fs` and
`cargo test --lib f2fs`.

* `f2fs_read`: sload.f2fs volumes on three feature sets, byte for byte.
  The host sload.f2fs 1.16 cannot compress (it prints "compression
  algorithm is not supported" and exits 0), so
  `f2fs_reads_compressed_sload_volumes` skips every algorithm; compressed
  reading is covered by the kernel fixtures instead. sload on a
  `flexible_inline_xattr` volume writes `inline_xattr_size 0` and fsck.f2fs
  then cuts 50 addresses out of every file, so that feature is covered by
  the kernel fixtures and by the writer.
* `f2fs_kernel` (needs fixtures from `tools/make_test_images_f2fs.sh`):
  kernel made volumes with and without optional features (xattrs inline
  and in a node, ACL, hard link, owner, immutable/append, sparse, 1500
  entry folder, 255 byte name, unicode, long symlink), all four compression
  algorithms (`i_compr_blocks != 0` checked with dump.f2fs), casefold,
  orphan. Each is read back byte for byte, then changed and checked.
  The fscrypt fixture could not be made (f2fscrypt could not set a policy
  in the VM), so `f2fs_encrypted_inodes_are_refused` marks inodes encrypted
  by patching `i_advise` instead. The fsync-pending fixture was made, and
  `f2fs_refuses_unclean_kernel_volumes` uses it.
* `f2fs_roundtrip`: sizes 0 .. double indirect, overwrite, deep tree,
  700 entry folder with 240 char names, deletes, rename/move/replace/folder
  move, links, long symlink, chmod/chown, inline and node xattrs,
  immutable, rm -r; fsck.f2fs and a read back after each step, on three
  feature sets; a churn test that fills a volume until it refuses, frees
  it and writes again.
* `f2fs_power_cut`: the `cut_everywhere` pattern (a source that fails
  after N writes, for every N) on overwrite, mkdir, rename, symlink,
  delete, xattr, recursive delete and an overwrite on a volume that has to
  reuse holes (SSR); after each cut fsck.f2fs is clean, the tree is the old
  or the new one, and the volume takes another write.
* `f2fs_safety`: read only source, read only mode, unknown feature, quota,
  error/fsck checkpoint flags, fsync pending (kernel fixture), full volume,
  immutable/append only; every refusal leaves the image byte-identical.
* `f2fs_robust`: 400 random operations on two feature sets with fsck every
  25; 1500 damaged images (bit flips in metadata and node blocks), never a
  panic or a hang (60 s per case), with writes tried on a third of them.

## Judge

See the end of this file.

## Judge

`tools/judge_f2fs.sh` (Linux 6.8.0-155 VM, f2fs module; host fsck.f2fs 1.16.0). The engine writes the tree on rich, plain and compression-enabled volumes plus a churned volume, and an overwrite cut after every write (12 images). The kernel mounts each, compares the tree, xattrs, owner, mode, hard link and immutable flag, writes (copy of the tree, rm -r, mv, a new file), unmounts, and fsck.f2fs is run before and after. Then the engine reads the kernel's writes back. Result: 0 failures. Cut images: cut-0..10 mount with the old /big, cut-11 (the whole write) with the new one; fsck clean before and after a further kernel write on all.

```
kernel 6.8.0-155-generic
ok: fsck.f2fs judge-rich (engine-written)
ok: judge-rich mounted
ok: judge-rich: every file of the tree reads back from the kernel
ok: judge-rich: xattrs, owner, mode, hard link and immutable flag as written
ok: fsck.f2fs judge-rich (after kernel writes)
ok: fsck.f2fs judge-plain (engine-written)
ok: judge-plain mounted
ok: judge-plain: every file of the tree reads back from the kernel
ok: judge-plain: xattrs, owner, mode, hard link and immutable flag as written
ok: fsck.f2fs judge-plain (after kernel writes)
ok: fsck.f2fs judge-comp (engine-written)
ok: judge-comp mounted
ok: judge-comp: every file of the tree reads back from the kernel
ok: judge-comp: xattrs, owner, mode, hard link and immutable flag as written
ok: fsck.f2fs judge-comp (after kernel writes)
ok: fsck.f2fs judge-churn (engine-written)
ok: judge-churn mounted
ok: judge-churn: every file of the tree reads back from the kernel
ok: judge-churn: xattrs, owner, mode, hard link and immutable flag as written
ok: fsck.f2fs judge-churn (after kernel writes)
ok: fsck.f2fs cut-0
ok: fsck.f2fs cut-0 (after a kernel write)
ok: cut-0 mounts, /big is old
ok: fsck.f2fs cut-1
ok: fsck.f2fs cut-1 (after a kernel write)
ok: cut-1 mounts, /big is old
ok: fsck.f2fs cut-10
ok: fsck.f2fs cut-10 (after a kernel write)
ok: cut-10 mounts, /big is old
ok: fsck.f2fs cut-11
ok: fsck.f2fs cut-11 (after a kernel write)
ok: cut-11 mounts, /big is new
ok: fsck.f2fs cut-2
ok: fsck.f2fs cut-2 (after a kernel write)
ok: cut-2 mounts, /big is old
ok: fsck.f2fs cut-3
ok: fsck.f2fs cut-3 (after a kernel write)
ok: cut-3 mounts, /big is old
ok: fsck.f2fs cut-4
ok: fsck.f2fs cut-4 (after a kernel write)
ok: cut-4 mounts, /big is old
ok: fsck.f2fs cut-5
ok: fsck.f2fs cut-5 (after a kernel write)
ok: cut-5 mounts, /big is old
ok: fsck.f2fs cut-6
ok: fsck.f2fs cut-6 (after a kernel write)
ok: cut-6 mounts, /big is old
ok: fsck.f2fs cut-7
ok: fsck.f2fs cut-7 (after a kernel write)
ok: cut-7 mounts, /big is old
ok: fsck.f2fs cut-8
ok: fsck.f2fs cut-8 (after a kernel write)
ok: cut-8 mounts, /big is old
ok: fsck.f2fs cut-9
ok: fsck.f2fs cut-9 (after a kernel write)
ok: cut-9 mounts, /big is old
JUDGE FAILURES: 0
```

The kernel fixtures (`tools/make_test_images_f2fs.sh`) log is in `fixtures/f2fs-fixtures.log`.

## Quota files (`quota_ino`, since be)

* Every inode the change touched is compared with its committed state at
  commit; the difference (1 inode, `(i_blocks - 1) * block size` bytes, per
  owner in user, group and project) is folded into the quota files, which
  are rewritten as pages of the same transaction. The quota inodes
  themselves are not counted. Limits are neither kept up nor enforced, and
  the grace timers follow the usage like the kernel's (test
  `f2fs_quota_soft_limit_timers`).
* Test: `f2fs_quota_usage_follows_the_changes` (creating, chown, hard link,
  replace, rename, xattr, delete). The judge `fsck.f2fs` now also fails on
  "Fixing Quota" and `[ERROR]` lines (before it ignored the quota check).
