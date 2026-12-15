# NOTES-ar2-C (agent C, round 2): XFS and F2FS gaps

Tree: /home/claude/ar/r2-c. All new logic is in new files; hunks in existing files are listed per item.

## XFS (1): dirty log recovery by the kernel's rules (DONE, see evidence below)

New file `src/fs_xfs_recover.rs` (module `recover`, declared in `src/fs_xfs.rs`).
Replays what a Linux kernel puts in a log, in the kernel's order
(`xlog_recover_reorder_trans`): plain buffers + inode chunk creation (ICREATE), then
inode items, intent/done pairs, then inode-unlink buffers (XFS_BLF_INODE_BUF: only
`di_next_unlinked` is replayed, the inode CRC redone), then buffer cancels.
Item types: BUF, INODE (core + data fork ext/data/btree root + attr fork + dev), ICREATE,
EFI/EFD, RUI/RUD, CUI/CUD, BUI/BUD (only when every intent has its done item: their effect
is then already in the logged buffers). Refused (the volume stays dirty and unwritable,
reads still show the raw state): unfinished intents (the kernel would redo them with new
transactions), quota items, ATTRI/XMI items, inode owner changes (extent swap), a log
record that fails its checksum in the middle of the log, a replayed superblock that
changes the geometry or the feature bits (grown volume).

Hunks in existing files:
- `src/fs_xfs.rs`: `mod recover;` and `XfsFs::open`: a dirty log whose replay works no longer
  refuses writes (`refusal` stays None); one that does not keeps `Dirty` with the reason.
  `require_writable` message names the reason.
- `src/fs_xfs_log.rs`: `log_replay` keeps only the record walk (now an error, not a silent
  `break`, when a record before the head fails its checksum); the item handling moved to
  `recover.rs` (`Vol::replay_trans`).
- `src/fs_xfs_trans.rs`: `recover_log` now also refreshes the lazy superblock counters
  (icount, ifree, fdblocks) from the AG headers like the kernel's mount does, writes the
  replay in place, then the unmount record; `op()` calls it before the first write of a
  dirty volume.
- tests: `tests/all/xfs_recover.rs` (new), `xfs_safety.rs` (dirty test now expects
  recovery), `xfs_read.rs` (`xfs_dirty_fixture`), `tests/all/main.rs` (`mod xfs_recover;`).
- tools: `tools/make_dirty_xfs.sh` (VM; kernel-made dirty images + the kernel's own
  recovery manifest as the oracle).

## F2FS item 1: roll-forward of fsync'd data (done, kernel judge pending)
- `src/fs_f2fs_recover.rs` (new, `mod recover` in fs_f2fs_ops.rs): `Op::roll_forward`, following the kernel's recovery.c (fsync set, recover_inode_cache, recover_inode, recover_dentry, recover_data incl. inline data/xattr). Commits with one checkpoint.
- `src/fs_f2fs_write.rs`: `chain_walk`, `Txn::resync_log`, `Txn::hold/release_held` (chain blocks are free in the old SIT; they are held until the checkpoint so the recovery cannot overwrite them; found by the cut test, cut 2), `assess` no longer refuses the chain. `src/fs_f2fs.rs`: `recover_fsync_data()` before the first change. `src/fs_f2fs_ops.rs`: release_held before commit.
- Tests: `f2fs_recover` (view equals kernel recovery, then_more_changes, cut_everywhere, judge_prepare) and `f2fs_safety::f2fs_recovers_unclean_kernel_volumes`. Fixtures: only f2fs-dirty-newfile and f2fs-dirty-overwrite were produced (the VM job died with the environment restart); the other scenarios in tools/make_dirty_f2fs.sh were never run. `tools/judge_f2fs_recover.sh` was NOT run: kernel judge of F2FS recovery is unproven.
- `cargo test --test all f2fs_`: 32 passed, 0 failed.

## XFS item 1 evidence
- 13 kernel-made dirty images. `xfs_recover`: 6 passed (view, in_place, then_write, cut_everywhere, refuses damaged record, judge_prepare). `xfs_judge` of tools/judge_xfs_recover.sh was queued on the VM, no result received: kernel/xfs_repair judge of the recovered images is unproven here.
- Regression: xfs_safety 6, xfs_read 10, xfs_power 3, xfs_roundtrip 7, xfs_stress 4 all passed.
## XFS item 4 (reflink writes): `xfs_reflink` 2 passed, including new `xfs_reflink_cut_everywhere` (3 steps, ~30 cuts each, xfs_repair after each).

## Refused, with reasons
- XFS non-contiguous dir blocks (write): kernel replay CRC semantics of split buffers unverified; reading works.
- XFS V4 write: large audit, low value. XFS quota: not cheap (quota log items 0x123D/E refused in replay).
- F2FS block sizes != 4 KiB: mkfs.f2fs 1.16 has no option and the 6.8 VM mounts only 4 KiB; cannot be judged.
- F2FS quota, casefold beyond ASCII (not started), GC (not exact): refused.

## Checks
cargo fmt --check: ok. cargo check --all-targets --target x86_64-pc-windows-gnu: ok. clippy --all-targets: warnings only, the ones listed first were in app.rs, fs_btrfs_write.rs, fs_ext4_write.rs (not mine; I did not check the rest).
Changed files: src/fs_xfs.rs, fs_xfs_log.rs, fs_xfs_trans.rs, fs_xfs_recover.rs (new), fs_f2fs.rs, fs_f2fs_ops.rs, fs_f2fs_write.rs, fs_f2fs_recover.rs (new); tests/all/{main,xfs_recover,xfs_safety,xfs_read,xfs_reflink,f2fs_recover,f2fs_safety}.rs; tools/{make_dirty_xfs,judge_xfs_recover,make_dirty_f2fs,judge_f2fs_recover}.sh.
