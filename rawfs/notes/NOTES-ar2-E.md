# NOTES ar2-E (APFS + ZFS gaps), tree /home/claude/ar/r2-e

## Progress log
- APFS fixture with 2 kernel snapshots: tools/make_test_images_apfs_snap.sh -> fixtures/apfs-snap.img (+ .live/.s1/.s2.tsv), apfsck -w = 0.
  Engine reads live + both snapshots == kernel manifests (test apfs_snap::apfs_reads_kernel_snapshots).
- Test helper change (tests only): apfs_judge.rs `engine_manifest_at(fs, root)`.

## APFS (done so far)
1. Snapshots, write the live volume: DONE. Volume omap records with xid <= om_most_recent_snap (omap_phys +0x40) are
   kept when a node is COWed (block not freed, record not replaced); the live extentref tree gets UPDATE records
   (kind 2, wrapping u32 refcnt delta, owner u64::MAX) for extents a snapshot still holds, and such extents are never freed.
   Files: src/fs_apfs_write.rs (snapshot_refusal, latest_snapshot_xid, kept logic in commit), src/fs_apfs_ops.rs
   (split_phys, put_phys_range, add_update, uncovered, drop_extents), src/fs_apfs_volume.rs (snap_extrefs, load_snapshots).
   `.snapshots/*` paths stay read-only (write refused). Fixture: tools/make_test_images_apfs_snap.sh (kernel apfs-snap ioctl,
   3 snapshots, 1500-file folder, reflink clones). Tests: tests/all/apfs_snap.rs (reads, 14 write steps each judged by apfsck -w,
   snapshots compared with kernel manifests, container-fill never reuses snapshot blocks, clones, macOS snapshot.bin with 512 snaps).
2. Multi-volume container: DONE (writing one volume leaves the others). Fixture tools/make_test_images_apfs_multi.sh uses a patched local
   mkapfs (/home/claude/vmtools/mkapfs-2vol.patch). Tests tests/all/apfs_multi.rs.
3. Cloned files: DONE (shared extents / dstream refs, covered by apfs_snap::apfs_writes_cloned_files_beside_snapshots).
4. LZBITMAP read: DONE, src/fs_apfs_zbm.rs (clean-room from the format description, differential test against the reference decoder).
5. Directory stats (MAINTAIN_DIR_STATS inodes): REFUSED, unchanged. Reason: no real image with dir-stats exists (mkapfs, the kernel module and
   all macOS fixtures here have none; apfsck itself says "I'm yet to see a file with stats"), so any writer would be checked only
   against apfsck's reading of the format. The exact refusal text stays in INODE_UNHANDLED handling (fs_apfs_ops.rs).
6. Sealed / fusion: kept refused.

## ZFS: all REFUSED / not done (deadline), tree reverted to the base
Source reverted (src/fs_zfs_write.rs identical to the base); zfs_xattr test and make_test_images_zfs_x.sh removed. Nothing ZFS was proven.
1 xattr=dir write, 2 values >32K, 3 clones/snapshots on write, 4 raidz write, 5 copies>1 / ZPL<5, 6 quota: unchanged, still refused by check_dataset.
Clone analysis (for later): dead-list/unique rules already match dsl_dataset_block_kill for a clone; the open work is removing the clone's
livelist (dsl_dir_remove_livelist: drop DD_FIELD_LIVELIST, free the deadlist object, feature_incr(livelist,-1)) on first write; no fixture was made.
Tests run: apfs_snap 5 (4 earlier + clones; macOS 512-snapshot test passed once at 333 s), apfs_multi 3, zbm lib 4, all passed.
Files changed: src/fs_apfs_write.rs, fs_apfs_ops.rs, fs_apfs_volume.rs, fs_apfs.rs, fs_apfs_compress.rs, fs_apfs_zbm.rs (new), tests/all/{apfs_snap,apfs_multi,apfs_judge,main}.rs, tests/data/zbm_*, tools/make_test_images_apfs_{snap,multi}.sh.
