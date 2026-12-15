# NOTES-ar2-D (agent D, round 2 of version ar): HFS+ and UFS gaps

Tree: /home/claude/ar/r2-d. Progress is appended as items finish.

## Shared-file hunks
- tests/all/main.rs: `mod hfsplus_compressed_write;` (one line).
- No change in src/fs_engine.rs, app.rs, lang/, README, other engines.

## UFS 1: rename_over atomicity (src/fs_ufs_write.rs)
- New `replace_same_chunk` + a branch at the top of the non-directory path of `rename_in`:
  when source and destination names live in the same 512-byte directory chunk (same folder), the destination
  record is retargeted and the source record removed in ONE chunk write. A cut leaves the old destination
  (and the source name) or the new one; the old destination inode is freed after (a cut only leaks it).
  The link count of the moved file does not change (one name replaces the other).
- Different chunks or folders: unchanged order (count+1, retarget destination, remove source name, count-1,
  drop old destination). Residual: after a cut between the two directory writes the file has two names with a
  matching link count (a plain hard link pair), never neither; fsck_ffs -p adjusts silently when the count lags.
  UFS has no second atomic write that could span two chunks.
- Tests: tests/all/ufs_power_cut.rs `rename-over` (strict: exactly old or new) and `rename-over-across`.
- FreeBSD judge on the cut images (`fsck_ffs -p` then `-n`, mount, read): e1tiny (UFS1, no soft updates) rename-over 10 and
  rename-over-across 14 states: all pass. e2tiny (UFS2 SU) rename-over 10 + rename-over-across 14: all pass (batch 2, pass=24).
  Host model fsck + cut-everywhere: `ufs_power_cut_*` (3 tests) pass, rename-over strict (old or new, never both).

## UFS 2: UFS1 without soft updates
Already writable (fixtures e1, e1tiny, u1, u1b4k, e1b4k). The earlier judge left 6 failing power-cut states
(mkdir 006/007, rmtree 007/008/175/176). Reproduced in the FreeBSD VM with verbose output: they are NOT about lost+found
(a /lost+found made the same states fail): after the cut a directory inode is live but unnamed (new dir before its
name, deleted dir after its name is gone). fsck_ffs -p reconnects it (UNREF DIR ... RECONNECTED) and then either
stops ("LINK COUNT INCREASING / UNEXPECTED INCONSISTENCY", rc 8: parent count too LOW) or exits 0 leaving the parent
count one too high (a second run fixes it).
Change: `make_dir_in` now raises the parent's link count BEFORE the new directory inode is written (after all allocation
that can fail), so the "too low" window is gone; the rc 8 state cannot happen any more.
Residual on non-soft-updates volumes (the FreeBSD kernel has the same window): a cut inside mkdir/rmdir can leave an
unnamed directory (new folder before its name; deleted empty folder after its name is gone). `fsck_ffs -p` reconnects it
into lost+found (UNREF DIR ... RECONNECTED), exits 0 and marks the volume clean, but the parent's link count stays one too
high (it is not lowered after the reconnect, and a second -p skips the clean volume); `fsck_ffs -f` or `-y` lowers it. Nothing
dangles, no data is lost, and the kernel mounts it. After the V2 order only these remain (judge, batch 1/3): mkdir 007,
rmtree 007/008/175/176 (UFS1 e1tiny). The state with the count too LOW (rc 8, "LINK COUNT INCREASING") is gone.
On soft-updates volumes the same states are cleared silently.

## UFS 3: SU+J
src/fs_ufs.rs `why_refused`: the FS_SUJ refusal is removed. A clean SU+J volume is written like a soft-updates one;
the journal file (.sujournal, immutable) is never touched; a volume that is not clean stays refused (`Dirty`),
whatever its journal holds (no journal replay is attempted: `fsck_ffs -p` in FreeBSD does it).
Why the unjournaled writes are safe: the engine sets fs_mtime at its first write; FreeBSD's fsck compares the
journal's timestamp with fs_mtime ("Journal timestamp does not match fs mount time"), so after any cut it ignores the
journal ("Skipping journal, falling through to full fsck") and does the normal soft-updates check, which cleans the leaks
silently (`SUMMARY INFORMATION BAD (SALVAGED)`, `BLK(S) MISSING IN BIT MAPS (SALVAGED)`).
Evidence: FreeBSD VM, 145 e2j (SU+J) power-cut images (create, delete, overwrite, rename-over, rename-across, mkdir, move-dir,
links, xattr, sampled grow-dir/rmtree): `fsck_ffs -p` exit 0 and `-n` clean on all (the script flagged them only because
of the two extra journal lines of fsck's output; no error line in any).
Tests: ufs_safety `ufs_su_journal_rules`, ufs_roundtrip `ufs_write_ufs2_su_journal`, ufs_power_cut `ufs_power_cut_ufs2_su_journal`.

## UFS 4: big-endian write: refused
FreeBSD 15.1 VM, makefs images mk1be/mk2be: `fsck_ffs -n` "UFS superblock failed due to endian mismatch between machine
and filesystem", `mount` "Illegal byte sequence" (the little-endian twin mk2le: fsck rc 0, mount rc 0). The only native
reader is the Linux ufs module (read-only), so no official judge can check a big-endian write. Stays refused.
## UFS 5: gjournal: refused (unchanged, ufs_refuses_gjournal).

## HFS+ 1: no journal: refused, measured
tests/all/hfsplus_nojournal_cut.rs: every power-cut state of four journaled operations, with the journal thrown away
(journaled bit cleared) so the in-place state is judged by `fsck.hfsplus -f -n` as an unjournaled volume would be:
300 of 373 states fail (create in a full node 41/57, rename 55/71, delete tree 193/206, overwrite 11/39). Failures include
"Invalid B-tree header / Invalid map node" (real structural damage, not only counts). Message of the refusal updated.
## HFS+ 2: directory hard links
New src/fs_hfsplus_dirlink.rs (child module of fs_hfsplus_write.rs): layout of hfs_link.c / dirhardlink.c (inode folder
`dir_<id>` in `.HFS+ Private Directory Data\r`, link records `fdrp`/`MACS`, chain in owner/group, first link in the inline
attribute com.apple.system.hfs.firstlink, has-child-link on ancestors). Reading was already there; now:
delete of one name (never descends into a folder that has other names; the last name deletes content), rename of a name
(moves only that record, counts as a folder, marks the new ancestors, refuses to move into the folder itself), writes inside
a linked folder through any name. Creation exists only as `HfsPlus::link_directory` (inherent, not in the Engine trait) to
build volumes; no macOS-made fixture exists, so the evidence is `fsck.hfsplus` 540.1 (Apple's fsck_hfs code) accepting every
state plus cut-everywhere. Tests: hfsplus_dirlinks (2), hfsplus_power_cut `hfsplus_dir_links_interrupted_anywhere`.
Shared hunks: src/fs_hfsplus.rs `attributes` hides the first-link attribute; src/fs_hfsplus_write.rs (place, check_remove,
w_delete, delete_*, rename_in, attribute_in, `descends`).
## HFS+ 3: compressed (decmpfs) files
write_from over a compressed file already replaced it by plain data (decmpfs attribute, resource fork and flag removed in
the same transaction); now covered: hfsplus_compressed_write (rewrite 6 kinds, empty rewrite, chmod/chown/xattr/rename/link/
protection keep compression, decmpfs and ResourceFork attribute edits on a compressed file refused, rename_over and delete
free the forks; fsck.hfsplus after each group) and cut-everywhere on rewrite / replace / delete of compressed files
(63 / 62 / 62 cut points).
## HFS+ 4: external journal: refused with an explicit message, test hfsplus_refuses_external_journal.

## Evidence summary (commands run in /home/claude/ar/r2-d)
- `RAWFS_SKIP_RESOURCES=1 CARGO_BUILD_JOBS=1 cargo test --test all ufs`: 47 passed (46 + ufs_read_info_and_features fixed to the new SU+J rule), 0 failed.
- `... cargo test --test all hfsplus`: 34 passed, 0 failed, 3 ignored (pre-existing: judge_make, judge_check, fixture_finish);
  new in it: hfsplus_compressed_writes, hfsplus_compressed_changes_interrupted_anywhere, hfsplus_dir_links_make_read_delete,
  hfsplus_dir_link_refusals, hfsplus_dir_links_interrupted_anywhere, hfsplus_refuses_external_journal,
  hfsplus_without_journal_in_place_states_are_damaged.
- FreeBSD 15.1 VM (fbsd_job.sh), batch 2: e2tiny rename-over 24 pass; SU+J cut images 145 clean (only fsck's own journal lines differ);
  non-SU repro and big-endian refusal measured. Batch 3 (V2 mkdir order): pass=62 of 66; fails: cut-e1tiny-mkdir-007,
  cut-e1tiny-rmtree-007/008 (the stale parent count residual above) and rt-u2j (only because the script's filter does not know
  the line "USE JOURNAL? no" that fsck_ffs -n prints on a SU+J volume; the fsck result itself is clean: 2294 files,
  kernel mounted, copied, deleted, unmounted; the engine reads the kernel-written image: ufs_judge_results ok, 2309 objects).
- Not run: Linux kernel judge of the rewritten decmpfs image (see final report).
- cargo fmt --check clean; cargo clippy --all-targets: no warning in any file touched here (baseline warnings are old code);
  cargo check --all-targets --target x86_64-pc-windows-gnu: Finished (one dead-code warning in the bin, not mine).
