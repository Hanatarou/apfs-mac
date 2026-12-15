# NOTES-ar-B (agent B, version "ar")

Work tree: /home/claude/ar/w-b/RawFSManager. Written progressively; the
"Status" lines say what was verified by a command and what is still open.

## 1. rename_over (atomic replace) in all 8 engines

Strict `rename` now refuses an existing destination with
"'<name>' already exists" in every engine. `rename_over` replaces it in one
atomic step:

| Format | Atomic by | Files |
|---|---|---|
| ext4 | journal transaction | fs_ext4_meta.rs, fs_ext4_write.rs |
| btrfs | one Txn | fs_btrfs_meta.rs, fs_btrfs_write.rs |
| XFS | log transaction | fs_xfs_write.rs, fs_xfs.rs |
| F2FS | checkpoint | fs_f2fs_ops.rs, fs_f2fs.rs |
| HFS+/HFSX | journal txn | fs_hfsplus_write.rs, fs_hfsplus.rs |
| UFS | ordered writes (a cut can leave both names; fsck_ffs -p fixes it) | fs_ufs_write.rs, fs_ufs.rs |
| APFS | checkpoint, block zero last | fs_apfs_ops.rs, fs_apfs.rs |
| ZFS | txg | fs_zfs_write.rs, fs_zfs.rs |

Tests: tests/all/rename_suite.rs (shared suite), rename_engines.rs,
rename_ext4_btrfs.rs. Kernel judge: tools/judge_rename.sh (run through vmq.sh
on a folder of NAME.img + NAME.manifest).
Existing tests that relied on `rename` replacing now call `rename_over`:
xfs_roundtrip, xfs_power, xfs_stress, f2fs_roundtrip, f2fs_robust,
apfs_roundtrip, zfs_write.

Caveat: UFS is not atomic against a power cut (both names may exist after the
cut). Documented, and fsck_ffs -p repairs it.

## 2. Replace policy in app.rs

New module src/app_conflict.rs (9 unit tests): `ConflictAnswer`
(Replace / KeepBoth / Skip / Cancel), `Reply { answer, remember }`
("do the same for the next conflicts"), `Conflict`, trait `ConflictResolver`
(GUI implements it; runs on the worker thread), `Headless` (scripted answers),
`Policy`, `move_entry` generic over `MoveVolume`. With no resolver an existing
destination is refused ("'x' already exists in /folder").
Hunks in src/app.rs: module include, `Task.policy`, `set_resolver`, `note_or`,
`move_one`, the `TaskOp::Rename` branch, `move_many`. Tests:
tests/all/conflict_policy.rs (fake engine plus real ext4 and btrfs images).
No window code.

### Dialog strings (pt / en)

| Item | pt | en |
|---|---|---|
| Title | Item já existe | Item already exists |
| Message | '%s' já existe em %s. O que deseja fazer? | '%s' already exists in %s. What do you want to do? |
| Replace | Substituir | Replace |
| Keep both | Manter os dois | Keep both |
| Skip | Ignorar | Skip |
| Cancel | Cancelar | Cancel |
| Checkbox | Fazer o mesmo para os próximos conflitos | Do the same for the next conflicts |
| Refusal (strict) | '%s' já existe | '%s' already exists |
| Refusal (no resolver) | '%s' já existe em %s | '%s' already exists in %s |
| Refusal (folder over file / file over folder) | Não é possível substituir uma pasta por um arquivo (ou o contrário) | Cannot replace a folder with a file (or the reverse) |

The checkbox is shown only when `Conflict.more` is true.

## 3. App gaps

(a) ZFS pools with several disks: `fs_zfs::identify` (pool_guid, siblings,
top_count) plus `open_members`; app.rs `member_candidates`, `zfs_members`,
`open_zfs_devices`, `open_zfs_pool`, `open_engine`, `open_reader`. Candidates
come from `list_disks` and same-folder, same-extension images.
Test: tests/all/app_pools.rs.

(b) UFS in a BSD disklabel: new src/disk_bsd.rs; hooks in src/disk_gpt.rs
(whole disk, MBR slice 0xA5/A6/A9, GPT "FreeBSD disklabel"). A slice that
holds a label is shown as a container (no fs_guess), so partition "a" at the
slice start is not listed twice. Fixtures made on FreeBSD:
fixtures/ufs/ufs-bsdlabel-whole.img.gz and ufs-mbr-bsdlabel.img.gz (+ manifests).
Tests: tests/all/ufs_bsdlabel.rs (3 passed, includes writes + fsck check).

## 4. Format gaps

- XFS reflink: write evidence in tests/all/xfs_reflink.rs.
- F2FS inode checksum is verified on read (src/fs_f2fs_node.rs `read_inode`),
  except for nodes changed in memory (CRC is set only when written).
  Test: tests/all/f2fs_inode_crc.rs. f2fs_ tests: 26 passed.
- Remaining format gaps: see "Not done" below.

## Shared-file hunks
src/app.rs (section 2 and 3a), src/disk_gpt.rs (BSD hooks), new files
src/app_conflict.rs, src/disk_bsd.rs, tools/judge_rename.sh. Not touched:
src/lib.rs, src/bin/gui/, lang/, encryption.

## Evidence (commands run, final tree)
`RAWFS_SKIP_RESOURCES=1 CARGO_BUILD_JOBS=1 cargo test --test all <filter>`:
xfs_ 33 passed; f2fs 26 passed; hfsplus 27 passed (3 ignored, pre-existing);
ufs_ 45 passed (includes ufs_bsdlabel 3); apfs_stress 3 passed (whole apfs
module: 25 passed before the stress test was switched to rename_over, then the
stress test alone 3 passed); zfs_stress 1 passed (zfs filter: 27 passed + the
stress test re-run alone); ext4_meta 3; btrfs_meta 2; delete_many 2; drag 1;
rename 10; conflict 2; app_pools 4. The two big filters (apfs_, zfs) were not
re-run whole after the test edits; only the failing tests were re-run.
Kernel judge (vmq.sh tools/judge_rename.sh on engine-written images):
apfs, ext4-journaled, ext4-no-journal, f2fs, hfsplus, hfsx, ufs, xfs: kernel
mount OK, all entries match. ZFS: the VM kernel has no ZFS; judged on the host
with `zdb -e -bcc` (completes, no errors) and `zdb -dddd` listing the names.
`cargo fmt --check` clean (after `cargo fmt`). `cargo clippy --all-targets`:
no errors, warnings only (about 37 in lib, mostly old ext4/btrfs code; mine:
app.rs 2, disk_gpt.rs 2, a few in new tests). `cargo check --all-targets
--target x86_64-pc-windows-gnu` (with RAWFS_SKIP_RESOURCES=1): Finished.
FreeBSD fixtures: ufs-bsdlabel-whole and ufs-mbr-bsdlabel were made and
fsck_ffs -n clean on FreeBSD (log in /tmp/bsdlabel-job3/out/log.txt).

## Not done / refused (kept refused, nothing new written for these)
- Task 4 format gaps beyond the XFS reflink write evidence and the F2FS inode
  checksum check: kept refused as in the per-format NOTES (XFS dirty logs,
  F2FS multi-device and non-4K blocks, HFS+ without journal, UFS gjournal /
  SU+J / big-endian writes, APFS snapshots / encrypted / sealed, ZFS raidz
  writes / snapshots / encryption). Reason: each needs its own full
  fsck-judged write path; there was no time left after tasks 1-3 and the
  regression fixes, and none was made solid.
- Not run: the FreeBSD UFS judge (`judge_ufs.sh`) on engine-written
  rename_over cut images; the Linux UFS check is mount-only (ro).
- Real disk, real Mac and real Windows tests are Bruno's (pending list).
