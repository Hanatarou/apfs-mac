# ZFS quota, reservation, clones and ACL (P50 / P6) and the ACL mode rule

## ZFS space accounting
- `Tx::dir_diduse` now follows `dsl_dir_diduse_space`: an ancestor's total takes the change of `max(used, reserved)` of each child; its CHILD class takes the child's used space and its CHILD_RSRV class the unused part of the reservation.
- `refreservation`: the dataset's change in unique space is passed through `parent_delta` (the reservation covers the first part) and moved from REFRSRV to HEAD (`dsl_dir_diduse_transfer_space`).
- Clone: blocks born before the origin snapshot are not moved HEAD→SNAP in the clone's directory (kernel: `ds_snap_xfer_delta`, only for births after `dd_origin_txg`).
- `ZfsFs::accounting_problems()` checks these rules on any pool; it passes on the kernel-made pool, and fails with the old accounting (negative controls run).
- Quotas (`quota`, `refquota`) are written (accounting is the same); a write that would pass the quota is refused (fs_zfs_quota.rs).
- A clone with a live list (`com.delphix:livelist`) is still refused: its allocations and frees would have to be logged there. Clones of a pool with `feature@livelist=disabled` are written.

## POSIX ACL and the mode
`system.posix_acl_access` set through the engines now changes the permission bits like `posix_acl_update_mode` (owner, mask or group, other), and an ACL with no named entries and no mask is not stored (an old one is removed). Done in ZFS, ext4, F2FS, btrfs and XFS (`fs_acl::access_step`). Until now the mode was left as it was.
