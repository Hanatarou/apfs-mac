# Making and judging APFS images with a real macOS

APFS has no checker for Linux that is as strict as the one Apple ships, and no
public sample images with every feature. These scripts use the macOS runner of
GitHub Actions (a real macOS) for both:

- `make_sample.sh`, `ds_experiment.sh`, `ds_probe2.sh`: make images with ACLs,
  clones, hard links, compression, sparse files and directory statistics, and
  look for the system calls that switch features on. The images in
  `fixtures/apfs-mac/macos-*.bin.gz` come from them.
- `judge.sh`: runs `fsck_apfs -n` of macOS on every `judge/*.bin.gz`. The tests
  keep the images the engine wrote when `RAWFS_JUDGE_OUT=DIR` is set; gzip them
  into `judge/` of a repository with the workflows of `.github/workflows/`,
  start `apfs-judge`, and read `judge.txt` of the artifact: every container must
  say "appears to be OK" and nothing may say "corrupt" or print "warning".
  (`fsck_apfs` exits 0 even when it finds damage, so read the text.)

Last verdict: the images the engine wrote (macOS-made volumes with changes,
folder statistics on and off, three fresh containers) all pass; images with a
count or a size changed by hand fail with "dir-stats object ... does not
match", so the judge does check the statistics.

More scripts (run with `apfs-exp.yml`, input `script`):

- `pu_experiment.sh`, `pu2_experiment.sh`: purgeable marks by `apfs.util -m` and
  what changes them. `fsck_apfs` does not check purgeable records, so the tests
  compare with what macOS did.
- `mc_experiment.sh` to `mc4_experiment.sh`: folders marked with `-m -pdir`, what
  new files get and which operations mark or unmark them. `purge_check.sh`:
  mounts images the engine wrote and asks macOS (`apfs.util -Z`, `-G`, `-P`).
- `pin_experiment.sh`: volumes with a role (Preboot, Recovery, VM) and the pin
  flag macOS gives what is created in them.
- `acl_experiment.sh`: `chmod +a` entries of every kind and the user and group
  GUID tables; `acl_check.sh`: mounts an image the engine wrote (`acl-written.bin.gz`
  in the repository) and prints `ls -le` and real access as another user.
- `snaplib.sh`: helpers the experiments share; `trimprobe.c` tries the trim call
  (macOS refuses it without an entitlement).
