# Runs in the FreeBSD VM (fbsd_job.sh style: DIR/run.sh, DIR = /job):
# a UFS2 volume on a gjournal provider (journal in the same provider, 128 MiB;
# the images are gzipped: they are mostly zeros).
# Output in res/: gj-clean.img (cleanly unmounted, journal empty),
# gj-live.img (copied while mounted with writes in flight), the last
# sector of each (gj-*.meta), the files' manifest (gj.sha) and fsck output.
cd /job
mkdir -p /job/res /mnt/g
exec > /job/res/log.txt 2>&1
kldload geom_journal 2>&1
md=$(mdconfig -a -t swap -s 512m)
gjournal label -s 134217728 /dev/$md
gjournal list
newfs -O 2 -J /dev/$md.journal
mount -o async /dev/$md.journal /mnt/g
cd /mnt/g
mkdir d1 d2
i=0; while [ $i -lt 12 ]; do dd if=/dev/urandom of=d1/f$i bs=1k count=$((i*37+3)) 2>/dev/null; i=$((i+1)); done
echo hello > d2/hello.txt
ln d2/hello.txt d2/hard.txt; ln -s d2/hello.txt sym
sync; gjournal sync /dev/$md 2>&1; sleep 20
# the live copy: more writes in flight, no unmount
i=0; while [ $i -lt 20 ]; do dd if=/dev/urandom of=d2/g$i bs=1k count=200 2>/dev/null; i=$((i+1)); done
dd if=/dev/$md bs=1m 2>/dev/null | gzip -1 > /job/res/gj-live.img.gz
cd /; umount /mnt/g
gjournal sync /dev/$md 2>&1
gjournal stop $md 2>&1
dd if=/dev/$md bs=1m 2>/dev/null | gzip -1 > /job/res/gj-clean.img.gz
mdconfig -d -u $md
for f in clean live; do
  m=$(mdconfig -a -t swap -s 512m)
  gunzip -c /job/res/gj-$f.img.gz | dd of=/dev/$m bs=1m 2>/dev/null
  dd if=/dev/$m bs=512 skip=$((1048576-1)) count=1 2>/dev/null | od -A d -t x1 > /job/res/gj-$f.meta
  mdconfig -d -u $m
done
# the clean image: remount through gjournal and checksum
m=$(mdconfig -a -t swap -s 512m)
gunzip -c /job/res/gj-clean.img.gz | dd of=/dev/$m bs=1m 2>/dev/null
gjournal load /dev/$m 2>&1; ls /dev/$m*
mount -o ro /dev/$m.journal /mnt/g
(cd /mnt/g && find . -type f -exec sha256 {} \; | sort -k2 > /job/res/gj.sha)
umount /mnt/g
fsck_ffs -n /dev/$m.journal; echo fsck-rc=$?
gjournal stop $m 2>&1
mdconfig -d -u $m
echo ALL-DONE
