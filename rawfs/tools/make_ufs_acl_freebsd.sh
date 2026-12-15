# Runs in the FreeBSD VM (tools/fbsd_job.sh style: DIR/run.sh, DIR = /job):
# a UFS2 volume with POSIX.1e ACLs on (tunefs -a) and files and a folder
# with ACLs set by the FreeBSD kernel. Output: res/acl-ref.img.
cd /job
mkdir -p /job/res /mnt/u
exec > /job/res/log.txt 2>&1
truncate -s 64m /tmp/acl.img
md=$(mdconfig -a -t vnode -f /tmp/acl.img)
newfs -O 2 -o time /dev/$md
tunefs -a enable /dev/$md
mount /dev/$md /mnt/u
cd /mnt/u
mkdir d; echo hi > f; echo hi > g; chmod 640 f; chmod 600 g
setfacl -m u:1001:rw-,g:2002:r--,m::rwx f
setfacl -m u:1001:r-x,u:1002:rwx,g:2002:r-x,g:2003:--x,m::r-x g
setfacl -d -m u::rwx,g::r-x,o::---,u:1005:rwx,m::rwx d
setfacl -m u:77:r-x,g:88:rwx d
for p in f g d; do
  echo "== $p"; getfacl $p
  echo "-- access"; getextattr -x system posix1e.acl_access $p
  echo "-- default"; getextattr -x system posix1e.acl_default $p
done
cd /; umount /mnt/u
fsck_ffs -n /dev/$md; echo rc=$?
cp /tmp/acl.img /job/res/acl-ref.img
mdconfig -d -u $md
echo ALL-DONE
