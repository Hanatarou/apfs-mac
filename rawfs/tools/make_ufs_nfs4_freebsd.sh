# Runs in the FreeBSD VM (fbsd_job.sh style): UFS2 with NFSv4 ACLs (tunefs -N
# enable). Output in res/: nfs4.img, getfacl text, and the raw EA bytes.
cd /job
mkdir -p /job/res /mnt/u
exec > /job/res/log.txt 2>&1
truncate -s 64m /tmp/nfs4.img
md=$(mdconfig -a -t vnode -f /tmp/nfs4.img)
newfs -O 2 -o time /dev/$md
tunefs -N enable /dev/$md
mount /dev/$md /mnt/u
cd /mnt/u
mkdir plain acl inh
echo plain > plain/a; echo plain > plain/b
echo acl > acl/f; chmod 640 acl/f
setfacl -m u:1001:rw-pD::allow,g:2002:r-----a-R-c--s:allow acl/f
setfacl -m u:1005:rwxp:fd:allow inh
echo x > inh/child; mkdir inh/sub
for p in plain/a acl/f inh inh/child inh/sub; do
  echo "== $p"; getfacl -n $p; ls -ldo $p
  getextattr -x system nfs4.acl $p 2>&1
done
cd /; umount /mnt/u
fsck_ffs -n /dev/$md; echo rc=$?
cp /tmp/nfs4.img /job/res/nfs4.img
mdconfig -d -u $md
echo ALL-DONE
