#!/usr/bin/env bash
# Runs SCRIPT as root in a Linux 6.8 judge VM and prints its output. The VM is
# this job's own: a private copy (/home/claude/vm_ufs) of the /home/claude/vm2
# scripts (host root shared over 9p, tools/vm2/README.md), with its own job
# queue and pid file so that VMs of other jobs are never touched or fed. It is
# started for the job and only the qemu started here is killed afterwards:
# there is to be one qemu at a time.
# Usage: tools/linux_vm_job.sh /abs/path/script.sh
set -uo pipefail
V=/home/claude/vm_ufs; Q=$V/q; P=/tmp/vmserve-ufs.pid
if [ ! -f "$V/vmq.sh" ]; then
  mkdir -p "$V"
  for f in initrd.gz guest_prep.sh guest_serve.sh vmq.sh vmserve.sh; do cp /home/claude/vm2/$f "$V/$f"; done
  ln -sfn /home/claude/vm2/x "$V/x"
  sed -i "s#/home/claude/vm2#$V#g; s#/tmp/vmserve2.pid#$P#g" "$V/guest_prep.sh" "$V/guest_serve.sh" "$V/vmq.sh" "$V/vmserve.sh"
  # the module tree and its depmod stay shared
  sed -i "s#$V/x/lib#/home/claude/vm2/x/lib#; s#$V/.depmod-done#/home/claude/vm2/.depmod-done#" "$V/guest_prep.sh"
fi
if { [ -e "$P" ] && kill -0 "$(cat "$P")" 2>/dev/null; }; then
  echo "judge VM of this job already running (pid $(cat "$P"))" >&2; exit 1
fi
rm -f "$Q/READY"
"$V/vmserve.sh"
mine=$(cat "$P")
"$V/vmq.sh" "$1"; rc=$?
pkill -P "$mine" 2>/dev/null; kill "$mine" 2>/dev/null; rm -f "$Q/READY" "$P"
exit $rc
