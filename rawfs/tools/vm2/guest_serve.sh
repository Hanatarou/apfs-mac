#!/bin/sh
# Boots once, then runs queued jobs: q/NAME.job holds the path of a script.
Q=/home/claude/vm2/q
sh /home/claude/vm2/guest_prep.sh >/dev/null 2>&1
echo "=== SERVER READY ===" > $Q/READY
while :; do
  [ -e $Q/STOP ] && { rm -f $Q/STOP $Q/READY; poweroff -f; }
  for j in $Q/*.job; do
    [ -e "$j" ] || continue
    s=$(cat "$j"); rm -f "$j"
    sh "$s" > "${j%.job}.out" 2>&1; echo $? > "${j%.job}.done"
  done
  sleep 1
done
