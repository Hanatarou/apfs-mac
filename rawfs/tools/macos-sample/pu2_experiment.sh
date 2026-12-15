#!/bin/bash
# What macOS does to the purgeable bookkeeping on each operation
set -u
. ./snaplib.sh
clang -o /tmp/trimprobe trimprobe.c || echo "no trimprobe"
newvol; cd $M
mk() { head -c ${2:-20000} /dev/urandom > $1; sudo $APFSU -m ${3:--low} $1 >/dev/null; }
mkdir sub sub2
for f in ren mov hl unl trunc ovr chm xat clo app sym own; do mk $f; done
mk hl2 20000 "-med -document"; mk hl3 20000 "-high -video"
mk dsu 20000 -su; mk dsc 20000 -sucontent; mk dfa 20000 -fault; mk dpd 20000 -pdir
mkdir pd; sudo $APFSU -m -low pd; head -c 5000 /dev/urandom > pd/child
for f in ren mov hl hl2 hl3 unl trunc ovr chm xat clo app sym own dsu dsc dfa dpd; do printf "%s: " $f; sudo $APFSU -Z $f; done
cd /; snap 0all; cd $M
mv ren ren2; mv mov sub/mov; ln hl hl-link; ln hl2 hl2-link; rm unl; truncate -s 1000 trunc; head -c 100 /dev/urandom > ovr
chmod 600 chm; xattr -w user.k v xat; cp -c clo clo-copy; echo x >> app; ln -s own sym-to-own; sudo chown 501:20 own
echo "-- after ops"; for f in ren2 sub/mov hl hl-link hl2 hl2-link hl3 trunc ovr chm xat clo clo-copy app own dsu dsc dfa dpd; do printf "%s: " $f; sudo $APFSU -Z $f; done
echo "-- ls -lO"; ls -leO@ . > $OUT/ls-ops.txt 2>&1
cd /; snap 1ops; cd $M
rm hl; rm hl-link; rm hl2-link; sleep 1
echo "-- hl2 after removing a link:"; sudo $APFSU -Z hl2
rm -r pd
cd /; snap 2removed; cd $M
echo "== trim probe"; head -c 70000 /dev/urandom > tr; /tmp/trimprobe tr; ls -leO tr
echo "== mark on a file then -P purge with min size"; mk pg 50000; mk pg2 60000 "-high"; sudo $APFSU -P -low $M; echo "rc=$?"; ls pg pg2 2>&1
cd /; snap 3misc
