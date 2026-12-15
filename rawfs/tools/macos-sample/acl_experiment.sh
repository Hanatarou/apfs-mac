#!/bin/bash
# ACLs as macOS writes them (chmod +a), with the user/group GUID tables
set -u
. ./snaplib.sh
sw_vers
echo "== users"; dscl . -list /Users UniqueID | head -40
for u in root daemon nobody _www $(id -un); do echo "-- $u"; dscl . -read /Users/$u GeneratedUID UniqueID 2>&1 | head -3; done
echo "== groups"; for g in wheel staff admin everyone _www daemon nogroup; do echo "-- $g"; dscl . -read /Groups/$g GeneratedUID PrimaryGroupID 2>&1 | head -3; done
newvol; cd $M
t() { f=$1; shift; : > $f; for a in "$@"; do chmod +a "$a" $f || echo "FAILED: $a"; done; }
t a1 "user:daemon allow read"
t a2 "user:daemon allow read,write,append,execute"
t a3 "group:staff deny write,append"
t a4 "everyone allow read,execute"
t a5 "group:admin allow readattr,writeattr,readextattr,writeextattr,readsecurity,writesecurity,chown"
t a6 "user:daemon deny read" "user:daemon allow read,write" "group:wheel allow execute"
t a7 "user:nobody allow delete,delete_child"
t a8 "user:_www allow list,search,add_file,add_subdirectory" "group:everyone deny delete_child"
t a9 "user:root allow read,write,execute,append,delete,readattr,writeattr,readextattr,writeextattr,readsecurity,writesecurity,chown"
t a10 "user:daemon allow read,write,execute,append,delete"
mkdir d1 d2 d3 d4
chmod +a "group:staff allow list,add_file,search,add_subdirectory,delete_child,file_inherit,directory_inherit" d1
chmod +a "user:daemon allow read,write,file_inherit" d2
chmod +a "user:daemon deny write,only_inherit,directory_inherit,limit_inherit" d3
chmod +a "group:admin allow read,execute,directory_inherit,limit_inherit" "user:_www allow list,search" d4
mkdir d1/sub; : > d1/inherited-file
: > m0; chmod 640 m0; chmod +a "user:daemon allow read" m0
chmod 755 a4; chmod 600 a3
for f in a1 a2 a3 a4 a5 a6 a7 a8 a9 a10 m0 d1 d2 d3 d4 d1/sub d1/inherited-file; do echo "== $f"; ls -leOd $f; done > $OUT/ls-acl.txt
cat $OUT/ls-acl.txt
cd /; snap 0acl
