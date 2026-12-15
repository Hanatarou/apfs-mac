# apfs_manifest.py DIR OUT          write the manifest of a mounted tree
# apfs_manifest.py DIR OUT EXPECT   same, and compare with EXPECT (exit 1 on differences)
# Line: path kind mode uid gid nlink size sha256 target xattrs, tab separated.
import os, sys, stat, hashlib
top, out = sys.argv[1], sys.argv[2]
rows = {}
for dp, dns, fns in os.walk(top):
    for n in dns + fns:
        p = os.path.join(dp, n); rel = "/" + os.path.relpath(p, top)
        if rel == "/.snapshots": continue
        st = os.lstat(p); m = st.st_mode
        kind = "d" if stat.S_ISDIR(m) else "f" if stat.S_ISREG(m) else "l" if stat.S_ISLNK(m) else "o"
        size, sha, target = 0, "", ""
        if kind == "f":
            d = open(p, "rb").read(); size = len(d); sha = hashlib.sha256(d).hexdigest()
        if kind == "l": target = os.readlink(p)
        xs = []
        try:
            for x in os.listxattr(p, follow_symlinks=False):
                if x in ("com.apple.fs.symlink", "osx.com.apple.fs.symlink"): continue  # the symlink target itself
                v = os.getxattr(p, x, follow_symlinks=False)
                xs.append((x[4:] if x.startswith("osx.") else x) + "=" + hashlib.sha256(v).hexdigest())
        except OSError: pass
        rows[rel] = "\t".join([rel, kind, "%o" % m, str(st.st_uid), str(st.st_gid),
            str(st.st_nlink if kind == "f" else 0), str(size), sha, target, ";".join(sorted(xs))])
open(out, "w").write("".join(rows[k] + "\n" for k in sorted(rows)))
if len(sys.argv) > 3:
    want = {l.split("\t")[0]: l.rstrip("\n") for l in open(sys.argv[3])}
    bad = 0
    for k in sorted(set(want) | set(rows)):
        a, b = want.get(k), rows.get(k)
        if a is None or b is None or a.split("\t")[1:] != b.split("\t")[1:]:
            # directory link counts are not compared
            print("DIFF", k, a, b); bad += 1
    sys.exit(1 if bad else 0)
