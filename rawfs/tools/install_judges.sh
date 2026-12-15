#!/bin/bash
# Builds and installs the newer judge tools the tests use (CI and developer
# machines). One section per argument: btrfs | xfs | f2fs | makefs | apfsprogs.
# Everything goes to /usr/local (PREFIX), which comes before /usr on the PATH,
# so the tests find the new tool first. Needs root (or sudo) for the install.
#   tools/install_judges.sh btrfs xfs f2fs makefs
# Sections are self-contained; each one clones into its own new, empty
# directory under $WORK (default /tmp/rawfs-judges).
set -euo pipefail
PREFIX=${PREFIX:-/usr/local}
WORK=${WORK:-/tmp/rawfs-judges}
JOBS=${JOBS:-$(nproc)}
SUDO=""
[ "$(id -u)" = 0 ] || SUDO=sudo
mkdir -p "$WORK"
# The sections are defined below; they run from this EXIT trap, once the whole
# file has been read, so new sections can be appended at the end of the file.
ARGS=("$@")
[ "$#" -gt 0 ] || { echo "usage: $0 btrfs|xfs|f2fs|makefs|apfsprogs..." >&2; exit 2; }
trap 'rc=$?; [ "$rc" = 0 ] || exit "$rc"; for s in "${ARGS[@]}"; do "section_$s"; done' EXIT

section_btrfs() {
    # btrfs-progs 6.7+ : simple quotas (-O squota), zoned checks. Tests:
    # btrfs_squota (RAWFS_BTRFS_NEW may name another directory).
    $SUDO apt-get install -y --no-install-recommends build-essential autoconf automake libtool pkg-config \
        git e2fslibs-dev libext2fs-dev libblkid-dev uuid-dev zlib1g-dev liblzo2-dev libzstd-dev libudev-dev \
        libattr1-dev libacl1-dev libsqlite3-dev
    local d="$WORK/btrfs-progs"; rm -rf "$d"
    git clone -q --depth 1 --branch v7.3 https://github.com/kdave/btrfs-progs.git "$d"
    (cd "$d" && ./autogen.sh && ./configure --prefix="$PREFIX" --disable-documentation --disable-python 2>&1 | tail -3 && make -j"$JOBS" && $SUDO make install && $SUDO ldconfig)
}

section_xfs() {
    # xfsprogs 6.13+ : parent pointers (mkfs.xfs -n parent=1) and their
    # xfs_repair checks, xfs_db features. Tests: xfs_pptr, xfs_attri, xfs_rtg
    # (RAWFS_XFSPROGS_NEW may name another directory).
    $SUDO apt-get install -y --no-install-recommends build-essential autoconf automake libtool pkg-config \
        git gettext libinih-dev liburcu-dev libblkid-dev uuid-dev libedit-dev libicu-dev libattr1-dev libdevmapper-dev
    local d="$WORK/xfsprogs"; rm -rf "$d"
    git clone -q --depth 1 --branch v7.3.0 https://git.kernel.org/pub/scm/fs/xfs/xfsprogs-dev.git "$d"
    (cd "$d" && make configure && ./configure --prefix="$PREFIX" --sbindir="$PREFIX/sbin" --bindir="$PREFIX/bin" \
        --enable-editline=yes --disable-static && make -j"$JOBS" && $SUDO make install && $SUDO ldconfig)
}

section_f2fs() {
    # f2fs-tools of git (1.17): device_alias, 16 KiB blocks, packed_ssa.
    # Tests: f2fs_alias, f2fs_bigblock, f2fs_addr32 (RAWFS_F2FSTOOLS_NEW).
    $SUDO apt-get install -y --no-install-recommends build-essential autoconf automake libtool pkg-config \
        git uuid-dev libblkid-dev liblzo2-dev liblz4-dev zlib1g-dev
    local d="$WORK/f2fs-tools"; rm -rf "$d"
    git clone -q https://git.kernel.org/pub/scm/linux/kernel/git/jaegeuk/f2fs-tools.git "$d"
    (cd "$d" && git checkout -q d458300e8ec354403b3746dd36f673c731ad6b06 && ./autogen.sh && \
        ./configure --prefix="$PREFIX" --sbindir="$PREFIX/sbin" --without-selinux && make -j"$JOBS" && $SUDO make install && $SUDO ldconfig)
}

section_makefs() {
    # NetBSD's makefs (ffs images of a directory tree, UFS1/UFS2, both byte
    # orders). Test: ufs_read::ufs_netbsd_makefs_images. Debian and Ubuntu
    # ship it as the package `makefs` (universe on Ubuntu).
    $SUDO apt-get install -y --no-install-recommends makefs
    local d="$WORK/makefs-probe"; rm -rf "$d"; mkdir -p "$d/tree"; echo probe > "$d/tree/f"
    makefs -t ffs -o version=2,density=4096 -s 16m "$d/probe.img" "$d/tree" >/dev/null
    rm -rf "$d"
    # NetBSD's fsck_ffs for Linux (built from the NetBSD sources by
    # judge_ufs42.sh): the judge of the 4.2BSD, big-endian and WAPBL UFS
    # tests (ufs_old42, ufs_oldfs, ufs_roundtrip, ufs_wapbl...). The tests
    # find it at /usr/local/bin/fsck_ffs_netbsd when RAWFS_NBSD_FSCK is unset.
    local here; here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    BUILD_ONLY=1 "$here/judge_ufs42.sh" "$WORK/ufs42-judge"
    $SUDO install -m 755 "$WORK/ufs42-judge/fsck_ffs" "$PREFIX/bin/fsck_ffs_netbsd"
}

section_apfsprogs() {
    # mkapfs + apfsck from linux-apfs/apfsprogs (master). Older tagged
    # versions (v0.2.1 and the distro packages) reject what the newest mkapfs
    # writes, so the tests need master. The Makefiles default DESTDIR to ~,
    # hence DESTDIR=/ with absolute BINDIR/MANDIR.
    local d="$WORK/apfsprogs"; rm -rf "$d"
    git clone -q --depth 1 https://github.com/linux-apfs/apfsprogs "$d"
    for t in mkapfs apfsck; do
        make -C "$d/$t" -j"$JOBS"
        $SUDO make -C "$d/$t" install DESTDIR=/ BINDIR="$PREFIX/bin" MANDIR="$PREFIX/share/man/man8"
    done
    command -v mkapfs apfsck
}
