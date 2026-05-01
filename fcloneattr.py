#!/usr/bin/env python3
"""
fcloneattr  clone every transferable attribute from SRC to DST.

copies:
    mode bits (incl. setuid/setgid/sticky)
    ownership (uid:gid)
    extended attributes across every namespace, in one pass:
        security.selinux       SELinux context
        security.capability    file capabilities (covers getcap/setcap)
        security.ima, .evm     integrity hashes
        system.posix_acl_*     POSIX ACLs (covers getfacl/setfacl)
        trusted.*              root-only metadata
        user.*                 userspace metadata
    inode flags (chattr-style: immutable, append-only, nodump, noatime,
        nocow, dirsync, topdir, casefold, project-inherit, etc)
    atime + mtime, nanosecond precision

does NOT copy:
    ctime          no userspace setter exists. the kernel bumps ctime on
                   every inode change, so this script itself updates it.
                   on ext2/3/4 you can rewrite via debugfs but the fs has
                   to be unmounted or read-only. out of scope.
    btime/crtime   filesystem-managed on ext4 and xfs. ext family can be
                   hacked through debugfs, xfs has no setter at all
                   (statx exposes it read-only). out of scope.

usage:
    fcloneattr.py [-v] [-n] [-l] [-d] [--skip CATS] SRC DST

flags:
    -v          verbose, print each step to stderr
    -n          dry run, print actions without performing them
    -l          operate on symlinks themselves, not their targets
    -d          diff mode, print src + dst-before + dst-after to stdout
    --skip CATS comma-separated list of categories to leave alone.
                default is empty (do everything).

skip categories:
    coarse (skip the whole step):
        mode      chmod
        owner     chown
        times     atime/mtime
        flags     chattr-style inode flags
        xattrs    entire xattr pass (short-circuits the fine ones)

    fine (filter individual xattrs during the pass):
        selinux   security.selinux
        caps      security.capability
        acls      system.posix_acl_access, system.posix_acl_default
        security  every security.* (covers selinux, caps, ima, evm)
        user      every user.*
        trusted   every trusted.*
        system    every system.* (covers acls)

requires:
    python 3.6+, stdlib only
    root for security.* and trusted.* xattrs, and for cross-uid chown.

notes:
    runs as a single ioctl + syscall pipeline; no shelling out, so
    filenames with newlines, spaces, or quotes are handled correctly.
    every step is best-effort: a failure on one attribute logs a warning
    and continues.
"""

import argparse
import array
import ctypes
import datetime
import errno
import fcntl
import os
import stat
import sys


# FS_IOC_(GET|SET)FLAGS ioctl numbers from include/uapi/linux/fs.h.
# encoded by _IOR/_IOW with sizeof(long), so they differ on 32-bit kernels.
_LONG = ctypes.sizeof(ctypes.c_long)
if _LONG == 8:
    FS_IOC_GETFLAGS = 0x80086601
    FS_IOC_SETFLAGS = 0x40086602
else:
    FS_IOC_GETFLAGS = 0x80046601
    FS_IOC_SETFLAGS = 0x40046602

# fallback mask if the kernel rejects fs-internal bits when mirroring
# flags one-to-one. covers the chattr-controllable set on modern linux:
# secrm, compr, sync, immutable, append, nodump, noatime, journal-data,
# dirsync, topdir, nocow, project-inherit, casefold.
USER_SETTABLE_FLAGS = (
    0x00000001 | 0x00000004 | 0x00000008 | 0x00000010
    | 0x00000020 | 0x00000040 | 0x00000080 | 0x00004000
    | 0x00010000 | 0x00020000 | 0x00800000 | 0x20000000
    | 0x40000000
)

# valid --skip tokens. coarse first, then fine xattr filters.
SKIP_CATEGORIES = {
    "mode", "owner", "times", "flags", "xattrs",
    "selinux", "caps", "acls", "security", "user", "trusted", "system",
}

# (mask, lsattr letter) for the chattr-controllable bits.
# auto-set / read-only bits (extents, encrypt, verity, inline-data, etc)
# are not listed since they aren't user-meaningful in a clone.
FLAG_LETTERS = [
    (0x00000001, "s"),  # secure deletion (cosmetic on linux)
    (0x00000004, "c"),  # compression (cosmetic on linux)
    (0x00000008, "S"),  # synchronous writes
    (0x00000010, "i"),  # immutable
    (0x00000020, "a"),  # append only
    (0x00000040, "d"),  # nodump
    (0x00000080, "A"),  # noatime
    (0x00004000, "j"),  # journal data (ext3/4)
    (0x00010000, "D"),  # dirsync
    (0x00020000, "T"),  # top of dir hierarchy
    (0x00100000, "V"),  # verity
    (0x00800000, "C"),  # nocow
    (0x20000000, "P"),  # project inherit
    (0x40000000, "F"),  # casefold
]


def xattr_categories(name):
    """which --skip tokens apply to a given xattr name."""
    cats = set()
    if name == "security.selinux":
        cats.add("selinux")
    if name == "security.capability":
        cats.add("caps")
    if name.startswith("system.posix_acl_"):
        cats.add("acls")
    if name.startswith("security."):
        cats.add("security")
    if name.startswith("user."):
        cats.add("user")
    if name.startswith("trusted."):
        cats.add("trusted")
    if name.startswith("system."):
        cats.add("system")
    return cats


class Ctx:
    verbose = False
    dry = False
    follow = True
    skip = frozenset()


def log(msg):
    if Ctx.verbose:
        print(f"  {msg}", file=sys.stderr)


def warn(msg):
    print(f"fcloneattr: {msg}", file=sys.stderr)


def die(msg, code=1):
    print(f"fcloneattr: {msg}", file=sys.stderr)
    sys.exit(code)


def stat_src(src):
    return os.stat(src, follow_symlinks=Ctx.follow)


def apply_owner(dst, st):
    log(f"chown {st.st_uid}:{st.st_gid}")
    if Ctx.dry:
        return
    try:
        os.chown(dst, st.st_uid, st.st_gid, follow_symlinks=Ctx.follow)
    except OSError as e:
        warn(f"chown: {e}")


def apply_mode(dst, st):
    mode = stat.S_IMODE(st.st_mode)
    log(f"chmod {oct(mode)}")
    if Ctx.dry:
        return
    try:
        os.chmod(dst, mode, follow_symlinks=Ctx.follow)
    except NotImplementedError:
        # linux: chmod on a symlink itself is not supported (symlinks
        # have a fixed 0777 mode in the inode, no bits to set). silent
        # skip when running with -l on a symlink.
        log("  chmod on symlink not supported by kernel, skipping")
    except OSError as e:
        warn(f"chmod: {e}")


def copy_xattrs(src, dst):
    try:
        names = list(os.listxattr(src, follow_symlinks=Ctx.follow))
    except OSError as e:
        if e.errno in (errno.ENOTSUP, errno.ENOSYS):
            log("filesystem does not support xattrs, skipping")
            return
        warn(f"listxattr: {e}")
        return

    # POSIX ACLs are stored as system.posix_acl_*. on some kernels
    # listxattr does not include the system namespace; ask explicitly.
    for extra in ("system.posix_acl_access", "system.posix_acl_default"):
        if extra not in names:
            names.append(extra)

    for name in names:
        cats = xattr_categories(name)
        if cats & Ctx.skip:
            log(f"skip {name} (matches {','.join(sorted(cats & Ctx.skip))})")
            continue
        try:
            value = os.getxattr(src, name, follow_symlinks=Ctx.follow)
        except OSError as e:
            # ENODATA: attribute not set. EOPNOTSUPP: filesystem
            # doesn't support this whole namespace (common for
            # system.posix_acl_* on a non-acl mount). both are
            # benign for us, treat as "nothing to copy".
            if e.errno not in (errno.ENODATA, errno.EOPNOTSUPP):
                warn(f"getxattr {name}: {e}")
            continue

        log(f"setxattr {name} ({len(value)} bytes)")
        if Ctx.dry:
            continue
        try:
            os.setxattr(dst, name, value, follow_symlinks=Ctx.follow)
        except OSError as e:
            # EPERM is expected for security.* / trusted.* without root.
            warn(f"setxattr {name}: {e}")


def _open_for_ioctl(path):
    flags = os.O_RDONLY | os.O_NONBLOCK
    if not Ctx.follow:
        flags |= os.O_NOFOLLOW
    return os.open(path, flags)


def get_flags(path):
    try:
        fd = _open_for_ioctl(path)
    except OSError as e:
        if e.errno == errno.ELOOP:  # symlink with NOFOLLOW
            return None
        warn(f"open for getflags: {e}")
        return None
    try:
        buf = array.array("L", [0])
        fcntl.ioctl(fd, FS_IOC_GETFLAGS, buf, True)
        return buf[0]
    except OSError as e:
        if e.errno in (errno.ENOTTY, errno.EOPNOTSUPP, errno.EINVAL):
            return None
        warn(f"getflags: {e}")
        return None
    finally:
        os.close(fd)


def set_flags(path, flags):
    try:
        fd = _open_for_ioctl(path)
    except OSError as e:
        warn(f"open for setflags: {e}")
        return
    try:
        try:
            fcntl.ioctl(fd, FS_IOC_SETFLAGS, array.array("L", [flags]), False)
        except OSError as e:
            # ENOTTY / EOPNOTSUPP: filesystem doesn't support the ioctl.
            # retrying with a different mask won't help.
            if e.errno in (errno.ENOTTY, errno.EOPNOTSUPP):
                return
            # anything else (EINVAL / EPERM for fs-internal bits, ENOSPC
            # on ext4 when FS_EXTENT_FL is present, etc): retry with the
            # user-settable mask. FS_EXTENT_FL (0x00080000) is set on
            # every modern ext4 file but is read-only from userspace; the
            # masked retry drops it to 0 and succeeds silently.
            try:
                masked = flags & USER_SETTABLE_FLAGS
                fcntl.ioctl(fd, FS_IOC_SETFLAGS, array.array("L", [masked]), False)
            except OSError as e2:
                warn(f"setflags: {e2}")
    finally:
        os.close(fd)


def clear_flags(path):
    """clear immutable / append-only on dst so the rest of the script
    can actually write to its inode metadata."""
    try:
        fd = _open_for_ioctl(path)
    except OSError:
        return
    try:
        fcntl.ioctl(fd, FS_IOC_SETFLAGS, array.array("L", [0]), False)
    except OSError:
        pass
    finally:
        os.close(fd)


def snapshot(path):
    """capture every attribute we care about, for diff output."""
    if not os.path.lexists(path):
        return None
    try:
        st = os.stat(path, follow_symlinks=Ctx.follow)
    except OSError as e:
        return {"error": str(e)}

    snap = {
        "mode": stat.S_IMODE(st.st_mode),
        "uid": st.st_uid,
        "gid": st.st_gid,
        "atime_ns": st.st_atime_ns,
        "mtime_ns": st.st_mtime_ns,
        "ctime_ns": st.st_ctime_ns,
        "flags": get_flags(path) or 0,
        "xattrs": {},
    }

    try:
        names = list(os.listxattr(path, follow_symlinks=Ctx.follow))
        for extra in ("system.posix_acl_access", "system.posix_acl_default"):
            if extra not in names:
                names.append(extra)
        for name in names:
            try:
                value = os.getxattr(path, name, follow_symlinks=Ctx.follow)
                snap["xattrs"][name] = len(value)
            except OSError as e:
                if e.errno not in (errno.ENODATA, errno.EOPNOTSUPP):
                    snap["xattrs"][name] = f"err:{e.errno}"
    except OSError as e:
        if e.errno not in (errno.ENOTSUP, errno.ENOSYS):
            snap["xattrs_error"] = str(e)

    return snap


def fmt_time(ns):
    sec = ns / 1e9
    try:
        s = datetime.datetime.fromtimestamp(
            sec, tz=datetime.timezone.utc
        ).isoformat(timespec="seconds")
    except (ValueError, OSError, OverflowError):
        s = "?"
    return f"{ns} ns ({s})"


def fmt_flags(flags):
    if flags == 0:
        return "(none)"
    letters = "".join(l for m, l in FLAG_LETTERS if flags & m)
    return f"{letters or '?'} (0x{flags:08x})"


def format_snapshot(snap):
    if snap is None:
        return "  (file does not exist)"
    if "error" in snap:
        return f"  (error: {snap['error']})"
    out = [
        f"  mode    {snap['mode']:04o}",
        f"  owner   {snap['uid']}:{snap['gid']}",
        f"  atime   {fmt_time(snap['atime_ns'])}",
        f"  mtime   {fmt_time(snap['mtime_ns'])}",
        f"  ctime   {fmt_time(snap['ctime_ns'])}",
        f"  flags   {fmt_flags(snap['flags'])}",
    ]
    if snap["xattrs"]:
        out.append("  xattrs:")
        width = max((len(n) for n in snap["xattrs"]), default=0)
        for name in sorted(snap["xattrs"]):
            v = snap["xattrs"][name]
            v_s = f"{v} bytes" if isinstance(v, int) else v
            out.append(f"    {name:<{width}}  {v_s}")
    else:
        out.append("  xattrs  (none)")
    if "xattrs_error" in snap:
        out.append(f"  xattrs  ERROR: {snap['xattrs_error']}")
    return "\n".join(out)


def parse_skip(arg):
    if not arg:
        return frozenset()
    items = {x.strip().lower() for x in arg.split(",") if x.strip()}
    bad = items - SKIP_CATEGORIES
    if bad:
        raise argparse.ArgumentTypeError(
            "unknown skip categories: "
            + ", ".join(sorted(bad))
            + "\n  valid: "
            + ", ".join(sorted(SKIP_CATEGORIES))
        )
    return frozenset(items)


def parse_args():
    p = argparse.ArgumentParser(
        prog="fcloneattr",
        description="clone every transferable attribute from SRC to DST",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "skip categories (comma-separated):\n"
            "  coarse: mode, owner, times, flags, xattrs\n"
            "  fine:   selinux, caps, acls, security, user, trusted, system\n"
        ),
    )
    p.add_argument("-v", "--verbose", action="store_true",
                   help="verbose, log each step to stderr")
    p.add_argument("-n", "--dry-run", action="store_true",
                   help="dry run, print actions without performing them")
    p.add_argument("-l", "--no-dereference", action="store_true",
                   help="operate on symlinks themselves, not their targets")
    p.add_argument("-d", "--diff", action="store_true",
                   help="print src + dst-before + dst-after attribute dumps")
    p.add_argument("--skip", type=parse_skip, default=frozenset(),
                   metavar="CATS",
                   help="comma-separated categories to leave alone "
                        "(default: do everything)")
    p.add_argument("src")
    p.add_argument("dst")
    return p.parse_args()


def main():
    args = parse_args()
    Ctx.verbose = args.verbose
    Ctx.dry = args.dry_run
    Ctx.follow = not args.no_dereference
    Ctx.skip = args.skip

    if not os.path.lexists(args.src):
        die(f"source does not exist: {args.src}", 2)
    if not os.path.lexists(args.dst):
        die(f"target does not exist: {args.dst}", 2)
    # same-file check: compare (st_dev, st_ino) under the same follow
    # mode the script will operate in. realpath() would resolve symlinks
    # and falsely flag two distinct symlinks pointing at the same target
    # as "same file" when running with -l.
    try:
        s_st = os.stat(args.src, follow_symlinks=Ctx.follow)
        d_st = os.stat(args.dst, follow_symlinks=Ctx.follow)
        if (s_st.st_dev, s_st.st_ino) == (d_st.st_dev, d_st.st_ino):
            die("source and target are the same file (same inode)", 2)
    except OSError as e:
        die(f"cannot stat src/dst: {e}", 2)

    if Ctx.skip:
        log(f"skipping: {', '.join(sorted(Ctx.skip))}")

    snap_src = snapshot(args.src) if args.diff else None
    snap_before = snapshot(args.dst) if args.diff else None

    log(f"cloning attributes: {args.src} -> {args.dst}")

    st = stat_src(args.src)
    atime_ns, mtime_ns = st.st_atime_ns, st.st_mtime_ns

    # 0. clear any blocking inode flags on dst first. without this,
    # +i (immutable) or +a (append-only) on the target would make
    # every subsequent step fail with EPERM. we re-apply src's flags
    # at the end. always do this regardless of skip set, otherwise
    # nothing else can run.
    if get_flags(args.dst) is not None:
        log("clearing existing inode flags on target")
        if not Ctx.dry:
            clear_flags(args.dst)

    # 1. ownership first. chown clears suid/sgid bits on most kernels
    #    even when uid/gid don't change, so we have to set mode AFTER.
    if "owner" in Ctx.skip:
        log("skip owner")
    else:
        apply_owner(args.dst, st)

    # 2. every xattr in every namespace, optionally filtered by skip.
    #    one pass covers SELinux context, file capabilities, POSIX ACLs
    #    (system.posix_acl_*), IMA/EVM, and arbitrary user/trusted
    #    metadata. note: setting system.posix_acl_access also rewrites
    #    the file mode bits on most kernels, which is another reason
    #    mode lives below.
    if "xattrs" in Ctx.skip:
        log("skip xattrs (whole pass)")
    else:
        log("xattrs (selinux, caps, acls, user, trusted)")
        copy_xattrs(args.src, args.dst)

    # 3. mode last among "metadata writes". this restores any suid/sgid
    #    that chown stripped and overrides the mode-from-ACL sync.
    if "mode" in Ctx.skip:
        log("skip mode")
    else:
        apply_mode(args.dst, st)

    # 4. timestamps. these have to land BEFORE inode flags: if src
    #    has +i (immutable), setting +i on dst would make a subsequent
    #    utime fail with EPERM. so order is: chown, xattrs, chmod,
    #    utime, flags.
    if "times" in Ctx.skip:
        log("skip times")
    else:
        log("atime + mtime (ns)")
        if not Ctx.dry:
            try:
                os.utime(
                    args.dst,
                    ns=(atime_ns, mtime_ns),
                    follow_symlinks=Ctx.follow,
                )
            except OSError as e:
                warn(f"utime: {e}")

    # 5. inode flags absolute last among writes. once +i is set, the
    #    file is locked and nothing else can change it.
    if "flags" in Ctx.skip:
        log("skip flags")
    else:
        src_flags = get_flags(args.src)
        if src_flags:
            log(f"inode flags: 0x{src_flags:08x}")
            if not Ctx.dry:
                set_flags(args.dst, src_flags)

    log("done")

    if args.diff:
        snap_after = snapshot(args.dst)
        print()
        print("=== SRC ===")
        print(format_snapshot(snap_src))
        print()
        print("=== DST before ===")
        print(format_snapshot(snap_before))
        print()
        print("=== DST after ===")
        print(format_snapshot(snap_after))


if __name__ == "__main__":
    main()
