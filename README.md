# fcloneattr

clone every transferable attribute from one file to another. linux only.
single python file, stdlib only.

## what it copies

- mode bits, including setuid/setgid/sticky
- ownership (uid:gid)
- every extended attribute in every namespace, in one pass:
  - `security.selinux` (SELinux context)
  - `security.capability` (file capabilities, like `setcap`)
  - `security.ima`, `security.evm` (integrity hashes)
  - `system.posix_acl_access`, `system.posix_acl_default` (POSIX ACLs)
  - `trusted.*` (root-only metadata)
  - `user.*` (userspace metadata)
- chattr-style inode flags (immutable, append-only, nodump, noatime,
  nocow, dirsync, topdir, casefold, project-inherit, journal-data, sync)
- atime + mtime, nanosecond precision

## what it does not copy

`ctime` has no userspace setter. the kernel updates it on every inode
change, so this script itself bumps it. on ext2/3/4 you can rewrite it
via `debugfs` but the filesystem must be unmounted or read-only. out of
scope for a userspace tool.

`btime` / `crtime` is filesystem-managed on ext4 and xfs. ext family
needs `debugfs`, xfs has no setter at all (`statx` exposes it read-only).
also out of scope.

## install

```
curl -fsSLO https://raw.githubusercontent.com/USER/fcloneattr/main/fcloneattr.py
chmod +x fcloneattr.py
```

requires python 3.6+. needs root for `security.*` and `trusted.*`
xattrs and for cross-uid chown.

## usage

```
fcloneattr.py [-v] [-n] [-l] [-d] [--skip CATS] SRC DST
```

| flag | effect |
|------|--------|
| `-v` | verbose, log each step to stderr |
| `-n` | dry run, print actions without performing them |
| `-l` | operate on symlinks themselves, not their targets |
| `-d` | print src + dst-before + dst-after attribute dumps to stdout |
| `--skip CATS` | comma-separated categories to leave alone |

### skip categories

coarse (skip the whole step):

- `mode` `owner` `times` `flags` `xattrs`

fine (filter individual xattrs during the copy pass):

- `selinux` `caps` `acls` `security` `user` `trusted` `system`

### examples

```
# clone everything
fcloneattr.py src dst

# moving between hosts with different SELinux policies
fcloneattr.py --skip selinux src dst

# preserve dst's mtime but clone everything else
fcloneattr.py --skip times src dst

# audit-only: show what would change, write nothing
fcloneattr.py -nd src dst

# verify a clone after the fact
fcloneattr.py -d src dst
```

## implementation notes

operations run in a fixed order, forced by kernel behavior:

1. clear blocking flags on dst (`+i` / `+a` would make every later step EPERM)
2. `chown` (strips suid/sgid even when uid/gid are unchanged)
3. xattr pass (writing `system.posix_acl_access` rewrites mode bits)
4. `chmod` (restores suid/sgid, overrides the mode-from-ACL sync)
5. inode flags (once `+i` is set, nothing else can write)
6. `utime` (every step above bumps mtime via the kernel)

xattrs are touched through `os.listxattr` / `os.getxattr` / `os.setxattr`
on raw bytes. no shelling out, no text-format round trips, no escaping
problems on filenames with newlines, spaces, or quotes.

inode flags use `FS_IOC_GETFLAGS` / `FS_IOC_SETFLAGS` ioctls directly.
the script auto-detects 32 vs 64-bit `long` and picks the right ioctl
number. unknown / fs-internal flag bits trigger a fallback mask of the
practical chattr-controllable set.

every step is best-effort. a failure on one attribute logs a warning
to stderr and the script keeps going.

## license

public domain. do whatever.
