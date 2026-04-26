#!/usr/bin/env bash
# comprehensive test matrix for fcloneattr.

set -u
SCRIPT="${SCRIPT:-/home/claude/fcloneattr.py}"
TESTROOT="${TESTROOT:-/tmp/testfs}"

PASS=0
FAIL=0
FAILED_TESTS=()

check() {
    local label=$1
    local cmd=$2
    if eval "$cmd" >/dev/null 2>&1; then
        PASS=$((PASS+1))
        printf '  PASS  %s\n' "$label"
    else
        FAIL=$((FAIL+1))
        FAILED_TESTS+=("$label")
        printf '  FAIL  %s   (cmd: %s)\n' "$label" "$cmd"
    fi
}

check_exit() {
    local label=$1
    local expected=$2
    local actual=$3
    if [ "$actual" = "$expected" ]; then
        PASS=$((PASS+1))
        printf '  PASS  %s\n' "$label"
    else
        FAIL=$((FAIL+1))
        FAILED_TESTS+=("$label")
        printf '  FAIL  %s   (expected exit %s, got %s)\n' "$label" "$expected" "$actual"
    fi
}

section() {
    printf '\n=== %s ===\n' "$1"
}

# remount fresh tmpfs for each section
remount() {
    umount "$TESTROOT" 2>/dev/null
    mkdir -p "$TESTROOT"
    mount -t tmpfs none "$TESTROOT"
    cd "$TESTROOT"
}

#####################################################################
section "1. basic clone correctness"
#####################################################################
remount
echo srcdata > src
echo dstdata > dst
chmod 4750 src
setfattr -n user.test -v "hello" src
chown 1:1 dst
touch -d "2001-09-11 08:46:30" src

python3 "$SCRIPT" src dst >/dev/null 2>&1

check "mode copied (4750)"          "[ \"\$(stat -c %a dst)\" = '4750' ]"
check "owner copied (0:0)"          "[ \"\$(stat -c %u:%g dst)\" = '0:0' ]"
check "mtime copied (epoch)"        "[ \"\$(stat -c %Y dst)\" = '1000197990' ]"
check "atime copied"                "[ \"\$(stat -c %X dst)\" = '1000197990' ]"
check "user.test xattr copied"      "[ \"\$(getfattr --only-values -n user.test dst)\" = 'hello' ]"
check "dst content unchanged"       "[ \"\$(cat dst)\" = 'dstdata' ]"

#####################################################################
section "2. nanosecond timestamp precision"
#####################################################################
remount
echo a > src; echo b > dst
# set a very specific ns mtime via touch -d with fractional seconds
touch -d "2020-01-15 12:34:56.123456789 UTC" src 2>/dev/null
SRC_MTIME_NS=$(stat -c %.Y src | tr -d .)
python3 "$SCRIPT" src dst >/dev/null 2>&1
DST_MTIME_NS=$(stat -c %.Y dst | tr -d .)
check "ns-precise mtime (src=$SRC_MTIME_NS dst=$DST_MTIME_NS)" \
      "[ \"\$SRC_MTIME_NS\" = \"\$DST_MTIME_NS\" ]"

#####################################################################
section "3. dry run leaves dst untouched"
#####################################################################
remount
echo srcdata > src
echo "before-dryrun" > dst
chmod 4750 src
setfattr -n user.test -v "X" src
chown 1:1 dst
touch -d "2001-09-11" src

DST_MODE_BEFORE=$(stat -c %a dst)
DST_OWNER_BEFORE=$(stat -c %u:%g dst)
DST_MTIME_BEFORE=$(stat -c %Y dst)

python3 "$SCRIPT" -n src dst >/dev/null 2>&1

check "dryrun preserved mode"   "[ \"\$(stat -c %a dst)\"      = '$DST_MODE_BEFORE' ]"
check "dryrun preserved owner"  "[ \"\$(stat -c %u:%g dst)\"   = '$DST_OWNER_BEFORE' ]"
check "dryrun preserved mtime"  "[ \"\$(stat -c %Y dst)\"      = '$DST_MTIME_BEFORE' ]"
check "dryrun didn't add xattr" "! getfattr -n user.test dst >/dev/null 2>&1"

#####################################################################
section "4. all skip categories"
#####################################################################
for cat in mode owner times xattrs flags selinux caps acls security user trusted system; do
    remount
    echo srcdata > src; echo dstdata > dst
    chmod 4750 src
    setfattr -n user.test -v X src
    chown 1:1 dst
    touch -d "2001-09-11" src
    if python3 "$SCRIPT" --skip "$cat" src dst >/dev/null 2>&1; then
        check "skip $cat: exit 0" "true"
    else
        check "skip $cat: exit 0" "false"
    fi
done

# verify --skip mode actually doesn't change mode
remount
echo srcdata > src; echo dstdata > dst
chmod 4750 src
chmod 0600 dst
python3 "$SCRIPT" --skip mode src dst >/dev/null 2>&1
check "--skip mode kept dst mode 600" "[ \"\$(stat -c %a dst)\" = '600' ]"

# verify --skip owner actually doesn't change owner
remount
echo srcdata > src; echo dstdata > dst
chown 1:1 dst
python3 "$SCRIPT" --skip owner src dst >/dev/null 2>&1
check "--skip owner kept dst owner 1:1" "[ \"\$(stat -c %u:%g dst)\" = '1:1' ]"

# verify --skip user filters user.* xattrs only
remount
echo srcdata > src; echo dstdata > dst
setfattr -n user.foo -v X src
python3 "$SCRIPT" --skip user src dst >/dev/null 2>&1
check "--skip user dropped user.foo on dst" "! getfattr -n user.foo dst >/dev/null 2>&1"

#####################################################################
section "5. multiple skip categories"
#####################################################################
remount
echo srcdata > src; echo dstdata > dst
chmod 4750 src
setfattr -n user.test -v X src
chown 1:1 dst
touch -d "2001-09-11" src

python3 "$SCRIPT" --skip mode,owner,times src dst >/dev/null 2>&1
check "multi-skip: dst mode unchanged" "[ \"\$(stat -c %a dst)\" = '644' ]"
check "multi-skip: dst owner unchanged" "[ \"\$(stat -c %u:%g dst)\" = '1:1' ]"
check "multi-skip: xattr still copied" "getfattr -n user.test dst >/dev/null 2>&1"

#####################################################################
section "6. invalid input handling"
#####################################################################
python3 "$SCRIPT" /no/such/path /tmp/ignored 2>/dev/null
check_exit "missing src exits 2" 2 $?

python3 "$SCRIPT" /etc/hostname /no/such/dst 2>/dev/null
check_exit "missing dst exits 2" 2 $?

python3 "$SCRIPT" /etc/hostname /etc/hostname 2>/dev/null
check_exit "same file exits 2" 2 $?

python3 "$SCRIPT" --skip nonsense /etc/hostname /etc/passwd 2>/dev/null
check_exit "bad skip token exits 2" 2 $?

python3 "$SCRIPT" /etc/hostname 2>/dev/null
check_exit "missing dst arg exits 2" 2 $?

python3 "$SCRIPT" 2>/dev/null
check_exit "no args exits 2" 2 $?

#####################################################################
section "7. weird filenames"
#####################################################################
remount
# spaces, single quote, double quote, newline, unicode
mkdir -p weird
echo a > "weird/file with spaces.txt"
echo b > "weird/has'quote.txt"
echo c > "weird/has\"dquote.txt"
echo d > $'weird/has\nnewline.txt'
echo e > "weird/unicode_ʞuʌʍ.txt"

for f in weird/*; do
    cp "$f" "$f.dst"
    chmod 0600 "$f"
    if python3 "$SCRIPT" "$f" "$f.dst" >/dev/null 2>&1; then
        if [ "$(stat -c %a "$f.dst")" = "600" ]; then
            check "weird name: $(basename "$f")" "true"
        else
            check "weird name: $(basename "$f")" "false"
        fi
    else
        check "weird name: $(basename "$f") (exit nonzero)" "false"
    fi
done

#####################################################################
section "8. directories"
#####################################################################
remount
mkdir srcdir dstdir
chmod 2750 srcdir
setfattr -n user.dirattr -v "directory_meta" srcdir
chown 1:1 dstdir
touch -d "2001-09-11" srcdir
SRCDIR_MTIME=$(stat -c %Y srcdir)

python3 "$SCRIPT" srcdir dstdir >/dev/null 2>&1
check "dir mode copied (2750 setgid)" "[ \"\$(stat -c %a dstdir)\" = '2750' ]"
check "dir owner copied"               "[ \"\$(stat -c %u:%g dstdir)\" = '0:0' ]"
check "dir xattr copied"               "[ \"\$(getfattr --only-values -n user.dirattr dstdir)\" = 'directory_meta' ]"
check "dir mtime copied"               "[ \"\$(stat -c %Y dstdir)\" = \"$SRCDIR_MTIME\" ]"

#####################################################################
section "9. fifos"
#####################################################################
remount
mkfifo srcfifo
mkfifo dstfifo
chmod 0640 srcfifo
chown 1:1 dstfifo

python3 "$SCRIPT" srcfifo dstfifo 2>/dev/null
check "fifo mode copied"  "[ \"\$(stat -c %a dstfifo)\" = '640' ]"
check "fifo owner copied" "[ \"\$(stat -c %u:%g dstfifo)\" = '0:0' ]"

#####################################################################
section "10. symlinks: -l mode operates on link itself"
#####################################################################
remount
echo target > target
ln -s target srclink
ln -s target dstlink
chown -h 1:1 srclink
touch -h -d "2001-09-11" srclink
SRCLINK_MTIME=$(stat -c %Y srclink)

python3 "$SCRIPT" -l srclink dstlink >/dev/null 2>&1
check "symlink owner copied (lchown)" "[ \"\$(stat -c %u:%g dstlink)\" = '1:1' ]"
check "symlink mtime copied (lutime)" "[ \"\$(stat -c %Y dstlink)\" = \"$SRCLINK_MTIME\" ]"

#####################################################################
section "11. symlinks: same target, different links is allowed under -l"
#####################################################################
remount
echo target > target
ln -s target srclink
ln -s target dstlink
# under default (follow), realpath sees both as 'target' -> should be rejected
python3 "$SCRIPT" srclink dstlink 2>/dev/null
check_exit "follow mode: same realpath rejected" 2 $?
# under -l, they're distinct inodes -> should be allowed
python3 "$SCRIPT" -l srclink dstlink >/dev/null 2>&1
check_exit "no-follow mode: distinct symlink inodes allowed" 0 $?

#####################################################################
section "12. broken symlinks"
#####################################################################
remount
ln -s nonexistent srclink
ln -s nonexistent dstlink
# default mode: should fail to stat (broken target)
python3 "$SCRIPT" srclink dstlink 2>/dev/null
check_exit "broken symlink default: exits 2" 2 $?
# -l mode: stats the symlink itself, should succeed
python3 "$SCRIPT" -l srclink dstlink >/dev/null 2>&1
check_exit "broken symlink with -l: exits 0" 0 $?

#####################################################################
section "13. setuid/setgid/sticky combos"
#####################################################################
remount
echo a > src; echo b > dst
for mode_oct in 0644 4755 2755 1755 7755 6755; do
    chmod "$mode_oct" src
    chmod 0644 dst
    python3 "$SCRIPT" src dst >/dev/null 2>&1
    actual=$(stat -c %04a dst)
    check "mode $mode_oct preserved (got $actual)" "[ \"\$actual\" = \"\$(printf '%04o' 0$mode_oct)\" ]"
done

#####################################################################
section "14. many xattrs"
#####################################################################
remount
echo a > src; echo b > dst
for i in {1..20}; do
    setfattr -n "user.attr$i" -v "value$i" src
done
python3 "$SCRIPT" src dst >/dev/null 2>&1
COPIED=$(getfattr -d -m '^user\.attr' dst 2>/dev/null | grep -c '^user\.attr')
check "all 20 user xattrs copied (got $COPIED)" "[ \"\$COPIED\" = '20' ]"

#####################################################################
section "15. large xattr value"
#####################################################################
remount
echo a > src; echo b > dst
# 4kb value (xattrs typically capped at 64kb on most fs, smaller on tmpfs)
LARGE=$(head -c 4096 /dev/urandom | base64 -w0 | head -c 4000)
setfattr -n user.large -v "$LARGE" src
python3 "$SCRIPT" src dst >/dev/null 2>&1
check "large xattr (4000 bytes) copied" \
      "[ \"\$(getfattr --only-values -n user.large dst)\" = \"\$LARGE\" ]"

#####################################################################
section "16. cross-uid chown as root"
#####################################################################
remount
echo a > src; echo b > dst
chown 1000:1000 src
chown 0:0 dst
python3 "$SCRIPT" src dst >/dev/null 2>&1
check "cross-uid chown (1000:1000)" "[ \"\$(stat -c %u:%g dst)\" = '1000:1000' ]"

#####################################################################
section "17. diff mode output structure"
#####################################################################
remount
echo a > src; echo b > dst
chmod 4750 src
setfattr -n user.test -v X src
chown 1:1 dst

OUT=$(python3 "$SCRIPT" -d src dst)
check "diff has SRC header"       "echo \"\$OUT\" | grep -q '^=== SRC ==='"
check "diff has DST before header" "echo \"\$OUT\" | grep -q '^=== DST before ==='"
check "diff has DST after header"  "echo \"\$OUT\" | grep -q '^=== DST after ==='"
check "diff shows mode in src block" "echo \"\$OUT\" | grep -q 'mode    4750'"
check "diff shows ctime field"       "echo \"\$OUT\" | grep -q 'ctime'"
check "diff shows xattr"             "echo \"\$OUT\" | grep -q 'user.test'"

#####################################################################
section "18. dry run + diff combined"
#####################################################################
remount
echo a > src; echo b > dst
chmod 4750 src
chown 1:1 dst
DST_MODE_BEFORE=$(stat -c %a dst)
OUT=$(python3 "$SCRIPT" -nd src dst)
check "-nd: dst mode unchanged" "[ \"\$(stat -c %a dst)\" = \"$DST_MODE_BEFORE\" ]"
check "-nd: still produced diff output" "echo \"\$OUT\" | grep -q 'DST after'"

#####################################################################
section "19. --skip with whitespace"
#####################################################################
remount
echo a > src; echo b > dst
chmod 4750 src; chmod 0600 dst
python3 "$SCRIPT" --skip "mode, owner , times" src dst >/dev/null 2>&1
check "--skip with spaces parsed correctly" "[ \"\$(stat -c %a dst)\" = '600' ]"

#####################################################################
section "20. self-clone (hardlinks)"
#####################################################################
remount
echo a > src
ln src srclink
# they're the same inode. cloning attrs is a no-op
python3 "$SCRIPT" src srclink 2>/dev/null
check_exit "hardlinks (same inode) detected as same file" 2 $?

#####################################################################
section "21. timestamp ordering: utime survives if src has flags (BUG A regression)"
#####################################################################
# can't trigger real +i without a chattr-supporting fs.
# do a logic-level test: use python to mock os.utime and confirm
# it's called BEFORE set_flags.
python3 <<'PYEOF' 2>&1
import sys, os, tempfile
sys.path.insert(0, '/home/claude')
import fcloneattr as f

call_order = []

real_utime = os.utime
def trace_utime(*a, **kw):
    call_order.append('utime')
    return real_utime(*a, **kw)

real_set_flags = f.set_flags
def trace_set_flags(*a, **kw):
    call_order.append('set_flags')
    return real_set_flags(*a, **kw)

real_get_flags = f.get_flags
def fake_get_flags(p):
    # pretend src has non-zero flags so set_flags gets invoked
    if 'src' in str(p):
        return 0x10  # +i
    return 0  # dst flags = 0 (also non-None so step 0 logs)

with tempfile.TemporaryDirectory() as td:
    s = os.path.join(td, 'src'); d = os.path.join(td, 'dst')
    open(s, 'w').write('a'); open(d, 'w').write('b')
    os.utime = trace_utime
    f.set_flags = trace_set_flags
    f.get_flags = fake_get_flags
    sys.argv = ['fcloneattr', s, d]
    try:
        f.main()
    except SystemExit:
        pass

# both should appear, and utime should come first
assert 'utime' in call_order, f"utime never called: {call_order}"
assert 'set_flags' in call_order, f"set_flags never called: {call_order}"
u = call_order.index('utime')
sf = call_order.index('set_flags')
assert u < sf, f"BUG A regression! set_flags ran before utime: {call_order}"
print("PASS  utime ran before set_flags (BUG A fix verified)")
PYEOF
if [ $? -eq 0 ]; then
    PASS=$((PASS+1))
else
    FAIL=$((FAIL+1))
    FAILED_TESTS+=("BUG A regression test")
fi

#####################################################################
section "RESULTS"
#####################################################################
printf 'passed: %d\nfailed: %d\n' "$PASS" "$FAIL"
if [ ${#FAILED_TESTS[@]} -gt 0 ]; then
    printf '\nfailed tests:\n'
    for t in "${FAILED_TESTS[@]}"; do
        printf '  - %s\n' "$t"
    done
fi
exit $FAIL
