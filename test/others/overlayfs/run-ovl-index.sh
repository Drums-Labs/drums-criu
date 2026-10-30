#!/bin/bash
#
# Inotify watches on overlayfs resolved without walking the whole overlay.
#
# The layout is the one of a Drums slot: a read-only lower directory on the
# host disk, upper and work on a tmpfs, so overlayfs gives lower inodes the
# lower fsid in the high bits (xino) and upper-only inodes their tmpfs number.
# A task watches the merged root (the mountpoint itself), a lower directory,
# an upper-only directory, and an upper-only directory of a second overlay
# mount of the same lower layer.
#
# Each dump runs with CRIU_OVL_INDEX_CACHE (the persistent lower index).  The
# cache is written by a dump of a first overlay with another upper (another
# slot) at the same path; no dump of the slot under test may fall back to the
# full walk of the merged tree ("full walk" / "overlay index: building").
# Cases:
#   warm:   the cache file exists (written by an earlier dump), the lookup by
#           file handle is off (CRIU_OVL_HANDLE=0): cache file + upper index
#   nocache: CRIU_OVL_INDEX_CACHE names a file that does not exist and cannot
#            be written (its directory is missing): every watch must be resolved
#            without the walk, from the watch's own overlay file handle
# After the last dump the task is restored and every watch must still deliver
# an event.
#
# Usage: run-ovl-index.sh [--files N]   (N lower files, default 20000)

set -eu

SCRIPT_DIR=$(dirname "$(readlink -f "$0")")
CRIU="${CRIU:-${SCRIPT_DIR}/../../../criu/criu}"
NFILES=20000
[ "${1:-}" = "--files" ] && NFILES=$2
T=$(mktemp -d /var/tmp/ovl-index.XXXXXX)
PROC_PID=""
FAIL=0

cleanup() {
	[ -n "${PROC_PID}" ] && kill -9 "${PROC_PID}" > /dev/null 2>&1 || true
	umount "$T/merged2" 2> /dev/null || true
	umount "$T/merged" 2> /dev/null || true
	umount "$T/up" 2> /dev/null || true
	rm -rf "$T"
}
trap cleanup EXIT

fail() {
	echo "FAIL: $*"
	FAIL=1
}

# lower: a tree large enough that a walk is visible in the log timestamps
mkdir -p "$T/lower/etc" "$T/lower/a/b" "$T/lower/big" "$T/merged" "$T/merged2" "$T/up"
for d in $(seq 0 99); do mkdir "$T/lower/big/$d"; done
for i in $(seq 1 "$NFILES"); do : > "$T/lower/big/$((i % 100))/f$i"; done
: > "$T/lower/etc/hosts"
mount -t tmpfs tmpfs "$T/up"
mkdir -p "$T/up/u0" "$T/up/w0" "$T/up/u1" "$T/up/w1" "$T/up/u2" "$T/up/w2"
cc -Wall -o "$T/inotify_multi" "${SCRIPT_DIR}/inotify_multi.c"

start() { # watched paths...
	setsid bash -c 'echo $$ > "$0/pid"; exec "$0/inotify_multi" "$@"' "$T" "$@" < /dev/null > "$T/out" 2>&1 &
	sleep 1
	PROC_PID=$(cat "$T/pid")
	[ "$(grep -c '^WATCH' "$T/out")" = $# ] || { cat "$T/out"; echo "FAIL: watches not set"; exit 1; }
}

# 1. the cache file is written by a dump of another "slot": an overlay of the
#    same lower layer at the same path with its own upper (u0), as the first
#    slot of a host writes it for all the others
mount -t overlay overlay -o "lowerdir=$T/lower,upperdir=$T/up/u0,workdir=$T/up/w0" "$T/merged"
start "$T/merged/a/b"
walked() { grep -E "full walk|overlay index: building" "$1"; }

dump() { # name cachefile [--leave-running]
	local n=$1 c=$2
	shift 2
	mkdir -p "$T/img-$n"
	if ! CRIU_OVL_INDEX_CACHE="$c" $CRIU dump -D "$T/img-$n" -o dump.log -t "$PROC_PID" --shell-job -v4 "$@"; then
		tail -20 "$T/img-$n/dump.log"
		fail "dump $n"
		return 1
	fi
	grep -E "overlay index|overlay handle" "$T/img-$n/dump.log" | grep -v " hit ino " | sed "s/^/  [$n] /" || true
}

# (CRIU_OVL_HANDLE=0: no lookup by file handle, so the walk runs and writes the cache)
CRIU_OVL_HANDLE=0 dump build "$T/cache.bin"
PROC_PID=""
umount "$T/merged"
[ -s "$T/cache.bin" ] || { echo "FAIL: the first dump wrote no cache file"; exit 1; }

# the slot under test: same path, its own upper (u1), and a second overlay
# mount of the same lower (u2)
mount -t overlay overlay -o "lowerdir=$T/lower,upperdir=$T/up/u1,workdir=$T/up/w1" "$T/merged"
mount -t overlay overlay -o "lowerdir=$T/lower,upperdir=$T/up/u2,workdir=$T/up/w2" "$T/merged2"
mkdir "$T/merged/newdir" "$T/merged2/newdir2"
touch "$T/merged/etc/copied-up"      # copies etc up: a merged directory with a lower origin
start "$T/merged" "$T/merged/a/b" "$T/merged/etc" "$T/merged/newdir" "$T/merged2/newdir2"

# 2. warm cache, without the lookup by file handle (cache file + upper index): no walk
CRIU_OVL_HANDLE=0 dump warm "$T/cache.bin" --leave-running
if walked "$T/img-warm/dump.log" > /dev/null; then
	fail "warm: the dump fell back to the full walk:"
	walked "$T/img-warm/dump.log"
fi

# 3. no cache at all (a file that cannot be created): no walk; then restore
dump nocache "$T/no-such-dir/none.bin"
if walked "$T/img-nocache/dump.log" > /dev/null; then
	fail "nocache: the dump fell back to the full walk:"
	walked "$T/img-nocache/dump.log"
fi
PROC_PID_DUMPED=$PROC_PID
PROC_PID=""
if ! $CRIU restore -d -D "$T/img-nocache" -o restore.log --shell-job -v4; then
	tail -20 "$T/img-nocache/restore.log"
	echo "FAIL: restore"
	exit 1
fi
PROC_PID=$PROC_PID_DUMPED
sleep 1
: > "$T/out.mark"
touch "$T/merged/r1" "$T/merged/a/b/r2" "$T/merged/etc/r3" "$T/merged/newdir/r4" "$T/merged2/newdir2/r5"
sleep 1
for f in r1 r2 r3 r4 r5; do
	grep -q "^EV [0-9]* [0-9a-f]* $f\$" "$T/out" || fail "restored task got no event for $f"
done
kill -0 "$PROC_PID" || fail "restored task is not running"

if [ $FAIL = 0 ]; then
	echo "PASS: overlay watches resolved without the full walk; events delivered after restore"
	exit 0
fi
exit 1
