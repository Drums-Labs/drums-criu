#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
#
# criu restore --userns-remap: restore a tree whose root task is in its own
# user namespace ("0 A 65536", the layout of a Drums hardened slot) with
# other host ids ("0 B 65536"), and check from the host that
#   - every task and thread has the maps and creds of before, moved from A to B
#     (uid_map, gid_map, Uid, Gid and Groups of /proc/PID/task/TID/status),
#     including a thread with creds of its own and a nested user namespace
#     ("0 1000 1", whose host view moves too while its own map does not change),
#   - the ghost file a task held open is owned by B+uid,
#   - every file a task or thread creates after the restore is owned by B+id
#     where its twin from before the dump was A+id,
# for a private restore and for a request to a template server; that a restore
# without the option keeps A (so the checks can fail); and that a range that
# straddles an extent, a range that matches none, a tree without a user
# namespace of its own, overlapping ranges and the option on dump are refused.
#
# The directory the tree works in is outside the images: as Drums does with an
# env's upper layer, this script moves its owners from A to B before the
# restore.
#
# Run as root from this directory after building criu.

set -u
BASE=$(cd "$(dirname "$0")/../../.." && pwd)
CRIU=$BASE/criu/criu
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$HERE/output
A=${A:-300000}
B=${B:-500000}
N=5		# root, t1, t1's thread, t2, t2n
RES=0
TREE=

rm -rf "$OUT"
mkdir -p "$OUT/img"
# the tree's own files must be reachable by its unprivileged host ids, wherever this checkout is
FS=$(mktemp -d /tmp/userns-remap.XXXXXX)
chmod 755 "$FS"
mount --bind "$FS" "$FS"		# the root of the tree: pivot_root needs a mount point
mkdir "$FS/old" "$FS/proc" "$FS/tmpfs"
ln -s "$FS" "$OUT/fs"
fail() { echo "FAIL: $*"; RES=1; }
die() { echo "FAIL: $*"; stop; umount "$FS" 2>/dev/null; exit 1; }
stop() { [ -n "$TREE" ] && kill -9 "$TREE" 2>/dev/null; for _ in $(seq 100); do [ -n "$TREE" ] && kill -0 "$TREE" 2>/dev/null || break; sleep 0.05; done; TREE=; }
wait_files() { # PATTERN COUNT
	for _ in $(seq 200); do [ "$(ls "$FS" | grep -c "$1")" -ge "$2" ] && return 0; sleep 0.05; done
	return 1
}
shift_dir() { # FROM TO: the owners of fs/ move from FROM.. to TO..
	python3 -I - "$FS" "$1" "$2" <<'PY'
import os, stat, sys
d, a, b = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
for p in [d] + [os.path.join(d, n) for n in os.listdir(d)]:
    st = os.lstat(p)
    m = lambda x: x - a + b if a <= x < a + 65536 else x
    os.lchown(p, m(st.st_uid), m(st.st_gid))
    if not stat.S_ISLNK(st.st_mode):
        os.chmod(p, stat.S_IMODE(st.st_mode))      # chown cleared set-id bits
PY
}
restored_checks() { # NAME LOG
	[ -s "$OUT/rpid" ] || { fail "$1: no pidfile, see $2"; return; }
	TREE=$(cat "$OUT/rpid")
	python3 -I "$HERE/check.py" snap "$TREE" "$OUT/post-$1.json"
	python3 -I "$HERE/check.py" same "$OUT/pre.json" "$OUT/post-$1.json" $A $B || fail "$1: maps and creds"
	python3 -I "$HERE/check.py" ghost "$TREE" $B 1001 1001 || fail "$1: ghost file"
	python3 -I "$HERE/check.py" tmpfs "$TREE" $B 1001 1001 || fail "$1: tmpfs file"
	grep -q "userns remap: uid_map 0 $A 65536 -> 0 $B 65536" "$2" || fail "$1: no remap line in $2"
	touch "$OUT/fs/go"
	wait_files '^after-' $N || fail "$1: the tree wrote $(ls "$FS" | grep -c '^after-') of $N after-* files"
	python3 -I "$HERE/check.py" files "$OUT/fs" $A $B $N || fail "$1: owners of files made after the restore"
	stop
	rm -f "$OUT/fs/go" "$FS"/after-*
}

# static and inside its root: every file the tree maps must be reachable from its mount namespace
gcc -static -O2 -Wall -pthread -o "$FS/tree" "$HERE/tree.c" || die "build tree"
chown $A:$A "$FS"; chmod 1777 "$FS"
ERR=$FS/tree.err
touch "$ERR"; chmod 666 "$ERR"
"$FS/tree" $A "$FS" "$OUT/tree.pid" </dev/null >"$ERR" 2>&1 || die "start the tree: $(cat "$ERR")"
TREE=$(cat "$OUT/tree.pid")
wait_files '^before-' $N || die "the tree wrote $(ls "$FS" | grep -c '^before-') of $N before-* files: $(cat "$ERR")"
grep -q "0 *$A *65536" /proc/$TREE/uid_map || die "the tree is not in 0 $A 65536"
python3 -I "$HERE/check.py" snap "$TREE" "$OUT/pre.json"

$CRIU dump --userns-remap $A:$B:65536 -t "$TREE" -D "$OUT/img" -o dump-refused.log 2>"$OUT/dump-refused.out" && fail "dump took --userns-remap"
grep -q 'only valid on restore' "$OUT/dump-refused.out" "$OUT/img/dump-refused.log" || fail "dump with --userns-remap: no 'only valid on restore'"
$CRIU dump -t "$TREE" -D "$OUT/img" --nested-pidns -o dump.log -v4 || die "dump, see $OUT/img/dump.log"
TREE=
python3 -I "$HERE/check.py" owners "$FS" "$OUT/before-owners.json"
shift_dir $A $B

echo "== 1. private restore with --userns-remap $A:$B:65536"
rm -f "$OUT/rpid"
$CRIU restore -D "$OUT/img" --nested-pidns --root "$FS" --restore-detached --userns-remap $A:$B:65536 --pidfile "$OUT/rpid" -o r1.log -v4 \
	</dev/null || fail "private restore, see $OUT/img/r1.log: $(grep Error "$OUT/img/r1.log" | head -2)"
restored_checks private "$OUT/img/r1.log"

echo "== 2. private restore without the option (negative control)"
rm -f "$OUT/rpid"
$CRIU restore -D "$OUT/img" --nested-pidns --root "$FS" --restore-detached --pidfile "$OUT/rpid" -o r2.log -v4 </dev/null || fail "plain restore, see $OUT/img/r2.log"
if [ -s "$OUT/rpid" ]; then
	TREE=$(cat "$OUT/rpid")
	python3 -I "$HERE/check.py" snap "$TREE" "$OUT/post-plain.json"
	python3 -I "$HERE/check.py" same "$OUT/pre.json" "$OUT/post-plain.json" $A $A >/dev/null || fail "plain restore: not the dumped ids"
	python3 -I "$HERE/check.py" same "$OUT/pre.json" "$OUT/post-plain.json" $A $B >"$OUT/plain-vs-B.txt" && fail "plain restore passed the remap checks"
	echo "ok: without the option the tree keeps $A ($(tail -1 "$OUT/plain-vs-B.txt"))"
	stop
fi

echo "== 3. template server restore with --userns-remap $A:$B:65536"
SOCK=$OUT/tmpl.sock
setsid $CRIU restore --template-server "$SOCK" -D "$OUT/img" -o server.log -v4 --pidfile "$OUT/server.pid" </dev/null >"$OUT/server.out" 2>&1 &
for _ in $(seq 100); do [ -S "$SOCK" ] && [ -s "$OUT/server.pid" ] && break; sleep 0.1; done
[ -S "$SOCK" ] || die "no template server, see $OUT/img/server.log"
cat >"$OUT/client.py" <<'PY'
import array, socket, struct, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
s.connect(sys.argv[1])
s.sendmsg([b"\0".join(a.encode() for a in sys.argv[2:]) + b"\0"],
          [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [0, 1, 2]))])
d = s.recv(4)
sys.exit(0 if len(d) == 4 and struct.unpack("i", d)[0] == 0 else 1)
PY
rm -f "$OUT/rpid"
python3 -I "$OUT/client.py" "$SOCK" $CRIU restore -D "$OUT/img" --nested-pidns --root "$FS" --restore-detached --userns-remap $A:$B:65536 \
	--pidfile "$OUT/rpid" -o r3.log -v4 </dev/null || fail "template restore, see $OUT/img/r3.log: $(grep Error "$OUT/img/r3.log" | head -2)"
grep -q 'matches the template' "$OUT/img/r3.log" || fail "the restore was not served by the template server"
restored_checks template "$OUT/img/r3.log"
kill "$(cat "$OUT/server.pid")" 2>/dev/null

echo "== 4. refusals"
refused() { # NAME WORDS ARGS...
	local n=$1 w=$2; shift 2
	rm -f "$OUT/rpid"
	if $CRIU restore -D "$OUT/img" --nested-pidns --root "$FS" --restore-detached --pidfile "$OUT/rpid" -o "ref-$n.log" -v4 "$@" </dev/null 2>"$OUT/ref-$n.out"; then
		fail "$n: restored"; [ -s "$OUT/rpid" ] && { TREE=$(cat "$OUT/rpid"); stop; }
	elif grep -qs "$w" "$OUT/img/ref-$n.log" "$OUT/ref-$n.out"; then
		echo "ok: $n refused ($w)"
	else
		fail "$n: refused without '$w', see $OUT/img/ref-$n.log"
	fi
}
refused straddle 'straddles' --userns-remap $((A + 1)):$B:100
refused nomatch 'matches no uid_map extent' --userns-remap 7000000:$B:65536
refused gidonly-nomatch 'matches no gid_map extent' --userns-remap g:7000000:$B:65536
refused overlap 'overlaps another' --userns-remap $A:$B:65536 --userns-remap $((A + 10)):900000:10
refused zero 'want \[u:|g:\]FROM:TO:COUNT' --userns-remap $A:$B:0
refused toohigh 'want \[u:|g:\]FROM:TO:COUNT' --userns-remap $A:4294967200:65536

mkdir -p "$OUT/img-plain"
setsid sleep 1000 </dev/null >/dev/null 2>&1 &
SL=$!
$CRIU dump -t $SL -D "$OUT/img-plain" -o dump.log -v4 || fail "dump of a plain task"
if $CRIU restore -D "$OUT/img-plain" --restore-detached --userns-remap $A:$B:65536 -o r.log -v4 </dev/null 2>/dev/null; then
	fail "a tree without a user namespace was restored with --userns-remap"; pkill -9 -x -f 'sleep 1000'
elif grep -q 'has no user namespace of its own' "$OUT/img-plain/r.log"; then
	echo "ok: no-userns refused"
else
	fail "no-userns: refused without the reason, see $OUT/img-plain/r.log"
fi

umount "$FS"; rm -rf "$FS"
[ $RES -eq 0 ] && echo "PASS: userns-remap" || echo "FAIL: userns-remap"
exit $RES
