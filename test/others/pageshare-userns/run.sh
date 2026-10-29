#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
#
# Restore a tree with nested user namespaces through the template server
# (restore --template-server). The child of the server that serves a
# request reads the images directory to check it before the restore, so
# the restore must not depend on the offset of that directory.
#
# The tree is the one of zdtm/static/userns_chrome01 (the namespaces of the
# Chrome sandbox, with a user namespace that holds no task). It is dumped
# with --nested-pidns, restored by a request to a template server, and then
# checks itself: its namespaces must be the same as before.
#
# Run as root from this directory after building criu and the zdtm test.

set -u
BASE=$(cd "$(dirname "$0")/../../.." && pwd)
CRIU=$BASE/criu/criu
ST=$BASE/test/zdtm/static
OUT=$(cd "$(dirname "$0")" && pwd)/output
T=userns_chrome01

rm -rf "$OUT"
mkdir -p "$OUT/img"
fail() { echo "FAIL: $*"; [ -n "${SRV:-}" ] && kill "$SRV" 2>/dev/null; [ -f "$OUT/$T.pid" ] && kill -9 "$(cat "$OUT/$T.pid")" 2>/dev/null; exit 1; }

make -C "$ST" --no-print-directory $T >/dev/null || fail "build $T"
(cd "$ST" && ./$T --pidfile="$OUT/$T.pid" --outfile="$OUT/$T.out") || fail "start $T, see $OUT/$T.out"
PID=$(cat "$OUT/$T.pid")

$CRIU dump -t "$PID" -D "$OUT/img" --nested-pidns -o dump.log -v4 || fail "dump, see $OUT/img/dump.log"
ls "$OUT/img" | grep -q '^userns-' || fail "no userns image"

SOCK=$OUT/tmpl.sock
setsid $CRIU restore --template-server "$SOCK" -D "$OUT/img" -o server.log -v4 --pidfile "$OUT/server.pid" \
	</dev/null >"$OUT/server.out" 2>&1 &
for _ in $(seq 100); do [ -S "$SOCK" ] && [ -s "$OUT/server.pid" ] && break; sleep 0.1; done
[ -S "$SOCK" ] || fail "no template server, see $OUT/img/server.log"
SRV=$(cat "$OUT/server.pid")

# A template request: the restore command line and the stdio of the client
cat >"$OUT/client.py" <<'PY'
import array, socket, struct, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
s.connect(sys.argv[1])
s.sendmsg([b"\0".join(a.encode() for a in sys.argv[2:]) + b"\0"],
          [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [0, 1, 2]))])
d = s.recv(4)
sys.exit(0 if len(d) == 4 and struct.unpack("i", d)[0] == 0 else 1)
PY
python3 -I "$OUT/client.py" "$SOCK" $CRIU restore -D "$OUT/img" --nested-pidns --restore-detached -o restore.log -v4 </dev/null
RC=$?
kill "$SRV"; SRV=
grep -q 'matches the template' "$OUT/img/restore.log" || fail "the restore was not served by the template server"
[ $RC -eq 0 ] || fail "template restore, see $OUT/img/restore.log: $(grep Error "$OUT/img/restore.log" | head -2)"

kill -TERM "$PID"
for _ in $(seq 100); do kill -0 "$PID" 2>/dev/null || break; sleep 0.1; done
grep -q PASS "$OUT/$T.out" || fail "the tree changed, see $OUT/$T.out"
echo "PASS: $T restored by the template server"
