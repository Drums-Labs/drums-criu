#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
#
# A template server is run with a low oom_score_adj, so that the OOM killer
# takes restored tasks before it. The restored tasks must not inherit that
# protection: a task whose image has oom_score_adj 0 gets the value of the
# client that asked for the restore, as with a restore criu runs itself.
#
# The tree is zdtm/static/env00 (one task, oom_score_adj 0 at dump). The
# server runs at -900, the client at 300; the restored task must read 300.
#
# Run as root from this directory after building criu.
# Usage: run.sh [CRIU]   (default: the criu of this tree)

set -u
BASE=$(cd "$(dirname "$0")/../../.." && pwd)
CRIU=${1:-$BASE/criu/criu}
ST=$BASE/test/zdtm/static
OUT=$(cd "$(dirname "$0")" && pwd)/output
T=env00
SRV_ADJ=-900
CLI_ADJ=300

rm -rf "$OUT"
mkdir -p "$OUT/img"
fail() { echo "FAIL: $*"; [ -n "${SRV:-}" ] && kill "$SRV" 2>/dev/null; [ -f "$OUT/$T.pid" ] && kill -9 "$(cat "$OUT/$T.pid")" 2>/dev/null; exit 1; }

make -C "$ST" --no-print-directory $T >/dev/null || fail "build $T"
(cd "$ST" && ./$T --pidfile="$OUT/$T.pid" --outfile="$OUT/$T.out" --envname=ENV_00_TEST) || fail "start $T, see $OUT/$T.out"
PID=$(cat "$OUT/$T.pid")
[ "$(cat /proc/$PID/oom_score_adj)" = 0 ] || fail "the test task does not start at oom_score_adj 0"

$CRIU dump -t "$PID" -D "$OUT/img" -o dump.log -v4 || fail "dump, see $OUT/img/dump.log"

SOCK=$OUT/tmpl.sock
setsid sh -c 'echo "$0" > /proc/self/oom_score_adj && exec "$@"' $SRV_ADJ \
	$CRIU restore --template-server "$SOCK" -D "$OUT/img" -o server.log -v4 --pidfile "$OUT/server.pid" \
	</dev/null >"$OUT/server.out" 2>&1 &
for _ in $(seq 100); do [ -S "$SOCK" ] && [ -s "$OUT/server.pid" ] && break; sleep 0.1; done
[ -S "$SOCK" ] || fail "no template server, see $OUT/img/server.log"
SRV=$(cat "$OUT/server.pid")
[ "$(cat /proc/$SRV/oom_score_adj)" = $SRV_ADJ ] || fail "the server is not at oom_score_adj $SRV_ADJ"

cat >"$OUT/client.py" <<'PY'
import array, socket, struct, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
s.connect(sys.argv[1])
s.sendmsg([b"\0".join(a.encode() for a in sys.argv[2:]) + b"\0"],
          [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [0, 1, 2]))])
d = s.recv(4)
sys.exit(0 if len(d) == 4 and struct.unpack("i", d)[0] == 0 else 1)
PY
sh -c 'echo "$0" > /proc/self/oom_score_adj && exec "$@"' $CLI_ADJ \
	python3 -I "$OUT/client.py" "$SOCK" $CRIU restore -D "$OUT/img" --restore-detached -o restore.log -v4 \
	--pidfile "$OUT/restored.pid" </dev/null
RC=$?
kill "$SRV"; SRV=
grep -q 'matches the template' "$OUT/img/restore.log" || fail "the restore was not served by the template server"
[ $RC -eq 0 ] || fail "template restore, see $OUT/img/restore.log: $(grep Error "$OUT/img/restore.log" | head -2)"
GOT=$(cat /proc/$PID/oom_score_adj)
kill -TERM "$PID"
for _ in $(seq 100); do kill -0 "$PID" 2>/dev/null || break; sleep 0.1; done
grep -q PASS "$OUT/$T.out" || fail "the test task failed after the restore, see $OUT/$T.out"
[ "$GOT" = $CLI_ADJ ] || fail "the restored task has oom_score_adj $GOT, want the client's $CLI_ADJ (server $SRV_ADJ)"
echo "PASS: the restored task has the client's oom_score_adj $GOT, not the server's $SRV_ADJ"
