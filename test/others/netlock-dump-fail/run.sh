#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
#
# The network lock of a dump of a tree with its own net namespace.
#
# 1. A dump that fails before it locks the network must not unlock it.
#    The tree has a nested pid namespace (as the Chrome sandbox makes) and
#    is dumped without --nested-pidns, so the dump fails in
#    collect_pstree_ids(), before network_lock(). Before the fix its cleanup
#    ran the iptables unlock anyway, and "-D INPUT -j CRIU" failed with
#    "Bad rule (does a matching rule exist in that chain?)" for IPv4 and
#    IPv6: the last errors in the log, after the one that failed the dump.
# 2. A dump that fails after it locked the network (a post-dump action
#    script that fails) must still unlock it: no CRIU chain is left.
# 3. A dump with --leave-running locks and unlocks the network: no CRIU
#    chain is left, no iptables error.
# In every case the netfilter tables of the tree's net namespace are the
# same after the dump as before, and the tree is still running.
#
# Run as root from this directory after building criu. Needs unshare,
# nsenter, iptables-save and ip6tables-save.

set -u
BASE=$(cd "$(dirname "$0")/../../.." && pwd)
CRIU=${CRIU:-$BASE/criu/criu}
OUT=$(cd "$(dirname "$0")" && pwd)/output
NEG='Bad rule|iptables-restore exited|ip6tables-restore exited|iptables-restore: line'
RC=0

rm -rf "$OUT"
mkdir -p "$OUT"
fail() { echo "FAIL: $*"; RC=1; CASE_RC=1; }

# The tree: an init (a session leader) in new net and pid namespaces (no mount namespace: criu
# would have to dump a copy of the host's mounts), with lo up and one rule of its own in each table, and a child in a nested
# pid namespace when $1 = nested.
start_tree() {
	local nested=$1 pidf=$OUT/tree.pid
	rm -f "$pidf"
	setsid unshare --net --pid --fork setsid sh -c '
		ip link set lo up
		iptables -A INPUT -i lo -p tcp --dport 7 -j ACCEPT
		ip6tables -A INPUT -i lo -p tcp --dport 7 -j ACCEPT
		if [ "$1" = nested ]; then unshare --pid --fork sleep 1000 & fi
		sleep 1000 & wait' sh "$nested" </dev/null >"$OUT/tree.out" 2>&1 &
	local up=$!
	for _ in $(seq 100); do
		TREE=$(pgrep -P "$up" -x sh | head -1)
		[ -n "$TREE" ] && [ "$(pgrep -P "$TREE" | wc -l)" -ge 1 ] && break
		sleep 0.1
	done
	[ -n "$TREE" ] || { echo "no tree"; exit 1; }
	sleep 0.5
	UNSHARE=$up
}

stop_tree() {
	kill -9 "$UNSHARE" "$TREE" 2>/dev/null
	wait "$UNSHARE" 2>/dev/null
}

tables() {
	{ nsenter -t "$TREE" -n iptables-save; nsenter -t "$TREE" -n ip6tables-save; } | grep -v '^#' | sed 's/\[[0-9]*:[0-9]*\]//'
}

# check NAME: the tables are as before, no CRIU chain, no iptables error,
# the tree runs
check() {
	local name=$1 log=$2
	tables >"$OUT/$name.after"
	diff -u "$OUT/$name.before" "$OUT/$name.after" >"$OUT/$name.diff" || fail "$name: the netfilter tables changed, see $OUT/$name.diff"
	grep -q CRIU "$OUT/$name.after" && fail "$name: a CRIU chain or jump is left"
	grep -E "$NEG" "$log" >"$OUT/$name.iptables-errors" && fail "$name: iptables errors in $log: $(head -2 "$OUT/$name.iptables-errors" | tr '\n' ' ')"
	kill -0 "$TREE" 2>/dev/null || fail "$name: the tree is gone"
}

# 1. fails before the lock
CASE_RC=0
start_tree nested
tables >"$OUT/early.before"
mkdir -p "$OUT/early"
$CRIU dump -t "$TREE" -D "$OUT/early" -o dump.log -v4 >/dev/null 2>&1 && fail "early: the dump of a nested pid namespace without --nested-pidns passed"
L=$OUT/early/dump.log
grep -q "Can't dump nested pid namespace" "$L" || fail "early: the dump did not fail on the nested pid namespace, see $L"
grep -q "Lock network" "$L" && fail "early: the dump reached the network lock, the case is not tested"
check early "$L"
stop_tree
[ $CASE_RC -eq 0 ] && echo "PASS: early: a dump failed before the network lock left the tables alone"

# 2. fails after the lock
CASE_RC=0
start_tree plain
tables >"$OUT/late.before"
mkdir -p "$OUT/late"
cat >"$OUT/fail-post-dump.sh" <<'SH'
#!/bin/sh
[ "$CRTOOLS_SCRIPT_ACTION" = post-dump ] && exit 1
exit 0
SH
chmod +x "$OUT/fail-post-dump.sh"
$CRIU dump -t "$TREE" -D "$OUT/late" -o dump.log -v4 --action-script "$OUT/fail-post-dump.sh" >/dev/null 2>&1 && fail "late: the dump passed although post-dump failed"
L=$OUT/late/dump.log
grep -q "Lock network" "$L" || fail "late: no network lock in $L"
grep -q "Running post-dump scripts" "$L" || fail "late: the dump did not reach post-dump, see $L"
grep -q "Unlock network" "$L" || fail "late: no network unlock in $L"
check late "$L"
stop_tree
[ $CASE_RC -eq 0 ] && echo "PASS: late: a dump failed after the network lock unlocked it"

# 3. --leave-running
CASE_RC=0
start_tree plain
tables >"$OUT/alive.before"
mkdir -p "$OUT/alive"
$CRIU dump -t "$TREE" -D "$OUT/alive" -o dump.log -v4 --leave-running >/dev/null 2>&1 || fail "alive: dump --leave-running failed, see $OUT/alive/dump.log"
L=$OUT/alive/dump.log
grep -q "Unlock network" "$L" || fail "alive: no network unlock in $L"
check alive "$L"
stop_tree
[ $CASE_RC -eq 0 ] && echo "PASS: alive: dump --leave-running locked and unlocked the network"

[ $RC -eq 0 ] && echo "PASS: netlock-dump-fail" || echo "FAIL: netlock-dump-fail"
exit $RC
