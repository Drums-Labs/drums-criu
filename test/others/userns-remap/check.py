#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Host-side checks of userns-remap (run as root).

  check.py snap ROOTPID OUT.json      the tree of ROOTPID as seen from the host: for every task and thread,
                                      keyed by its pid inside the tree, the Uid, Gid and Groups lines of its
                                      status and its uid_map and gid_map
  check.py same PRE.json POST.json A B
                                      POST is PRE with host ids A.. moved to B..: every map extent and every
                                      id of every task and thread (in-namespace creds unchanged)
  check.py files DIR A B N            DIR has N before-* and N after-* files and, for every name, the owner of
                                      after-NAME minus B equals the owner of before-NAME (as dumped) minus A
                                      (DIR/before-owners.json, written by `owners`)
  check.py owners DIR OUT.json        the owners of DIR/before-* now
  check.py tmpfs ROOTPID BASE UID GID /tmpfs/t1-file of the tree (on the tmpfs CRIU dumped and restored)
                                      is owned by BASE+UID:BASE+GID
  check.py ghost ROOTPID BASE UID GID the open unlinked file (fd 10 of a task of the tree) is owned by
                                      BASE+UID:BASE+GID
"""
import json
import os
import sys


def tree(root):
    out, todo = [], [str(root)]
    while todo:
        p = todo.pop()
        out.append(p)
        for t in os.listdir(f"/proc/{p}/task"):
            try:
                todo.extend(open(f"/proc/{p}/task/{t}/children").read().split())
            except FileNotFoundError:
                pass
    return out


def status(path):
    d = {}
    for line in open(path):
        k, _, v = line.partition(":")
        d[k] = v.split()
    return d


def snap(root):
    rec = {}
    for p in tree(root):
        for t in sorted(os.listdir(f"/proc/{p}/task"), key=int):
            s = status(f"/proc/{p}/task/{t}/status")
            key = f"{status(f'/proc/{p}/status')['NSpid'][-1]}.{s['NSpid'][-1]}"
            rec[key] = {
                "comm": s["Name"][0] if s.get("Name") else "",
                "Uid": [int(x) for x in s["Uid"]], "Gid": [int(x) for x in s["Gid"]],
                "Groups": [int(x) for x in s.get("Groups", [])],
                "uid_map": [[int(x) for x in l.split()] for l in open(f"/proc/{p}/task/{t}/uid_map")],
                "gid_map": [[int(x) for x in l.split()] for l in open(f"/proc/{p}/task/{t}/gid_map")],
            }
    return rec


def mv(x, a, b):
    return x - a + b if a <= x < a + 65536 else x


def same(pre, post, a, b):
    bad = []
    if sorted(pre) != sorted(post):
        bad.append(f"tasks differ: {sorted(pre)} vs {sorted(post)}")
    for k in sorted(set(pre) & set(post)):
        p, q = pre[k], post[k]
        for f in ("Uid", "Gid", "Groups"):
            want = [mv(x, a, b) for x in p[f]]
            if q[f] != want:
                bad.append(f"{k} {f}: {q[f]}, want {want} (before: {p[f]})")
        for f in ("uid_map", "gid_map"):
            want = [[e[0], mv(e[1], a, b), e[2]] for e in p[f]]
            if q[f] != want:
                bad.append(f"{k} {f}: {q[f]}, want {want} (before: {p[f]})")
    return bad


def main():
    c = sys.argv[1]
    if c == "snap":
        json.dump(snap(int(sys.argv[2])), open(sys.argv[3], "w"), indent=1, sort_keys=True)
        return 0
    if c == "same":
        pre, post = json.load(open(sys.argv[2])), json.load(open(sys.argv[3]))
        bad = same(pre, post, int(sys.argv[4]), int(sys.argv[5]))
        for x in bad:
            print("MISMATCH", x)
        print(f"{len(post)} tasks and threads compared, {len(bad)} mismatches")
        return 1 if bad else 0
    if c == "owners":
        d = sys.argv[2]
        json.dump({n: [os.lstat(os.path.join(d, n)).st_uid, os.lstat(os.path.join(d, n)).st_gid]
                   for n in os.listdir(d) if n.startswith("before-")}, open(sys.argv[3], "w"), indent=1, sort_keys=True)
        return 0
    if c == "files":
        d, a, b, n = sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
        before = json.load(open(os.path.join(os.path.dirname(d.rstrip("/")), "before-owners.json")))
        bad = []
        if len(before) != n:
            bad.append(f"{len(before)} before-* files, want {n}")
        for name, (u, g) in sorted(before.items()):
            after = os.path.join(d, "after-" + name[len("before-"):])
            if not os.path.exists(after):
                bad.append(f"{after} missing")
                continue
            st = os.lstat(after)
            want = (u - a + b, g - a + b)
            ok = (st.st_uid, st.st_gid) == want
            print(f"{'ok' if ok else 'MISMATCH'} {os.path.basename(after)} {st.st_uid}:{st.st_gid} (before-* as dumped {u}:{g}, want {want[0]}:{want[1]})")
            if not ok:
                bad.append(after)
        print(f"{len(before)} files compared, {len(bad)} mismatches")
        return 1 if bad else 0
    if c == "tmpfs":
        root, base, uid, gid = int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
        st = os.lstat(f"/proc/{root}/root/tmpfs/t1-file")
        ok = (st.st_uid, st.st_gid) == (base + uid, base + gid)
        print(f"{'ok' if ok else 'MISMATCH'} tmpfs /tmpfs/t1-file {st.st_uid}:{st.st_gid}, want {base + uid}:{base + gid}")
        return 0 if ok else 1
    if c == "ghost":
        root, base, uid, gid = int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
        found = [p for p in tree(root) if os.path.exists(f"/proc/{p}/fd/10") and os.readlink(f"/proc/{p}/fd/10").endswith("(deleted)")]
        if len(found) != 1:
            print(f"MISMATCH ghost: {len(found)} tasks hold it")
            return 1
        st = os.stat(f"/proc/{found[0]}/fd/10")
        ok = (st.st_uid, st.st_gid) == (base + uid, base + gid)
        print(f"{'ok' if ok else 'MISMATCH'} ghost {os.readlink(f'/proc/{found[0]}/fd/10')} {st.st_uid}:{st.st_gid}, want {base + uid}:{base + gid}")
        return 0 if ok else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
