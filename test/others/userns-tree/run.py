#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
#
# Check the tree of user namespaces that dump collects with --nested-pidns.
#
# nested: a tree with nested user namespaces (see userns_tree.c). Without
#   --nested-pidns, dump is refused as before and writes no userns image.
#   With it, dump writes a userns image for every user namespace; check
#   them. Then restore the images and check that the tasks have the same
#   pids, maps, setgroups and user and pid namespace relations.
# flat: a tree with a nested pid namespace and no nested user namespace.
#   Dump passes; check the userns image against the ids in the ids
#   images, then restore the tree.
#
# Run as root from this directory after building criu.

import fcntl
import glob
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time

BASE = os.path.abspath(os.path.join(os.path.dirname(__file__), '../../..'))
sys.path.insert(0, os.path.join(BASE, 'lib'))
import pycriu  # noqa: E402

CRIU = os.path.join(BASE, 'criu/criu')
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, 'output')

failed = []


def check(cond, what):
    print('%s: %s' % ('PASS' if cond else 'FAIL', what))
    if not cond:
        failed.append(what)


def start(mode):
    pidfile = os.path.join(OUT, mode + '.pids')
    p = subprocess.Popen([os.path.join(HERE, 'userns_tree'), mode, pidfile],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=open(os.path.join(OUT, mode + '.err'), 'w'),
                         start_new_session=True)
    for _ in range(100):
        if os.path.exists(pidfile):
            break
        if p.poll() is not None:
            sys.exit('%s tree failed, see output/%s.err' % (mode, mode))
        time.sleep(0.1)
    else:
        stop(p)
        sys.exit('%s tree did not start, see output/%s.err' % (mode, mode))
    with open(pidfile) as f:
        return p, json.load(f)


def stop(p):
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    p.wait()


def criu(action, d, *args):
    if os.path.exists(d):
        shutil.rmtree(d)
    os.makedirs(d)
    cmd = [CRIU, action, '-D', d, '-o', action + '.log', '-v4'] + list(args)
    ret = subprocess.call(cmd, stdin=subprocess.DEVNULL)
    with open(os.path.join(d, action + '.log')) as f:
        return ret, f.read()


def load(path):
    with open(path, 'rb') as f:
        return pycriu.images.load(f)['entries']


def load_userns(d):
    ret = {}
    for path in glob.glob(os.path.join(d, 'userns-*.img')):
        uid = int(re.search(r'userns-(\d+)\.img', path).group(1))
        ret[uid] = load(path)[0]
    return ret


def added_ns(log):
    # "Add <type> ns <id> pid <pid>": the first task seen in a namespace
    ret = {}
    for t, i, p in re.findall(r'Add (\w+) ns (\d+) pid (\d+)', log):
        ret.setdefault(t, {})[int(i)] = int(p)
    return ret


NS_GET_USERNS = 0xb701
NS_GET_PARENT = 0xb702


def ns_snapshot(pids):
    # Per task: maps, setgroups, and its user and pid namespaces, their
    # owners and parents, named by the order the walk meets them
    labels = {}

    def label(fd):
        return labels.setdefault(os.fstat(fd).st_ino, len(labels))

    def rel(fd, req):
        try:
            nfd = fcntl.ioctl(fd, req)
        except OSError:
            return '-'
        try:
            return label(nfd)
        finally:
            os.close(nfd)

    ret = []
    for t in sorted(pids):
        pid = pids[t]
        line = [t]
        for name in ('uid_map', 'gid_map', 'setgroups'):
            with open('/proc/%d/%s' % (pid, name)) as f:
                line.append(' '.join(f.read().split()))
        for name in ('user', 'pid'):
            fd = os.open('/proc/%d/ns/%s' % (pid, name), os.O_RDONLY)
            try:
                line.append('%s=%d/p%s' % (name, label(fd), rel(fd, NS_GET_PARENT)))
                if name == 'pid':
                    line.append('o%s' % rel(fd, NS_GET_USERNS))
            finally:
                os.close(fd)
        ret.append(' '.join(str(x) for x in line))
    return ret


def ext(m):
    return [(e['first'], e['lower_first'], e['count']) for e in m]


def owned(e):
    return sorted(e.get('owned_pidns_ids', [])), \
        sorted((o['type'], o['id']) for o in e.get('owned_ns', []))


def test_nested():
    p, pids = start('nested')
    d = os.path.join(OUT, 'nested')
    try:
        ret, log = criu('dump', d + '-old', '-t', str(pids['R']))
        check(ret != 0 and "Can't dump nested user namespace for" in log,
              'nested: without --nested-pidns, refused as before')
        check(not glob.glob(os.path.join(d + '-old', 'userns-*.img')), 'nested: no userns image without the option')
        alive = all(os.path.exists('/proc/%d' % pid) for pid in pids.values())
        check(alive, 'nested: the tree runs on after the refused dump')

        before = ns_snapshot(pids)
        with open(os.path.join(OUT, 'nested-before.txt'), 'w') as f:
            f.write('\n'.join(before) + '\n')

        ret, log = criu('dump', d, '-t', str(pids['R']), '--nested-pidns')
        check(ret == 0, 'nested: dump passes')
        check('Dumped 5 nested user namespaces' in log, 'nested: the 5 nested user namespaces are dumped')
        if ret:
            return
        p.wait()

        add = added_ns(log)
        uns = load_userns(d)
        check(len(uns) == 6, 'nested: 6 userns images (%d)' % len(uns))

        by_pid = {}
        for i, pid in add['user'].items():
            by_pid[pid] = i
        criu_pid = [pid for pid in add['user'].values() if pid not in pids.values()]
        top = by_pid[criu_pid[0]] if criu_pid else by_pid[pids['R']]
        ua, ub, uc, uf2 = (by_pid[pids[t]] for t in ('A1', 'A2', 'C', 'F'))
        uf1 = uns.get(uf2, {}).get('parent_id')
        check(uf1 is not None and uf1 not in add['user'],
              'nested: UF1 (no task) has an id of its own (%s)' % uf1)

        expect = {
            top: (None, 0, True, [(0, 0, 4294967295)], [(0, 0, 4294967295)]),
            ua: (top, 1000, False, [(0, 1000, 1)], [(0, 1000, 1)]),
            ub: (top, 0, True, [(0, 100000, 65536)], [(0, 200000, 65536)]),
            uc: (ub, 5, True, [(0, 1000, 10)], [(0, 2000, 10)]),
            uf1: (top, 0, True, [(0, 300000, 1000)], [(0, 400000, 1000)]),
            uf2: (uf1, 7, False, [(0, 7, 1)], [(0, 7, 1)]),
        }
        names = {top: 'top', ua: 'UA', ub: 'UB', uc: 'UC', uf1: 'UF1', uf2: 'UF2'}
        for i, (parent, owner, sg, um, gm) in expect.items():
            e = uns.get(i)
            n = names[i]
            if e is None:
                check(False, 'nested: %s has an image' % n)
                continue
            got = (e.get('parent_id'), e.get('owner_uid'), e.get('setgroups_allowed'),
                   ext(e.get('uid_map', [])), ext(e.get('gid_map', [])))
            check(got == (parent, owner, sg, um, gm),
                  'nested: %s parent, owner, setgroups, maps %s' % (n, got))
            line = re.search(r'User namespace %d: parent %s, owner %d, setgroups %s, uid_map (.*), gid_map (.*), owns'
                             % (i, parent if parent else '-', owner, 'allow' if sg else 'deny'), log)
            check(line is not None, 'nested: %s has a log line' % n)

        # The pid namespace of D is owned by UC, all the others by the top one
        pidns_d = [i for i, pid in add['pid'].items() if pid == pids['D']]
        others = sorted((t, i) for t, ids in add.items() if t not in ('user', 'pid') for i in ids)
        root_pidns = sorted(i for i in add['pid'] if i not in pidns_d)
        check(len(pidns_d) == 1 and owned(uns[uc]) == (pidns_d, []), 'nested: UC owns the pid namespace of D %s'
              % (owned(uns[uc]),))
        check(owned(uns[top]) == (root_pidns, others), 'nested: the top one owns the other namespaces %s'
              % (owned(uns[top]),))
        check(set(t for t, _ in others) >= {'net', 'mnt', 'ipc', 'uts', 'cgroup'},
              'nested: other namespaces include net, mnt, ipc, uts, cgroup (%s)' % sorted(set(t for t, _ in others)))
        for i in (ua, ub, uf1, uf2):
            check(owned(uns[i]) == ([], []), 'nested: %s owns nothing' % names[i])

        out = subprocess.run([sys.executable, '-m', 'crit', 'x', d, 'userns'], capture_output=True, text=True,
                             env=dict(os.environ, PYTHONPATH=os.path.join(BASE, 'lib') + ':' +
                                      os.path.join(BASE, 'crit')))
        with open(os.path.join(OUT, 'nested-crit-x-userns.txt'), 'w') as f:
            f.write(out.stdout + out.stderr)
        check(out.returncode == 0 and out.stdout.count('userns ') == 6, "nested: 'crit x userns' shows 6")

        ret = subprocess.call([CRIU, 'restore', '-D', d, '-o', 'restore.log', '-v4', '-d', '--nested-pidns'],
                              stdin=subprocess.DEVNULL)
        check(ret == 0, 'nested: restore of the images passes')
        if ret:
            return
        alive = all(os.path.exists('/proc/%d' % pid) for pid in pids.values())
        check(alive, 'nested: the restored tree has the same pids')
        if alive:
            after = ns_snapshot(pids)
            with open(os.path.join(OUT, 'nested-after.txt'), 'w') as f:
                f.write('\n'.join(after) + '\n')
            check(after == before, 'nested: the restored tasks have the same maps, setgroups and namespaces')
        os.killpg(pids['R'], signal.SIGKILL)
    finally:
        stop(p)


def test_flat():
    p, pids = start('flat')
    d = os.path.join(OUT, 'flat')
    try:
        ret, log = criu('dump', d, '-t', str(pids['R']), '--nested-pidns')
        check(ret == 0, 'flat: dump passes')
        if ret:
            return
        p.wait()
        uns = load_userns(d)
        ids = {t: load(os.path.join(d, 'ids-%d.img' % pid))[0] for t, pid in pids.items()}
        top = ids['R']['user_ns_id']
        check(list(uns) == [top], 'flat: one userns image, the one of the root task')
        e = uns.get(top, {})
        check(('parent_id' not in e, e.get('owner_uid'), e.get('setgroups_allowed'), ext(e.get('uid_map', [])))
              == (True, 0, True, [(0, 0, 4294967295)]), 'flat: no parent, owner 0, setgroups allow, full map')
        pidns = sorted({ids['R']['pid_ns_id'], ids['Y']['pid_ns_id']})
        check(ids['X'].get('pid_for_children_ns_id') == ids['Y']['pid_ns_id'], 'flat: X makes its children in Y')
        others = sorted((k[:-6], v) for k, v in ids['R'].items()
                        if k.endswith('_ns_id') and k not in ('pid_ns_id', 'user_ns_id', 'pid_for_children_ns_id'))
        check(owned(e) == (pidns, others), 'flat: owns %s, the ids images have %s' % (owned(e), (pidns, others)))

        ret = subprocess.call([CRIU, 'restore', '-D', d, '-o', 'restore.log', '-v4', '-d', '--nested-pidns'],
                              stdin=subprocess.DEVNULL)
        check(ret == 0, 'flat: restore of the images passes')
        alive = all(os.path.exists('/proc/%d' % pid) for pid in pids.values())
        check(alive, 'flat: the restored tree has the same pids')
        if ret == 0:
            os.killpg(pids['R'], signal.SIGKILL)
    finally:
        stop(p)


def main():
    if os.path.exists(OUT):
        shutil.rmtree(OUT)
    os.makedirs(OUT)
    test_nested()
    test_flat()
    if failed:
        print('%d checks FAILED' % len(failed))
        sys.exit(1)
    print('All checks PASS')


main()
