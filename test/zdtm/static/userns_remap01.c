#include <errno.h>
#include <grp.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc = "Check that restore --userns-remap moves the host ids of the root user namespace and keeps the creds inside it";
const char *test_author = "Sahil Jagtap <sahil.jagtap45@gmail.com>";

/*
 * The uns flavor maps uids "0 20000 20000" and "100000 200000 50000" and gids
 * "0 400000 50000" and "50000 500000 100000" (zdtm/lib/ns.c). The .desc restores
 * with --userns-remap u:200000:1200000:50000 and g:500000:1500000:100000, so the
 * second extents move by 1000000 and the first ones (where the files of the
 * test harness belong) stay. A child with ids in the moved extents and a thread
 * of it with creds of its own must keep the same creds inside the namespace.
 */

#define SHIFT 1000000

struct ext {
	unsigned int first, lower, count;
};

static int read_map(const char *f, struct ext *e, int max)
{
	FILE *fp = fopen(f, "r");
	int n = 0;

	if (!fp)
		return -1;
	while (n < max && fscanf(fp, "%u %u %u", &e[n].first, &e[n].lower, &e[n].count) == 3)
		n++;
	fclose(fp);
	return n;
}

static int ids(pid_t pid, pid_t tid, const char *key, unsigned int *v, int max)
{
	char p[64], line[512];
	FILE *fp;
	int n = 0;

	snprintf(p, sizeof(p), "/proc/%d/task/%d/status", pid, tid);
	fp = fopen(p, "r");
	if (!fp)
		return -1;
	while (fgets(line, sizeof(line), fp)) {
		char *s, *e;

		if (strncmp(line, key, strlen(key)) || line[strlen(key)] != ':')
			continue;
		s = line + strlen(key) + 1;
		while (n < max) {
			unsigned long x = strtoul(s, &e, 10);

			if (e == s)
				break;
			v[n++] = x;
			s = e;
		}
	}
	fclose(fp);
	return n;
}

static int thread_tid;

static void *thr(void *arg)
{
	if (syscall(SYS_setresgid, 50010, 50011, 50012) || syscall(SYS_setresuid, 100010, 100011, 100012))
		_exit(3);
	__atomic_store_n(&thread_tid, syscall(SYS_gettid), __ATOMIC_SEQ_CST);
	while (1)
		pause();
	return NULL;
}

/* the creds of pid/tid: Uid (4), Gid (4) and Groups */
struct creds {
	unsigned int uid[4], gid[4], groups[8];
	int ngroups;
};

static int get_creds(pid_t pid, pid_t tid, struct creds *c)
{
	if (ids(pid, tid, "Uid", c->uid, 4) != 4 || ids(pid, tid, "Gid", c->gid, 4) != 4)
		return -1;
	c->ngroups = ids(pid, tid, "Groups", c->groups, 8);
	return c->ngroups < 0 ? -1 : 0;
}

static int check_maps(struct ext *u0, int nu, struct ext *g0, int ng, int shift)
{
	struct ext u[8], g[8];
	int i;

	if (read_map("/proc/self/uid_map", u, 8) != nu || read_map("/proc/self/gid_map", g, 8) != ng) {
		fail("a different number of map extents");
		return -1;
	}
	for (i = 0; i < nu; i++) {
		unsigned int want = u0[i].lower + (u0[i].first == 100000 ? shift : 0);

		if (u[i].first != u0[i].first || u[i].count != u0[i].count || u[i].lower != want) {
			fail("uid_map extent %u %u %u, want %u %u %u", u[i].first, u[i].lower, u[i].count, u0[i].first, want, u0[i].count);
			return -1;
		}
	}
	for (i = 0; i < ng; i++) {
		unsigned int want = g0[i].lower + (g0[i].first == 50000 ? shift : 0);

		if (g[i].first != g0[i].first || g[i].count != g0[i].count || g[i].lower != want) {
			fail("gid_map extent %u %u %u, want %u %u %u", g[i].first, g[i].lower, g[i].count, g0[i].first, want, g0[i].count);
			return -1;
		}
	}
	return 0;
}

int main(int argc, char **argv)
{
	struct ext u0[8], g0[8];
	struct creds c0[2], c1[2];
	int nu, ng, p[2], i;
	pid_t pid, tid;

	test_init(argc, argv);

	nu = read_map("/proc/self/uid_map", u0, 8);
	ng = read_map("/proc/self/gid_map", g0, 8);
	if (nu != 2 || ng != 2 || u0[1].first != 100000 || u0[1].lower != 200000 || g0[1].first != 50000 || g0[1].lower != 500000) {
		pr_err("not the maps of the uns flavor (%d uid and %d gid extents)\n", nu, ng);
		return 1;
	}

	if (pipe(p))
		return 1;
	pid = fork();
	if (pid < 0)
		return 1;
	if (pid == 0) {
		gid_t groups[] = { 50001, 50002, 7 };
		pthread_t t;

		/* the thread first, while it may still set any ids, then the child's own: raw syscalls, one thread each */
		if (pthread_create(&t, NULL, thr, NULL))
			_exit(2);
		while (!__atomic_load_n(&thread_tid, __ATOMIC_SEQ_CST))
			usleep(1000);
		if (syscall(SYS_setgroups, 3, groups) || syscall(SYS_setresgid, 50005, 50006, 50007) ||
		    syscall(SYS_setresuid, 100005, 100006, 100007))
			_exit(1);
		if (write(p[1], &thread_tid, sizeof(thread_tid)) != sizeof(thread_tid))
			_exit(4);
		while (1)
			pause();
	}
	close(p[1]);
	if (read(p[0], &tid, sizeof(tid)) != sizeof(tid)) {
		pr_err("the child did not start\n");
		return 1;
	}
	if (get_creds(pid, pid, &c0[0]) || get_creds(pid, tid, &c0[1])) {
		pr_err("can't read the creds of the child\n");
		return 1;
	}
	if (check_maps(u0, nu, g0, ng, 0))
		return 1;

	test_daemon();
	test_waitsig();

	if (check_maps(u0, nu, g0, ng, SHIFT))
		goto out;
	if (get_creds(pid, pid, &c1[0]) || get_creds(pid, tid, &c1[1])) {
		fail("can't read the creds of the child after C/R");
		goto out;
	}
	for (i = 0; i < 2; i++)
		if (memcmp(c0[i].uid, c1[i].uid, sizeof(c0[i].uid)) || memcmp(c0[i].gid, c1[i].gid, sizeof(c0[i].gid)) ||
		    c0[i].ngroups != c1[i].ngroups || memcmp(c0[i].groups, c1[i].groups, sizeof(unsigned int) * c0[i].ngroups)) {
			fail("%s creds changed: uid %u->%u euid %u->%u gid %u->%u groups %d->%d", i ? "thread" : "child",
			     c0[i].uid[0], c1[i].uid[0], c0[i].uid[1], c1[i].uid[1], c0[i].gid[0], c1[i].gid[0], c0[i].ngroups,
			     c1[i].ngroups);
			goto out;
		}
	if (c1[1].uid[0] != 100010 || c1[0].uid[1] != 100006 || c1[0].ngroups != 3) {
		fail("unexpected creds after C/R: thread uid %u, child euid %u, %d groups", c1[1].uid[0], c1[0].uid[1], c1[0].ngroups);
		goto out;
	}
	pass();
out:
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	return 0;
}
