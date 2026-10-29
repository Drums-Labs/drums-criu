// SPDX-License-Identifier: GPL-2.0
/*
 * Build a tree of tasks for the userns-tree test and write their pids to
 * a file:
 *
 * "nested": R, in the user namespace of criu, with three children
 *   A1  in UA: a single-id map, "0 1000 1", setgroups deny, owner 1000
 *   A2  in UB: range maps, "0 100000 65536" and "0 200000 65536"
 *       C  in UC, nested in UB: "0 1000 10" and "0 2000 10" as seen
 *          from UB, owner 5 as seen from UB; C made UC together with
 *          a pid namespace
 *          D  the init of that pid namespace, owned by UC
 *   F   in UF2, nested in UF1 that has no task: UF1 "0 300000 1000"
 *       and "0 400000 1000"; UF2 "0 7 1" for both, setgroups deny,
 *       owner 7, as seen from UF1
 *
 * "flat": R with a child X that made a pid namespace and forked its
 *   init Y, all in the user namespace of criu.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <linux/securebits.h>

#define die(...)                                                     \
	do {                                                         \
		fprintf(stderr, __VA_ARGS__);                        \
		fprintf(stderr, ": %s\n", strerror(errno));          \
		kill(0, SIGKILL);                                    \
		exit(1);                                             \
	} while (0)

static void write_file(pid_t pid, const char *name, const char *val)
{
	char path[64];
	int fd;

	if (pid)
		snprintf(path, sizeof(path), "/proc/%d/%s", pid, name);
	else
		snprintf(path, sizeof(path), "/proc/self/%s", name);
	fd = open(path, O_WRONLY);
	if (fd < 0)
		die("open %s", path);
	if (write(fd, val, strlen(val)) != (ssize_t)strlen(val))
		die("write %s to %s", val, path);
	close(fd);
}

static void set_maps(pid_t pid, const char *setgroups, const char *uid_map, const char *gid_map)
{
	if (setgroups)
		write_file(pid, "setgroups", setgroups);
	write_file(pid, "uid_map", uid_map);
	write_file(pid, "gid_map", gid_map);
}

struct chan {
	int up[2];   /* child to parent */
	int down[2]; /* parent to child */
};

static void chan_init(struct chan *c)
{
	if (pipe(c->up) || pipe(c->down))
		die("pipe");
}

static void put(int fd, int v)
{
	if (write(fd, &v, sizeof(v)) != sizeof(v))
		die("put");
}

static int get(int fd)
{
	int v;

	if (read(fd, &v, sizeof(v)) != sizeof(v))
		die("get");
	return v;
}

/* Keep the capabilities when the uids change */
static void keep_caps(void)
{
	if (prctl(PR_SET_SECUREBITS, SECBIT_NO_SETUID_FIXUP, 0, 0, 0))
		die("PR_SET_SECUREBITS");
}

static void set_ids(uid_t uid, gid_t gid)
{
	if (setresgid(gid, gid, gid) || setresuid(uid, uid, uid))
		die("set ids %d %d", uid, gid);
	/* Changing the ids clears it, and /proc/<pid> becomes root's */
	if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0))
		die("PR_SET_DUMPABLE");
}

static void sleep_forever(void)
{
	while (1)
		pause();
}

static pid_t start_a1(void)
{
	struct chan c;
	pid_t pid;

	chan_init(&c);
	pid = fork();
	if (pid < 0)
		die("fork");
	if (pid == 0) {
		keep_caps();
		set_ids(1000, 1000);
		if (unshare(CLONE_NEWUSER))
			die("unshare UA");
		put(c.up[1], 0);
		get(c.down[0]);
		sleep_forever();
	}
	get(c.up[0]);
	set_maps(pid, "deny", "0 1000 1", "0 1000 1");
	put(c.down[1], 0);
	return pid;
}

static pid_t start_a2(pid_t *c_pid, pid_t *d_pid)
{
	struct chan c;
	pid_t pid;

	chan_init(&c);
	pid = fork();
	if (pid < 0)
		die("fork");
	if (pid == 0) {
		struct chan cc;
		pid_t cp, dp;

		if (unshare(CLONE_NEWUSER))
			die("unshare UB");
		put(c.up[1], 0);
		get(c.down[0]);
		set_ids(0, 0);

		chan_init(&cc);
		cp = fork();
		if (cp < 0)
			die("fork");
		if (cp == 0) {
			keep_caps();
			set_ids(5, 7);
			if (unshare(CLONE_NEWUSER | CLONE_NEWPID))
				die("unshare UC");
			put(cc.up[1], 0);
			get(cc.down[0]);
			dp = fork();
			if (dp < 0)
				die("fork");
			if (dp == 0)
				sleep_forever();
			put(cc.up[1], dp);
			sleep_forever();
		}
		get(cc.up[0]);
		set_maps(cp, NULL, "0 1000 10", "0 2000 10");
		put(cc.down[1], 0);
		dp = get(cc.up[0]);

		put(c.up[1], cp);
		put(c.up[1], dp);
		sleep_forever();
	}
	get(c.up[0]);
	set_maps(pid, NULL, "0 100000 65536", "0 200000 65536");
	put(c.down[1], 0);
	*c_pid = get(c.up[0]);
	*d_pid = get(c.up[0]);
	return pid;
}

static pid_t start_f(void)
{
	struct chan c;
	pid_t pid;

	chan_init(&c);
	pid = fork();
	if (pid < 0)
		die("fork");
	if (pid == 0) {
		if (unshare(CLONE_NEWUSER))
			die("unshare UF1");
		put(c.up[1], 0);
		get(c.down[0]);
		keep_caps();
		set_ids(7, 7);
		if (unshare(CLONE_NEWUSER))
			die("unshare UF2");
		set_maps(0, "deny", "0 7 1", "0 7 1");
		put(c.up[1], 0);
		sleep_forever();
	}
	get(c.up[0]);
	set_maps(pid, NULL, "0 300000 1000", "0 400000 1000");
	put(c.down[1], 0);
	get(c.up[0]);
	return pid;
}

static pid_t start_x(pid_t *y_pid)
{
	struct chan c;
	pid_t pid;

	chan_init(&c);
	pid = fork();
	if (pid < 0)
		die("fork");
	if (pid == 0) {
		pid_t yp;

		if (unshare(CLONE_NEWPID))
			die("unshare pid");
		yp = fork();
		if (yp < 0)
			die("fork");
		if (yp == 0)
			sleep_forever();
		put(c.up[1], yp);
		sleep_forever();
	}
	*y_pid = get(c.up[0]);
	return pid;
}

int main(int argc, char **argv)
{
	char tmp[4096];
	FILE *f;

	if (argc != 3 || (strcmp(argv[1], "nested") && strcmp(argv[1], "flat"))) {
		fprintf(stderr, "Usage: %s nested|flat <pid file>\n", argv[0]);
		return 1;
	}

	if (!strcmp(argv[1], "nested")) {
		pid_t a1, a2, c, d, fp;

		a1 = start_a1();
		a2 = start_a2(&c, &d);
		fp = start_f();
		snprintf(tmp, sizeof(tmp), "{\"R\": %d, \"A1\": %d, \"A2\": %d, \"C\": %d, \"D\": %d, \"F\": %d}\n",
			 getpid(), a1, a2, c, d, fp);
	} else {
		pid_t x, y;

		x = start_x(&y);
		snprintf(tmp, sizeof(tmp), "{\"R\": %d, \"X\": %d, \"Y\": %d}\n", getpid(), x, y);
	}

	snprintf(tmp + 2048, 2048, "%s.tmp", argv[2]);
	f = fopen(tmp + 2048, "w");
	if (!f || fputs(tmp, f) < 0 || fclose(f))
		die("write %s", argv[2]);
	if (rename(tmp + 2048, argv[2]))
		die("rename");

	sleep_forever();
	return 0;
}
