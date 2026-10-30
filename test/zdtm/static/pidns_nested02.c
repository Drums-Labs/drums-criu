#include <dirent.h>
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc = "Check that tasks in nested pid namespaces keep their pids, pgids and sids at every level";
const char *test_author = "Sahil Jagtap <sahil.jagtap45@gmail.com>";

#ifndef NEST_DEPTH
#define NEST_DEPTH 2
#endif

/*
 * The test task T is in the pid namespace of the root task. Below it
 * there is a chain of NEST_DEPTH nested pid namespaces. In each of them:
 *
 *   I  init (pid 1), with a thread. It keeps the session of its parent
 *      on odd levels and starts its own session on even ones.
 *   C  child of I, starts its own session, has a thread
 *   G  child of C, in the session of C, in its own process group
 *   Z  child of I, a zombie
 *   I of the next level, if any
 *
 * T reads NSpid, NSpgid and NSsid of every task and thread of the tree
 * before and after C/R and checks that they are the same.
 */

#define TASKS_PER_LEVEL 4
#define READY_PER_LEVEL 3

static int ready_pipe[2];

static void sleep_forever(void)
{
	while (1)
		pause();
}

static void *sleeper(void *arg)
{
	sleep_forever();
	return NULL;
}

static void start_thread(void)
{
	pthread_t t;

	if (pthread_create(&t, NULL, sleeper, NULL)) {
		pr_perror("pthread_create");
		_exit(1);
	}
}

static void ready(void)
{
	char c = 'r';

	if (write(ready_pipe[1], &c, 1) != 1) {
		pr_perror("write");
		_exit(1);
	}
}

static pid_t fork_newpid(void)
{
	return syscall(SYS_clone, CLONE_NEWPID | SIGCHLD, NULL, NULL, NULL, NULL);
}

static void run_init(int level)
{
	pid_t c, z;
	siginfo_t info;

	if (getpid() != 1) {
		pr_err("Init of level %d has pid %d\n", level, getpid());
		_exit(1);
	}

	/* Keep the zombie: an inherited SIG_IGN would reap it */
	signal(SIGCHLD, SIG_DFL);

	if (level % 2 == 0 && setsid() < 0) {
		pr_perror("setsid on level %d", level);
		_exit(1);
	}

	c = fork();
	if (c < 0) {
		pr_perror("fork");
		_exit(1);
	}
	if (c == 0) {
		pid_t g;

		if (setsid() < 0) {
			pr_perror("setsid");
			_exit(1);
		}
		g = fork();
		if (g < 0) {
			pr_perror("fork");
			_exit(1);
		}
		if (g == 0) {
			if (setpgid(0, 0)) {
				pr_perror("setpgid");
				_exit(1);
			}
			ready();
			while (1)
				pause();
		}
		start_thread();
		ready();
		while (1)
			pause();
	}

	z = fork();
	if (z < 0) {
		pr_perror("fork");
		_exit(1);
	}
	if (z == 0)
		_exit(level);

	if (waitid(P_PID, z, &info, WEXITED | WNOWAIT)) {
		pr_perror("waitid");
		_exit(1);
	}

	if (level < NEST_DEPTH) {
		pid_t next = fork_newpid();

		if (next < 0) {
			pr_perror("clone(CLONE_NEWPID)");
			_exit(1);
		}
		if (next == 0) {
			run_init(level + 1);
			sleep_forever();
		}
	}

	start_thread();
	ready();
}

struct snap {
	char *buf;
	size_t len, size;
	int nr_tasks, nr_threads;
};

static int snap_add(struct snap *s, const char *str)
{
	size_t l = strlen(str);

	if (s->len + l + 1 > s->size) {
		size_t size = (s->size + l + 1) * 2;
		char *b = realloc(s->buf, size);

		if (!b)
			return -1;
		s->buf = b;
		s->size = size;
	}
	memcpy(s->buf + s->len, str, l + 1);
	s->len += l;
	return 0;
}

static int cmp_pid(const void *a, const void *b)
{
	return *(const pid_t *)a - *(const pid_t *)b;
}

/* The tids of a task (or the children of a thread), sorted */
static int read_ids(const char *path, int dir, pid_t *ids, int max)
{
	int n = 0;

	if (dir) {
		DIR *d = opendir(path);
		struct dirent *de;

		if (!d) {
			pr_perror("opendir %s", path);
			return -1;
		}
		while ((de = readdir(d))) {
			if (de->d_name[0] == '.')
				continue;
			if (n == max)
				break;
			ids[n++] = atoi(de->d_name);
		}
		closedir(d);
	} else {
		FILE *f = fopen(path, "r");
		int id;

		if (!f) {
			pr_perror("fopen %s", path);
			return -1;
		}
		while (n < max && fscanf(f, "%d", &id) == 1)
			ids[n++] = id;
		fclose(f);
	}

	qsort(ids, n, sizeof(ids[0]), cmp_pid);
	return n;
}

/*
 * R, S, D and I are one scheduling state that the kernel changes at will (a thread sampled while it runs on a loaded host is R,
 * the same thread a moment later S). Compare them as one; Z, T and t, which a restore must keep, stay as they are.
 */
static void norm_state(char *line)
{
	char *c = line + 6;

	while (*c == ' ' || *c == '\t')
		c++;
	if (*c == 'R' || *c == 'S' || *c == 'D' || *c == 'I')
		strcpy(c, "live (R/S/D/I)");
}

static int snap_thread(struct snap *s, pid_t pid, pid_t tid, int with_state)
{
	char path[64], line[512], out[1024];
	FILE *f;
	int len;

	snprintf(path, sizeof(path), "/proc/%d/task/%d/status", pid, tid);
	f = fopen(path, "r");
	if (!f) {
		pr_perror("fopen %s", path);
		return -1;
	}

	len = snprintf(out, sizeof(out), "%d/%d:", pid, tid);
	while (fgets(line, sizeof(line), f)) {
		if (!strncmp(line, "NSpid:", 6) || !strncmp(line, "NSpgid:", 7) || !strncmp(line, "NSsid:", 6) ||
		    (with_state && !strncmp(line, "State:", 6))) {
			line[strcspn(line, "\n")] = 0;
			if (!strncmp(line, "State:", 6))
				norm_state(line);
			len += snprintf(out + len, sizeof(out) - len, " [%s]", line);
		}
	}
	fclose(f);
	snprintf(out + len, sizeof(out) - len, "\n");
	s->nr_threads++;
	return snap_add(s, out);
}

#define MAX_IDS 256

static int snap_task(struct snap *s, pid_t pid)
{
	pid_t tids[MAX_IDS], kids[MAX_IDS];
	char path[64];
	int nt, i, j;

	snprintf(path, sizeof(path), "/proc/%d/task", pid);
	nt = read_ids(path, 1, tids, MAX_IDS);
	if (nt <= 0)
		return -1;

	s->nr_tasks++;
	for (i = 0; i < nt; i++)
		if (snap_thread(s, pid, tids[i], pid != getpid()))
			return -1;

	for (i = 0; i < nt; i++) {
		int nk;

		snprintf(path, sizeof(path), "/proc/%d/task/%d/children", pid, tids[i]);
		nk = read_ids(path, 0, kids, MAX_IDS);
		if (nk < 0)
			return -1;
		for (j = 0; j < nk; j++)
			if (snap_task(s, kids[j]))
				return -1;
	}

	return 0;
}

/* test_msg() has a small buffer, print one line at a time */
static void print_snap(const char *title, struct snap *s)
{
	char *line = s->buf, *end;

	test_msg("%s: %d tasks, %d threads\n", title, s->nr_tasks, s->nr_threads);
	while (line && *line) {
		end = strchr(line, '\n');
		if (end)
			*end = 0;
		test_msg("  %s\n", line);
		if (!end)
			break;
		*end = '\n';
		line = end + 1;
	}
}

static int take_snap(struct snap *s)
{
	memset(s, 0, sizeof(*s));
	return snap_task(s, getpid());
}

int main(int argc, char **argv)
{
	struct snap before, after;
	pid_t init;
	int i, status;
	char c;

	test_init(argc, argv);

	if (pipe(ready_pipe)) {
		pr_perror("pipe");
		return 1;
	}

	init = fork_newpid();
	if (init < 0) {
		pr_perror("clone(CLONE_NEWPID)");
		return 1;
	}
	if (init == 0) {
		close(ready_pipe[0]);
		run_init(1);
		sleep_forever();
	}
	close(ready_pipe[1]);

	for (i = 0; i < READY_PER_LEVEL * NEST_DEPTH; i++) {
		if (read(ready_pipe[0], &c, 1) != 1) {
			pr_perror("Not all tasks are ready (%d)", i);
			kill(init, SIGKILL);
			return 1;
		}
	}

	if (take_snap(&before)) {
		kill(init, SIGKILL);
		return 1;
	}
	print_snap("before", &before);
	if (before.nr_tasks != 1 + TASKS_PER_LEVEL * NEST_DEPTH) {
		fail("%d tasks, expected %d", before.nr_tasks, 1 + TASKS_PER_LEVEL * NEST_DEPTH);
		kill(init, SIGKILL);
		return 1;
	}

	test_daemon();
	test_waitsig();

	if (take_snap(&after)) {
		fail("Can't read the tree after restore");
		kill(init, SIGKILL);
		return 1;
	}

	if (strcmp(before.buf, after.buf)) {
		print_snap("after", &after);
		fail("The pids, pgids or sids of the tree changed");
		kill(init, SIGKILL);
		return 1;
	}

	/* Killing the first init kills every task of the nested namespaces */
	kill(init, SIGKILL);
	if (waitpid(init, &status, 0) != init) {
		fail("waitpid");
		return 1;
	}

	pass();
	return 0;
}
