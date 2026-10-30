#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc = "Check that tasks keep their pid namespace for children (pid_for_children)";
const char *test_author = "Sahil Jagtap <sahil.jagtap45@gmail.com>";

/*
 * T is the test task. Without NO_CHILDREN (pidns_unshare01), tasks fork
 * after they enter their pid namespace for children:
 *
 *   U  child of T, has a thread, forks K, then unshare(CLONE_NEWPID),
 *      then forks I, C1 and C2
 *   K  child of U, in the pid namespace of U
 *   I  child of U, the init of the namespace B that U unshared. It forks
 *      G, then calls unshare(CLONE_NEWPID) and has no children in the new
 *      namespace
 *   G  child of I, in B
 *   C1 child of U, in B
 *   C2 child of U, in B, in its own process group
 *   S2 child of T, starts a session, enters B with setns() and forks D
 *   D  child of S2, in B
 *
 * With NO_CHILDREN (pidns_unshare02), tasks have a pid namespace for
 * children, but no children in it:
 *
 *   E  child of T, has a thread, then calls unshare(CLONE_NEWPID)
 *   N  child of T, the init of a pid namespace B made with CLONE_NEWPID.
 *      It forks M, then calls unshare(CLONE_NEWPID)
 *   M  child of N, in B
 *   S  child of T, enters B with setns()
 *
 * T reads NSpid, NSpgid, NSsid, the state, and the ns/pid and
 * ns/pid_for_children links of every task and thread before and after
 * C/R and checks that they are the same. The links are compared by which
 * of them are the same namespace. Then each task with a pid namespace for
 * children forks a probe and T checks that the probe is in the right pid
 * namespace.
 */

#define MAX_PROBES 4
#define MAX_KILL 8

struct probe {
	int expect_init; /* pid 1 of a new namespace, else in the one of ref_pid */
	pid_t pid;
	int levels, owner_levels;
	unsigned long ns;
	int done;
};

struct shared {
	volatile int go;
	pid_t ref_pid;
	struct probe p[MAX_PROBES];
	int nr_kill;
	pid_t kill[MAX_KILL];
};

static struct shared *sh;
static int ready_pipe[2], done_pipe[2];

/* NR_LATE_READY: the tasks that make_tree() does not wait for */
#ifdef NO_CHILDREN
#define NR_LATE_READY 1
#define NR_TASKS 5
#define NR_PROBES 3
enum { PROBE_E, PROBE_N, PROBE_S };
#else
#define NR_LATE_READY 2
#define NR_TASKS 9
#define NR_PROBES 3
enum { PROBE_U, PROBE_I, PROBE_S2 };
#endif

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

static void add_kill(pid_t pid)
{
	int i = __atomic_fetch_add(&sh->nr_kill, 1, __ATOMIC_SEQ_CST);

	if (i < MAX_KILL)
		sh->kill[i] = pid;
}

static pid_t do_fork(void)
{
	pid_t pid = fork();

	if (pid < 0) {
		pr_perror("fork");
		_exit(1);
	}
	return pid;
}

static void do_unshare(void)
{
	if (unshare(CLONE_NEWPID)) {
		pr_perror("unshare(CLONE_NEWPID)");
		_exit(1);
	}
}

/* Enter the pid namespace of @pid for children */
static void do_setns(pid_t pid)
{
	char path[64];
	int fd;

	snprintf(path, sizeof(path), "/proc/%d/ns/pid", pid);
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		pr_perror("open %s", path);
		_exit(1);
	}
	if (setns(fd, CLONE_NEWPID)) {
		pr_perror("setns");
		_exit(1);
	}
	close(fd);
}

static void wait_here(void)
{
	ready();
	sleep_forever();
}

/* The number of NSpid levels of a task as /proc shows them */
static int nr_levels(const char *pid)
{
	char path[64], line[512];
	int n = 0;
	FILE *f;

	snprintf(path, sizeof(path), "/proc/%s/status", pid);
	f = fopen(path, "r");
	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		char *p;

		if (strncmp(line, "NSpid:", 6))
			continue;
		for (p = strtok(line + 6, " \t\n"); p; p = strtok(NULL, " \t\n"))
			n++;
	}
	fclose(f);
	return n;
}

/* After C/R, fork a probe in the pid namespace for children */
static void probe_loop(int idx, int expect_init)
{
	struct probe *p = &sh->p[idx];
	char c = 'd';
	pid_t pid;

	p->expect_init = expect_init;
	ready();

	while (!sh->go)
		usleep(10000);

	p->owner_levels = nr_levels("self");
	pid = fork();
	if (pid < 0) {
		pr_perror("fork of the probe");
		p->pid = -1;
	} else if (pid == 0) {
		struct stat st;

		p->pid = getpid();
		p->levels = nr_levels("self");
		if (!stat("/proc/self/ns/pid", &st))
			p->ns = st.st_ino;
		_exit(0);
	} else
		waitpid(pid, NULL, 0);

	p->done = 1;
	if (write(done_pipe[1], &c, 1) != 1)
		pr_perror("write");
	sleep_forever();
}

#ifdef NO_CHILDREN
static void make_tree(void)
{
	pid_t pid;
	char c;
	int i;

	pid = do_fork();
	if (pid == 0) { /* E */
		start_thread();
		do_unshare();
		probe_loop(PROBE_E, 1);
	}
	add_kill(pid);

	pid = syscall(SYS_clone, CLONE_NEWPID | SIGCHLD, NULL, NULL, NULL, NULL);
	if (pid < 0) {
		pr_perror("clone(CLONE_NEWPID)");
		exit(1);
	}
	if (pid == 0) { /* N */
		if (getpid() != 1) {
			pr_err("N has pid %d\n", getpid());
			_exit(1);
		}
		if (do_fork() == 0) /* M */
			wait_here();
		do_unshare();
		probe_loop(PROBE_N, 1);
	}
	add_kill(pid);
	sh->ref_pid = pid;

	for (i = 0; i < 3; i++) {
		if (read(ready_pipe[0], &c, 1) != 1) {
			pr_perror("Not all tasks are ready");
			exit(1);
		}
	}

	pid = do_fork();
	if (pid == 0) { /* S */
		do_setns(sh->ref_pid);
		probe_loop(PROBE_S, 0);
	}
	add_kill(pid);
}
#else
static void run_init(void)
{
	if (getpid() != 1) {
		pr_err("I has pid %d\n", getpid());
		_exit(1);
	}
	if (do_fork() == 0) /* G */
		wait_here();
	do_unshare();
	probe_loop(PROBE_I, 1);
}

static void make_tree(void)
{
	pid_t pid;
	char c;
	int i;

	pid = do_fork();
	if (pid == 0) { /* U */
		pid_t k, init;

		start_thread();
		k = do_fork();
		if (k == 0) /* K */
			wait_here();
		add_kill(k);

		do_unshare();
		init = do_fork();
		if (init == 0)
			run_init();
		add_kill(init);
		sh->ref_pid = init;

		if (do_fork() == 0) /* C1 */
			wait_here();
		if (do_fork() == 0) { /* C2 */
			if (setpgid(0, 0)) {
				pr_perror("setpgid");
				_exit(1);
			}
			wait_here();
		}
		probe_loop(PROBE_U, 0);
	}
	add_kill(pid);

	/* K, I, G, C1, C2, U */
	for (i = 0; i < 6; i++) {
		if (read(ready_pipe[0], &c, 1) != 1) {
			pr_perror("Not all tasks are ready");
			exit(1);
		}
	}

	pid = do_fork();
	if (pid == 0) { /* S2 */
		if (setsid() < 0) {
			pr_perror("setsid");
			_exit(1);
		}
		do_setns(sh->ref_pid);
		if (do_fork() == 0) /* D */
			wait_here();
		probe_loop(PROBE_S2, 0);
	}
	add_kill(pid);
}
#endif

struct snap {
	char *buf;
	size_t len, size;
	int nr_tasks, nr_threads;
	unsigned long ns[64];
	int nr_ns;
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
 * A namespace link as the index of its namespace in the order they are
 * seen, so that two snapshots can be compared. "none" if there is no link
 * (a pid namespace for children without an init).
 */
static int snap_ns(struct snap *s, const char *path, char *out, size_t size)
{
	struct stat st;
	int i;

	if (stat(path, &st)) {
		if (errno != ENOENT) {
			pr_perror("stat %s", path);
			return -1;
		}
		snprintf(out, size, "none");
		return 0;
	}

	for (i = 0; i < s->nr_ns; i++)
		if (s->ns[i] == st.st_ino)
			break;
	if (i == s->nr_ns) {
		if (s->nr_ns == 64)
			return -1;
		s->ns[s->nr_ns++] = st.st_ino;
	}
	snprintf(out, size, "ns%d", i);
	return 0;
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
	char path[96], line[512], out[1024], ns[16], pfc[16];
	FILE *f;
	int len;

	snprintf(path, sizeof(path), "/proc/%d/task/%d/ns/pid", pid, tid);
	if (snap_ns(s, path, ns, sizeof(ns)))
		return -1;
	snprintf(path, sizeof(path), "/proc/%d/task/%d/ns/pid_for_children", pid, tid);
	if (snap_ns(s, path, pfc, sizeof(pfc)))
		return -1;

	snprintf(path, sizeof(path), "/proc/%d/task/%d/status", pid, tid);
	f = fopen(path, "r");
	if (!f) {
		pr_perror("fopen %s", path);
		return -1;
	}

	len = snprintf(out, sizeof(out), "%d/%d: [pid %s] [pid_for_children %s]", pid, tid, ns, pfc);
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

static void kill_tree(void)
{
	int i;

	for (i = 0; i < sh->nr_kill && i < MAX_KILL; i++)
		kill(sh->kill[i], SIGKILL);
	while (waitpid(-1, NULL, 0) > 0)
		;
}

static int check_probes(void)
{
	char path[64];
	struct stat st;
	int i, ret = 0;
	char c;

	snprintf(path, sizeof(path), "/proc/%d/ns/pid", sh->ref_pid);
	if (stat(path, &st)) {
		pr_perror("stat %s", path);
		return -1;
	}

	sh->go = 1;
	for (i = 0; i < NR_PROBES; i++) {
		if (read(done_pipe[0], &c, 1) != 1) {
			pr_perror("Not all probes are done");
			return -1;
		}
	}

	for (i = 0; i < NR_PROBES; i++) {
		struct probe *p = &sh->p[i];

		test_msg("probe %d: pid %d, %d levels (owner %d), ns %lu\n", i, p->pid, p->levels, p->owner_levels,
			 p->ns);
		if (p->pid <= 0 || p->levels <= p->owner_levels) {
			fail("Probe %d was not created in a nested pid namespace", i);
			ret = -1;
		} else if (p->expect_init && (p->pid != 1 || p->levels != p->owner_levels + 1)) {
			fail("Probe %d is not the init of a new pid namespace", i);
			ret = -1;
		} else if (!p->expect_init && (p->pid == 1 || p->ns != st.st_ino)) {
			fail("Probe %d is not in the pid namespace of %d", i, sh->ref_pid);
			ret = -1;
		}
	}

	return ret;
}

int main(int argc, char **argv)
{
	struct snap before, after;
	char c;
	int i;

	test_init(argc, argv);

	sh = mmap(NULL, sizeof(*sh), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (sh == MAP_FAILED) {
		pr_perror("mmap");
		return 1;
	}

	if (pipe(ready_pipe) || pipe(done_pipe)) {
		pr_perror("pipe");
		return 1;
	}

	make_tree();

	for (i = 0; i < NR_LATE_READY; i++) {
		if (read(ready_pipe[0], &c, 1) != 1) {
			pr_perror("Not all tasks are ready (%d)", i);
			kill_tree();
			return 1;
		}
	}

	if (take_snap(&before)) {
		kill_tree();
		return 1;
	}
	print_snap("before", &before);
	if (before.nr_tasks != NR_TASKS) {
		fail("%d tasks, expected %d", before.nr_tasks, NR_TASKS);
		kill_tree();
		return 1;
	}

	test_daemon();
	test_waitsig();

	if (take_snap(&after)) {
		fail("Can't read the tree after restore");
		kill_tree();
		return 1;
	}

	if (strcmp(before.buf, after.buf)) {
		print_snap("after", &after);
		fail("The pids or pid namespaces of the tree changed");
		kill_tree();
		return 1;
	}

	if (check_probes()) {
		kill_tree();
		return 1;
	}

	kill_tree();
	pass();
	return 0;
}
