#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <net/if.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/nsfs.h>
#include <linux/securebits.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>

#include "zdtmtst.h"

const char *test_doc = "Check that nested user namespaces and the pid and net namespaces they own are restored";
const char *test_author = "Sahil Jagtap <sahil.jagtap45@gmail.com>";

#ifndef VARIANT
#define VARIANT 1
#endif

/*
 * The test task T is in the user and pid namespaces of the root task.
 *
 * VARIANT 1 (userns_nested01): single id maps, setgroups deny.
 *   A1  init of pid namespace P1, in user namespace UA (owner 1000,
 *       uid_map and gid_map "0 1000 1", setgroups deny), with a thread
 *   C1  child of A1, own session, thread; G1 its child in its own pgid
 *   A2  init of P2 (in P1, owned by UA), own session, thread
 *   C2  child of A2, own session, thread; G2 its child in its own pgid
 *
 * VARIANT 2 (userns_nested02): range maps, setgroups allow, two levels.
 *   B1  init of Q1, in UB (owner 0, "0 100000 65536" and
 *       "0 200000 65536"), with a thread
 *   D1  child of B1, own session, thread
 *   C1  init of Q2 (in Q1), in UC nested in UB (owner 5 in UB,
 *       "0 1000 10" and "0 2000 10" as seen from UB), own session, thread
 *   E1  child of C1, own session, thread; F1 its child in its own pgid
 *   C2  init of Q3 (in Q2, owned by UC), thread
 *   E2  child of C2, own session, thread
 *
 * VARIANT 3 (userns_netns01): net namespaces owned by a user namespace.
 *   N1  init of R1, in UN (owner 0, "0 100000 65536") and in a new net
 *       namespace owned by UN (empty, lo down), with a thread
 *   K1  child of N1, same namespaces, own session
 *   N2  child of N1, in another net namespace owned by UN with lo up
 *
 * VARIANT 4 (userns_zombie01): zombies and pid namespaces for children in a
 * nested user namespace.
 *   U1  init of P1, in UZ (owner 0, "0 100000 65536" and "0 200000 65536",
 *       setgroups allow), with a thread
 *   Z1  zombie child of U1 with uid 5, gid 7 and groups 3 4 (exit 3)
 *   Z2  zombie child of U1 killed by SIGTERM
 *   Z4  zombie child of U1 that unshared a user namespace with no maps
 *   X1  child of U1 in UX nested in UZ ("0 1000 10", setgroups deny),
 *       with a thread; Z3 its zombie child (exit 4)
 *   S1  child of U1 that unshared PF (owned by UZ); I1 init of PF, G1 its
 *       child
 *   S2  child of U1 that unshared a pid namespace with no init
 *   S3  child of U1 that entered PF with setns(); D1 its child in PF
 *   C1  child of U1 in its own session, with a thread; G2 its child in its
 *       own pgid
 * After restore, U1 reaps Z1 and Z2 and tells the exit statuses.
 *
 * VARIANT 5 (userns_seccomp01): seccomp filters in nested user and pid
 * namespaces. Each filter makes one syscall fail with its own errno.
 *   V   init of P1, in UV (owner 1000, "0 1000 1", setgroups deny)
 *   A   child of V with no_new_privs and filter F1 (getpriority), with a
 *       thread that adds F3 (getsid) for itself only
 *   B   init of Q1, in UB nested in UV ("0 0 1"), with F2 (getpgid) set
 *       with CAP_SYS_ADMIN in UB, without no_new_privs
 *   C   child of B with F2 and F4 (sched_getscheduler), with a thread
 * T also reads NoNewPrivs, Seccomp and Seccomp_filters of every thread and
 * the filters themselves (PTRACE_SECCOMP_GET_FILTER), and after restore
 * every thread runs the four syscalls and tells which errno they gave.
 *
 * T reads, for every task and thread: NSpid, NSpgid, NSsid, State, Uid, Gid
 * and Groups; for every task: uid_map, gid_map, setgroups, which user, pid
 * and net namespaces it shares with the others, the parent of its user
 * namespace and the owners of its pid and net namespaces (NS_GET_USERNS),
 * and the state of lo in its net namespace. It does it before and after C/R
 * and checks that nothing changed.
 */

#if VARIANT == 1
#define NR_TASKS 7
#define NR_READY 6
#elif VARIANT == 2
#define NR_TASKS 8
#define NR_READY 7
#elif VARIANT == 3
#define NR_TASKS 4
#define NR_READY 3
#elif VARIANT == 4
#define NR_TASKS 15
#define NR_READY 10
#elif VARIANT == 5
#define NR_TASKS 5
#define NR_READY 6
#endif

/* The tasks that answer requests of T after restore, see serve() */
#define MAX_SRV 8
static int cmd_pipe[MAX_SRV][2], res_pipe[MAX_SRV][2];

static int ready_pipe[2];

static void die(const char *what)
{
	pr_perror("%s", what);
	_exit(1);
}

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

	if (pthread_create(&t, NULL, sleeper, NULL))
		die("pthread_create");
}

static void ready(void)
{
	char c = 'r';

	if (write(ready_pipe[1], &c, 1) != 1)
		die("write");
}

static void ready_and_sleep(void)
{
	ready();
	sleep_forever();
}

/* Tell T it is ready, then answer its requests with @fn */
static void __attribute__((unused)) serve(int k, void (*fn)(char *buf, size_t size))
{
	char c, buf[1024];

	ready();
	while (1) {
		if (read(cmd_pipe[k][0], &c, 1) != 1)
			die("read");
		memset(buf, 0, sizeof(buf));
		fn(buf, sizeof(buf));
		if (write(res_pipe[k][1], buf, strlen(buf) + 1) < 0)
			die("write");
	}
}

static int __attribute__((unused)) ask(int k, char *buf, size_t size)
{
	char c = 'q';
	ssize_t n;

	if (write(cmd_pipe[k][1], &c, 1) != 1)
		return -1;
	n = read(res_pipe[k][0], buf, size - 1);
	if (n <= 0)
		return -1;
	buf[n] = 0;
	return 0;
}

static pid_t spawn(unsigned long flags)
{
	return syscall(SYS_clone, flags | SIGCHLD, NULL, NULL, NULL, NULL);
}

static void write_file(pid_t pid, const char *name, const char *str)
{
	char path[64];
	int fd;

	snprintf(path, sizeof(path), "/proc/%d/%s", pid, name);
	fd = open(path, O_WRONLY);
	if (fd < 0)
		die(path);
	if (write(fd, str, strlen(str)) != (ssize_t)strlen(str))
		die(path);
	close(fd);
}

/* The pid of the caller in the pid namespace of /proc */
static pid_t proc_pid(void)
{
	char line[256];
	pid_t pid = -1;
	FILE *f;

	f = fopen("/proc/self/status", "r");
	if (!f)
		die("fopen");
	while (fgets(line, sizeof(line), f))
		if (sscanf(line, "NSpid: %d", &pid) == 1)
			break;
	fclose(f);
	return pid;
}

/* A task in a new user namespace owned by @owner (as seen by the caller) */
static pid_t clone_userns(uid_t owner, const char *uid_map, const char *gid_map, int deny, unsigned long flags,
			  void (*fn)(void))
{
	int to_child[2], to_parent[2], euid_changed = 0;
	pid_t pid, ppid;
	char c = 'm';

	if (pipe(to_child) || pipe(to_parent))
		die("pipe");

	if (owner != geteuid()) {
		euid_changed = 1;
		/* Keep the capabilities while the euid is the one of the owner */
		if (prctl(PR_SET_SECUREBITS, SECBIT_NO_SETUID_FIXUP, 0, 0, 0))
			die("PR_SET_SECUREBITS");
		if (setresuid(-1, owner, -1))
			die("setresuid");
	}

	pid = spawn(CLONE_NEWUSER | flags);
	if (pid < 0)
		die("clone");
	if (pid == 0) {
		/* The change of the euid made the task not dumpable, its /proc files would be root's */
		if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0))
			die("PR_SET_DUMPABLE");
		ppid = proc_pid();
		if (write(to_parent[1], &ppid, sizeof(ppid)) != sizeof(ppid))
			die("write");
		if (read(to_child[0], &c, 1) != 1)
			die("read");
		close(to_child[0]);
		close(to_child[1]);
		close(to_parent[0]);
		close(to_parent[1]);
		if (setresgid(0, 0, 0) || setresuid(0, 0, 0))
			die("setres[ug]id");
		if (prctl(PR_SET_SECUREBITS, 0, 0, 0, 0))
			die("PR_SET_SECUREBITS");
		fn();
		_exit(1);
	}

	if (euid_changed) {
		if (setresuid(-1, 0, -1))
			die("setresuid");
		if (prctl(PR_SET_SECUREBITS, 0, 0, 0, 0))
			die("PR_SET_SECUREBITS");
		if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0))
			die("PR_SET_DUMPABLE");
	}

	if (read(to_parent[0], &ppid, sizeof(ppid)) != sizeof(ppid))
		die("read");
	if (deny)
		write_file(ppid, "setgroups", "deny");
	write_file(ppid, "uid_map", uid_map);
	write_file(ppid, "gid_map", gid_map);
	if (write(to_child[1], &c, 1) != 1)
		die("write");

	close(to_child[0]);
	close(to_child[1]);
	close(to_parent[0]);
	close(to_parent[1]);

	return pid;
}

/* A child in its own session with a thread, and a child of it in its own process group if @gc */
static void __attribute__((unused)) fork_session(int thread, int gc)
{
	pid_t c = fork();

	if (c < 0)
		die("fork");
	if (c)
		return;

	if (setsid() < 0)
		die("setsid");
	if (gc) {
		pid_t g = fork();

		if (g < 0)
			die("fork");
		if (g == 0) {
			if (setpgid(0, 0))
				die("setpgid");
			ready_and_sleep();
		}
	}
	if (thread)
		start_thread();
	ready_and_sleep();
}

#if VARIANT == 1
static void run_a2(void)
{
	if (getpid() != 1)
		die("A2 is not an init");
	if (setsid() < 0)
		die("setsid");
	fork_session(1, 1);
	start_thread();
	ready_and_sleep();
}

static void run_a1(void)
{
	pid_t a2;

	if (getpid() != 1)
		die("A1 is not an init");
	fork_session(1, 1);
	a2 = spawn(CLONE_NEWPID);
	if (a2 < 0)
		die("clone");
	if (a2 == 0)
		run_a2();
	start_thread();
	ready_and_sleep();
}

static pid_t make_tree(void)
{
	return clone_userns(1000, "0 1000 1", "0 1000 1", 1, CLONE_NEWPID, run_a1);
}
#elif VARIANT == 2
static void run_c2(void)
{
	if (getpid() != 1)
		die("C2 is not an init");
	fork_session(1, 0);
	start_thread();
	ready_and_sleep();
}

static void run_c1(void)
{
	pid_t c2;

	if (getpid() != 1)
		die("C1 is not an init");
	if (setsid() < 0)
		die("setsid");
	fork_session(1, 1);
	c2 = spawn(CLONE_NEWPID);
	if (c2 < 0)
		die("clone");
	if (c2 == 0)
		run_c2();
	start_thread();
	ready_and_sleep();
}

static void run_b1(void)
{
	if (getpid() != 1)
		die("B1 is not an init");
	fork_session(1, 0);
	clone_userns(5, "0 1000 10", "0 2000 10", 0, CLONE_NEWPID, run_c1);
	start_thread();
	ready_and_sleep();
}

static pid_t make_tree(void)
{
	return clone_userns(0, "0 100000 65536", "0 200000 65536", 0, CLONE_NEWPID, run_b1);
}
#elif VARIANT == 3
static void run_n2(void)
{
	struct ifreq ifr = {};
	int sk;

	sk = socket(AF_INET, SOCK_DGRAM, 0);
	if (sk < 0)
		die("socket");
	strcpy(ifr.ifr_name, "lo");
	if (ioctl(sk, SIOCGIFFLAGS, &ifr))
		die("SIOCGIFFLAGS");
	ifr.ifr_flags |= IFF_UP;
	if (ioctl(sk, SIOCSIFFLAGS, &ifr))
		die("SIOCSIFFLAGS");
	close(sk);
	ready_and_sleep();
}

static void run_n1(void)
{
	pid_t n2;

	if (getpid() != 1)
		die("N1 is not an init");
	fork_session(0, 0);
	n2 = spawn(CLONE_NEWNET);
	if (n2 < 0)
		die("clone");
	if (n2 == 0)
		run_n2();
	start_thread();
	ready_and_sleep();
}

static pid_t make_tree(void)
{
	return clone_userns(0, "0 100000 65536", "0 100000 65536", 0, CLONE_NEWPID | CLONE_NEWNET, run_n1);
}
#elif VARIANT == 4
static pid_t z1, z2;

/* Wait until @pid is a zombie, without reaping it */
static void wait_exited(pid_t pid)
{
	siginfo_t si;

	if (waitid(P_PID, pid, &si, WEXITED | WNOWAIT))
		die("waitid");
}

static void status_str(char *buf, size_t size, const char *name, int st)
{
	size_t len = strlen(buf);

	if (WIFEXITED(st))
		snprintf(buf + len, size - len, " %s exit %d", name, WEXITSTATUS(st));
	else if (WIFSIGNALED(st))
		snprintf(buf + len, size - len, " %s signal %d", name, WTERMSIG(st));
	else
		snprintf(buf + len, size - len, " %s status %x", name, st);
}

static void reap_zombies(char *buf, size_t size)
{
	int st1, st2;

	if (waitpid(z1, &st1, 0) != z1 || waitpid(z2, &st2, 0) != z2) {
		snprintf(buf, size, "waitpid: %s", strerror(errno));
		return;
	}
	status_str(buf, size, "Z1", st1);
	status_str(buf, size, "Z2", st2);
}

static void run_x1(void)
{
	pid_t z3 = fork();

	if (z3 < 0)
		die("fork");
	if (z3 == 0)
		_exit(4);
	wait_exited(z3);
	start_thread();
	ready_and_sleep();
}

static void run_u1(void)
{
	gid_t groups[] = { 3, 4 };
	int p[2];
	pid_t pid, i1;

	if (getpid() != 1)
		die("U1 is not an init");
	if (pipe(p))
		die("pipe");
	/* The uid change made U1 not dumpable, S3 needs /proc/<I1>/ns/pid */
	if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0))
		die("PR_SET_DUMPABLE");

	z1 = fork();
	if (z1 < 0)
		die("fork");
	if (z1 == 0) {
		if (setgroups(2, groups) || setresgid(7, 7, 7) || setresuid(5, 5, 5))
			die("set ids");
		_exit(3);
	}
	z2 = fork();
	if (z2 < 0)
		die("fork");
	if (z2 == 0) {
		/* zdtm has a handler for SIGTERM */
		signal(SIGTERM, SIG_DFL);
		kill(getpid(), SIGTERM);
		_exit(1);
	}
	pid = fork();
	if (pid < 0)
		die("fork");
	if (pid == 0) {
		if (unshare(CLONE_NEWUSER))
			die("unshare");
		_exit(5);
	}
	wait_exited(z1);
	wait_exited(z2);
	wait_exited(pid);

	clone_userns(0, "0 1000 10", "0 2000 10", 1, 0, run_x1);
	fork_session(1, 1);

	/* S1 */
	pid = fork();
	if (pid < 0)
		die("fork");
	if (pid == 0) {
		if (unshare(CLONE_NEWPID))
			die("unshare");
		i1 = fork();
		if (i1 < 0)
			die("fork");
		if (i1 == 0) {
			pid_t g1;

			if (getpid() != 1)
				die("I1 is not an init");
			g1 = fork();
			if (g1 < 0)
				die("fork");
			if (g1 == 0)
				ready_and_sleep();
			i1 = proc_pid();
			if (write(p[1], &i1, sizeof(i1)) != sizeof(i1))
				die("write");
			ready_and_sleep();
		}
		ready_and_sleep();
	}
	if (read(p[0], &i1, sizeof(i1)) != sizeof(i1))
		die("read");

	/* S2 */
	pid = fork();
	if (pid < 0)
		die("fork");
	if (pid == 0) {
		if (unshare(CLONE_NEWPID))
			die("unshare");
		ready_and_sleep();
	}

	/* S3 */
	pid = fork();
	if (pid < 0)
		die("fork");
	if (pid == 0) {
		char path[64];
		int fd;

		snprintf(path, sizeof(path), "/proc/%d/ns/pid", i1);
		fd = open(path, O_RDONLY);
		if (fd < 0 || setns(fd, CLONE_NEWPID))
			die("setns");
		close(fd);
		pid = fork();
		if (pid < 0)
			die("fork");
		if (pid == 0)
			ready_and_sleep();
		ready_and_sleep();
	}

	start_thread();
	serve(0, reap_zombies);
}

static pid_t make_tree(void)
{
	return clone_userns(0, "0 100000 65536", "0 200000 65536", 0, CLONE_NEWPID, run_u1);
}

static int check_after(void)
{
	const char *want = " Z1 exit 3 Z2 signal 15";
	char buf[1024];

	if (ask(0, buf, sizeof(buf))) {
		fail("U1 does not answer");
		return -1;
	}
	test_msg("U1:%s\n", buf);
	if (strcmp(buf, want)) {
		fail("U1 reaped%s, expected%s", buf, want);
		return -1;
	}
	return 0;
}
#elif VARIANT == 5
static void add_filter(int nr, int err)
{
	struct sock_filter f[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | err),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog prog = { .len = sizeof(f) / sizeof(f[0]), .filter = f };

	if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog))
		die("seccomp");
}

/* The errno of each probed syscall, 0 if it worked */
static void probe(char *buf, size_t size)
{
	long r[4];
	int e[4], i;

	errno = 0;
	r[0] = syscall(SYS_getpriority, 0, 0);
	e[0] = r[0] < 0 ? errno : 0;
	r[1] = syscall(SYS_getpgid, 0);
	e[1] = r[1] < 0 ? errno : 0;
	r[2] = syscall(SYS_getsid, 0);
	e[2] = r[2] < 0 ? errno : 0;
	r[3] = syscall(SYS_sched_getscheduler, 0);
	e[3] = r[3] < 0 ? errno : 0;
	for (i = 0; i < 4; i++)
		snprintf(buf + strlen(buf), size - strlen(buf), "%s%d", i ? " " : "", e[i]);
}

static void *serve_thread(void *arg)
{
	long k = (long)arg;

	/* The thread of A has a filter of its own */
	if (k == 1)
		add_filter(SYS_getsid, 13);
	serve(k, probe);
	return NULL;
}

static void start_server_thread(long k)
{
	pthread_t t;

	if (pthread_create(&t, NULL, serve_thread, (void *)k))
		die("pthread_create");
}

static void run_b(void)
{
	pid_t c;

	if (getpid() != 1)
		die("B is not an init");
	add_filter(SYS_getpgid, 12);
	c = fork();
	if (c < 0)
		die("fork");
	if (c == 0) {
		add_filter(SYS_sched_getscheduler, 14);
		start_server_thread(4);
		serve(3, probe);
	}
	serve(2, probe);
}

static void run_v(void)
{
	pid_t a;

	if (getpid() != 1)
		die("V is not an init");
	a = fork();
	if (a < 0)
		die("fork");
	if (a == 0) {
		if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
			die("PR_SET_NO_NEW_PRIVS");
		add_filter(SYS_getpriority, 11);
		start_server_thread(1);
		serve(0, probe);
	}
	clone_userns(0, "0 0 1", "0 0 1", 0, CLONE_NEWPID, run_b);
	ready_and_sleep();
}

static pid_t make_tree(void)
{
	return clone_userns(1000, "0 1000 1", "0 1000 1", 1, CLONE_NEWPID, run_v);
}

static const char *probe_want[] = {
	"11 0 0 0",	/* A */
	"11 0 13 0",	/* the thread of A */
	"0 12 0 0",	/* B */
	"0 12 0 14",	/* C */
	"0 12 0 14",	/* the thread of C */
};

static int check_probes(const char *when)
{
	char buf[1024];
	int k;

	for (k = 0; k < 5; k++) {
		if (ask(k, buf, sizeof(buf))) {
			fail("Thread %d does not answer %s", k, when);
			return -1;
		}
		test_msg("probe %d %s: %s\n", k, when, buf);
		if (strcmp(buf, probe_want[k])) {
			fail("Thread %d gives errnos %s %s, expected %s", k, buf, when, probe_want[k]);
			return -1;
		}
	}
	return 0;
}

static int check_before(void)
{
	return check_probes("before C/R");
}

static int check_after(void)
{
	return check_probes("after C/R");
}
#endif

#if VARIANT != 5
static int check_before(void)
{
	return 0;
}
#endif

#if VARIANT < 4
static int check_after(void)
{
	return 0;
}
#endif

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

/* Namespaces are named by the order in which the walk meets them */
#define MAX_NS 64
static ino_t ns_seen[MAX_NS];
static int nr_ns_seen;

static int ns_label(ino_t ino)
{
	int i;

	for (i = 0; i < nr_ns_seen; i++)
		if (ns_seen[i] == ino)
			return i;
	if (nr_ns_seen == MAX_NS)
		return -1;
	ns_seen[nr_ns_seen] = ino;
	return nr_ns_seen++;
}

static int fd_label(int fd)
{
	struct stat st;

	if (fstat(fd, &st))
		return -1;
	return ns_label(st.st_ino);
}

/* "<label>" of the namespace, "/o<label>" of its owner, "/p<label>" of its parent */
static int ns_info(pid_t pid, const char *name, int owner, int parent, char *out, size_t size)
{
	char path[64];
	int fd, ofd, len;

	snprintf(path, sizeof(path), "/proc/%d/ns/%s", pid, name);
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		pr_perror("open %s", path);
		return -1;
	}
	len = snprintf(out, size, " %s=%d", name, fd_label(fd));
	if (owner) {
		ofd = ioctl(fd, NS_GET_USERNS);
		if (ofd < 0) {
			pr_perror("NS_GET_USERNS %s", path);
			close(fd);
			return -1;
		}
		len += snprintf(out + len, size - len, "/o%d", fd_label(ofd));
		close(ofd);
	}
	if (parent) {
		ofd = ioctl(fd, NS_GET_PARENT);
		if (ofd >= 0) {
			len += snprintf(out + len, size - len, "/p%d", fd_label(ofd));
			close(ofd);
		} else
			len += snprintf(out + len, size - len, "/p-");
	}
	close(fd);
	return len;
}

static int read_file_line(pid_t pid, const char *name, char *out, size_t size)
{
	char path[64], buf[512];
	ssize_t n, i;
	int fd, len;

	snprintf(path, sizeof(path), "/proc/%d/%s", pid, name);
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		pr_perror("open %s", path);
		return -1;
	}
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n < 0) {
		pr_perror("read %s", path);
		return -1;
	}
	buf[n] = 0;
	for (i = 0; i < n; i++)
		if (buf[i] == '\n')
			buf[i] = ';';
	/* squeeze the spaces of the map columns */
	len = snprintf(out, size, " %s=[", name);
	for (i = 0; i < n && len < (int)size - 2; i++) {
		if (buf[i] == ' ' && (i == 0 || buf[i - 1] == ' ' || buf[i - 1] == ';'))
			continue;
		out[len++] = buf[i];
	}
	len += snprintf(out + len, size - len, "]");
	return len;
}

/* The flags of lo and the number of links in the net namespace of @pid */
static int net_info(pid_t pid, char *out, size_t size)
{
	int p[2], status, len = -1;
	char path[64], buf[64];
	pid_t c;

	if (pipe(p))
		return -1;
	c = fork();
	if (c < 0)
		return -1;
	if (c == 0) {
		struct if_nameindex *ifs, *i;
		struct ifreq ifr = {};
		int fd, sk, n = 0;

		snprintf(path, sizeof(path), "/proc/%d/ns/net", pid);
		fd = open(path, O_RDONLY);
		if (fd < 0 || setns(fd, CLONE_NEWNET))
			_exit(1);
		sk = socket(AF_INET, SOCK_DGRAM, 0);
		strcpy(ifr.ifr_name, "lo");
		if (sk < 0 || ioctl(sk, SIOCGIFFLAGS, &ifr))
			_exit(1);
		ifs = if_nameindex();
		for (i = ifs; i && i->if_index; i++)
			n++;
		snprintf(buf, sizeof(buf), " lo=%s links=%d", (ifr.ifr_flags & IFF_UP) ? "up" : "down", n);
		if (write(p[1], buf, strlen(buf) + 1) < 0)
			_exit(1);
		_exit(0);
	}
	close(p[1]);
	if (read(p[0], buf, sizeof(buf)) > 0)
		len = snprintf(out, size, "%s", buf);
	close(p[0]);
	if (waitpid(c, &status, 0) != c || status)
		return -1;
	return len;
}

static int is_zombie(pid_t pid)
{
	char path[64], buf[512], *p;
	int fd, n;

	snprintf(path, sizeof(path), "/proc/%d/stat", pid);
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	buf[n] = 0;
	p = strrchr(buf, ')');
	return p && p[1] == ' ' && p[2] == 'Z';
}

/* The pid namespace for children: "-" if it has no init yet */
static int __attribute__((unused)) pfc_info(pid_t pid, char *out, size_t size)
{
	char path[64];

	snprintf(path, sizeof(path), "/proc/%d/ns/pid_for_children", pid);
	if (access(path, F_OK) && errno == ENOENT)
		return snprintf(out, size, " pid_for_children=-");
	return ns_info(pid, "pid_for_children", 1, 1, out, size);
}

static int snap_ns(struct snap *s, pid_t pid)
{
	char out[2048];
	int len, l, zombie;

	zombie = is_zombie(pid);
	if (zombie < 0)
		return -1;

	len = snprintf(out, sizeof(out), "%d ns:", pid);
	if ((l = ns_info(pid, "user", 0, 1, out + len, sizeof(out) - len)) < 0)
		return -1;
	len += l;
	if ((l = ns_info(pid, "pid", 1, 1, out + len, sizeof(out) - len)) < 0)
		return -1;
	len += l;
	/* A zombie has no other namespace links */
	if (zombie) {
		len += snprintf(out + len, sizeof(out) - len, " zombie");
		goto maps;
	}
#if VARIANT >= 4
	if ((l = pfc_info(pid, out + len, sizeof(out) - len)) < 0)
		return -1;
	len += l;
#endif
	if ((l = ns_info(pid, "net", 1, 0, out + len, sizeof(out) - len)) < 0)
		return -1;
	len += l;
	if ((l = net_info(pid, out + len, sizeof(out) - len)) < 0)
		return -1;
	len += l;
maps:
	if ((l = read_file_line(pid, "uid_map", out + len, sizeof(out) - len)) < 0)
		return -1;
	len += l;
	if ((l = read_file_line(pid, "gid_map", out + len, sizeof(out) - len)) < 0)
		return -1;
	len += l;
	if ((l = read_file_line(pid, "setgroups", out + len, sizeof(out) - len)) < 0)
		return -1;
	len += l;
	snprintf(out + len, sizeof(out) - len, "\n");
	return snap_add(s, out);
}

static int cmp_pid(const void *a, const void *b)
{
	return *(const pid_t *)a - *(const pid_t *)b;
}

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

#if VARIANT == 5
#ifndef PTRACE_SECCOMP_GET_FILTER
#define PTRACE_SECCOMP_GET_FILTER 0x420c
#endif

/* The length and a hash of every seccomp filter of thread @tid */
static int filters_info(pid_t tid, char *out, size_t size)
{
	struct sock_filter insns[BPF_MAXINSNS];
	int len = 0, status;
	long i, n;

	if (ptrace(PTRACE_SEIZE, tid, 0, 0)) {
		pr_perror("PTRACE_SEIZE %d", tid);
		return -1;
	}
	if (ptrace(PTRACE_INTERRUPT, tid, 0, 0) || waitpid(tid, &status, __WALL) != tid) {
		pr_perror("Can't stop %d", tid);
		return -1;
	}

	len += snprintf(out + len, size - len, " filters=[");
	for (i = 0;; i++) {
		unsigned int h = 2166136261u;
		unsigned char *p = (unsigned char *)insns;
		long j;

		n = ptrace(PTRACE_SECCOMP_GET_FILTER, tid, i, insns);
		if (n < 0) {
			if (errno == ENOENT || errno == EINVAL)
				break;
			pr_perror("PTRACE_SECCOMP_GET_FILTER %d %ld", tid, i);
			return -1;
		}
		for (j = 0; j < n * (long)sizeof(insns[0]); j++)
			h = (h ^ p[j]) * 16777619u;
		len += snprintf(out + len, size - len, "%s%ld:%08x", i ? " " : "", n, h);
	}
	len += snprintf(out + len, size - len, "]");

	if (ptrace(PTRACE_DETACH, tid, 0, 0)) {
		pr_perror("PTRACE_DETACH %d", tid);
		return -1;
	}
	return len;
}
#endif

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
		/*
		 * Not the state and the groups of the test task: criu does not
		 * restore an empty list of groups of a task of the root user
		 * namespace, this test is not about it.
		 */
		if (!strncmp(line, "NSpid:", 6) || !strncmp(line, "NSpgid:", 7) || !strncmp(line, "NSsid:", 6) ||
		    !strncmp(line, "Uid:", 4) || !strncmp(line, "Gid:", 4) ||
		    (with_state && (!strncmp(line, "State:", 6) || !strncmp(line, "Groups:", 7))) ||
		    (with_state && VARIANT >= 4 && !strncmp(line, "Cap", 3)) ||
		    (with_state && VARIANT >= 5 &&
		     (!strncmp(line, "NoNewPrivs:", 11) || !strncmp(line, "Seccomp", 7)))) {
			line[strcspn(line, "\n")] = 0;
			len += snprintf(out + len, sizeof(out) - len, " [%s]", line);
		}
	}
	fclose(f);
#if VARIANT == 5
	if (with_state) {
		int l = filters_info(tid, out + len, sizeof(out) - len);

		if (l < 0)
			return -1;
		len += l;
	}
#endif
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
	if (snap_ns(s, pid))
		return -1;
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
	nr_ns_seen = 0;
	return snap_task(s, getpid());
}

int main(int argc, char **argv)
{
	struct snap before, after;
	pid_t top;
	int i, status;
	char c;

	test_init(argc, argv);

	if (pipe(ready_pipe)) {
		pr_perror("pipe");
		return 1;
	}
	for (i = 0; i < MAX_SRV; i++) {
		if (pipe(cmd_pipe[i]) || pipe(res_pipe[i])) {
			pr_perror("pipe");
			return 1;
		}
	}

	top = make_tree();
	close(ready_pipe[1]);

	for (i = 0; i < NR_READY; i++) {
		if (read(ready_pipe[0], &c, 1) != 1) {
			pr_perror("Not all tasks are ready (%d)", i);
			kill(top, SIGKILL);
			return 1;
		}
	}

	if (take_snap(&before)) {
		kill(top, SIGKILL);
		return 1;
	}
	print_snap("before", &before);
	if (before.nr_tasks != NR_TASKS) {
		fail("%d tasks, expected %d", before.nr_tasks, NR_TASKS);
		kill(top, SIGKILL);
		return 1;
	}

	if (check_before()) {
		kill(top, SIGKILL);
		return 1;
	}

	test_daemon();
	test_waitsig();

	if (take_snap(&after)) {
		fail("Can't read the tree after restore");
		kill(top, SIGKILL);
		return 1;
	}

	if (strcmp(before.buf, after.buf)) {
		print_snap("after", &after);
		fail("The tree or its namespaces changed");
		kill(top, SIGKILL);
		return 1;
	}

	if (check_after()) {
		kill(top, SIGKILL);
		return 1;
	}

	/* Killing the first init kills every task of the nested namespaces */
	kill(top, SIGKILL);
	if (waitpid(top, &status, 0) != top) {
		fail("waitpid");
		return 1;
	}

	pass();
	return 0;
}
