#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <sys/un.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <linux/sockios.h>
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
#include <sys/ipc.h>
#include <sys/shm.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/utsname.h>
#include <sys/stat.h>
#include <sys/mount.h>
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
 * VARIANT 6 (userns_sk01): sockets in net namespaces owned by a nested
 * user namespace.
 *   N1  init of R1, in UN (owner 0, "0 100000 65536") and in NA owned by
 *       UN with lo up, with a thread
 *   N2  child of N1 in NB, also owned by UN, with lo up
 *   Each of N1 and N2 has a TCP listener on 127.0.0.1:7001, a UDP socket
 *   bound to 127.0.0.1:7002 and one connected to it, a unix stream pair
 *   with 5 bytes queued, a unix datagram socket bound to an abstract name
 *   (the same one in both) and one connected to it, a netlink route socket
 *   bound to RTMGRP_LINK, a packet socket bound to lo, and unbound TCP,
 *   UDP and netlink sockets. T has a UDP socket and a unix stream pair in
 *   its own net namespace.
 * T reads, for every socket of every task (with pidfd_getfd()): its net
 * namespace, family, type, protocol, local and peer addresses, whether it
 * listens, the TCP state and the bytes queued. After restore, N1 and N2
 * connect to their listener, read the queued bytes and exchange a
 * datagram on the abstract name.
 *
 * VARIANT 7 (userns_utsipc01): uts and ipc namespaces owned by nested user
 * namespaces.
 *   C1  init of P1, in UC (owner 0, "0 100000 65536"), in a uts namespace
 *       and an ipc namespace owned by UC, with a thread. Its ipc namespace
 *       has a shm segment with data, a message queue with two messages, a
 *       semaphore set and kernel/msgmax changed.
 *   C2  child of C1 in another uts namespace owned by UC, same ipc
 *   C3  child of C1 in UD nested in UC ("0 0 1000"), with its own uts and
 *       ipc namespaces owned by UD and its own shm segment
 * T reads, for every task, the hostname and domainname of its uts
 * namespace, and the ipc objects (/proc/sysvipc, the shm data, the queue
 * sizes, the semaphore values) and kernel/msgmax of its ipc namespace, from
 * a child of T in those namespaces.
 *
 * VARIANT 8 (userns_mntns01): mount namespaces owned by nested user
 * namespaces, with the mounts of a nested container in D (a directory
 * made by T).
 *   M1  init of P1, in UM (owner 0, "0 100000 65536"), in a mount
 *       namespace owned by UM with everything private, with a thread. It
 *       mounts a tmpfs on D/tmp with a file, a tmpfs on D/tmp/sub/in, a
 *       read-only bind of D/tmp/sub on D/bind, and proc of P1 on D/proc,
 *       makes D/tmp shared and binds D/tmp/sub on D/bind2, a peer of it.
 *   M3  child of M1, init of P3 (owned by UM), in the mount namespace of
 *       M1, where it mounts proc of P3 on D/proc3, before M2 is made.
 *   M2  child of M1, init of P2, in UM2 nested in UM ("0 0 1000"), in a
 *       mount namespace owned by UM2 copied from the one of M1, with a
 *       slave of D/tmp. It mounts a tmpfs on D/tmp/x and proc of P2 on
 *       D/proc2, and makes D/tmp shared too.
 * VARIANT 9 (userns_container01): a container in a container, with all of
 * the above together. The outer one is the init of P1, in UO (owner 0,
 * "0 100000 65536"), with net, mount, uts and ipc namespaces of its own
 * owned by UO, sockets, ipc objects, a tmpfs with a file, a read-only bind
 * mount, a proc of P1, a zombie with other uids and a thread. The inner one
 * is its child, the init of P2 in UI nested in UO (setgroups deny), with
 * namespaces of every type of its own owned by UI, its mount namespace
 * copied from the one of the outer one with a slave of its tmpfs, its own
 * tmpfs and proc of P2, sockets, a shm segment, a zombie, a seccomp filter
 * with no_new_privs and a thread. T compares everything the variants above
 * compare, and after restore both containers use their sockets, mounts
 * and proc, and the inner one checks its filter.
 *
 * VARIANT 10 (userns_chrome01): the namespaces of the Chrome (and Electron)
 * sandbox. Chrome clones its zygote with CLONE_NEWUSER, CLONE_NEWPID and
 * CLONE_NEWNET, and the zygote then unshares a second user namespace, so the
 * first one is left with no task but still owns the pid and net namespaces.
 *   Z   init of P1 and in N1, both owned by UA (owner 1000, uid 1000 and
 *       gid 1000 mapped to themselves, "1000 1000 1", setgroups deny, as
 *       Chrome maps them: gid 0 has no mapping); Z unshares UB nested in UA
 *       (the same maps, written by Z itself), so no task is in UA. It has a
 *       thread. Its tasks have the groups 4, 24, 27 and 1000 of T, of
 *       which UA and UB map only 1000.
 *   R1  child of Z, init of P2 owned by UB, own session, with a thread
 *   R2  child of Z, init of P3 owned by UB, own session, with a thread
 *   With AppArmor, R1 and R2 are in the profile criu_test, as Chrome is in
 *   its own.
 *   K   child of Z in P1, own session, with a thread; it keeps
 *       /proc/<Z>/fdinfo open, and every task has oom_score_adj 300
 *
 * T reads, for every task, which mount namespace it is in and its owner,
 * and the mounts under D in its mountinfo (mount point, root, type,
 * source, options and propagation, with the peer groups by label). After
 * restore, M1 and M2 read the file, check that their proc shows their pid
 * namespace and remount their tmpfs, which only works if the user
 * namespace that owns the mount namespace also owns the tmpfs.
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
#elif VARIANT == 6
#define NR_TASKS 3
#define NR_READY 2
#elif VARIANT == 7
#define NR_TASKS 4
#define NR_READY 3
#elif VARIANT == 8
#define NR_TASKS 4
#define NR_READY 3
#elif VARIANT == 9
#define NR_TASKS 5
#define NR_READY 2
#elif VARIANT == 10
#define NR_TASKS 5
#define NR_READY 4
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

/* The request being answered: 'q' after C/R, 'b' before */
static char cur_cmd;

/* Tell T it is ready, then answer its requests with @fn */
static void __attribute__((unused)) serve(int k, void (*fn)(char *buf, size_t size))
{
	char c, buf[1024];

	ready();
	while (1) {
		if (read(cmd_pipe[k][0], &c, 1) != 1)
			die("read");
		cur_cmd = c;
		memset(buf, 0, sizeof(buf));
		fn(buf, sizeof(buf));
		if (write(res_pipe[k][1], buf, strlen(buf) + 1) < 0)
			die("write");
	}
}

static int __attribute__((unused)) ask_cmd(int k, char c, char *buf, size_t size)
{
	ssize_t n;

	if (write(cmd_pipe[k][1], &c, 1) != 1)
		return -1;
	n = read(res_pipe[k][0], buf, size - 1);
	if (n <= 0)
		return -1;
	buf[n] = 0;
	return 0;
}

static int __attribute__((unused)) ask(int k, char *buf, size_t size)
{
	return ask_cmd(k, 'q', buf, size);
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

#if VARIANT == 10
/* Chrome keeps its own uid and gid, the only ones its maps map */
#define CHILD_ID 1000
#else
#define CHILD_ID 0
#endif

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
		if (setresgid(CHILD_ID, CHILD_ID, CHILD_ID) || setresuid(CHILD_ID, CHILD_ID, CHILD_ID))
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
#endif

#if VARIANT == 5 || VARIANT == 9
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

#if VARIANT == 5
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
#endif

#if VARIANT == 6 || VARIANT == 9
struct snap;
static int snap_add(struct snap *s, const char *str);
static int fd_label(int fd);

struct net_sks {
	int tcp_listen, udp_bound, udp_conn, unix_pair[2], dgram_bound, dgram_conn, nl, packet;
	int tcp_unbound, udp_unbound, nl_unbound;
};

static struct net_sks sks;

static void lo_up(void)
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
}

static void lo_addr(struct sockaddr_in *a, int port)
{
	memset(a, 0, sizeof(*a));
	a->sin_family = AF_INET;
	a->sin_port = htons(port);
	a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
}

static socklen_t abstract_addr(struct sockaddr_un *a)
{
	const char name[] = "userns_sk01";

	memset(a, 0, sizeof(*a));
	a->sun_family = AF_UNIX;
	memcpy(a->sun_path + 1, name, sizeof(name) - 1);
	return offsetof(struct sockaddr_un, sun_path) + sizeof(name);
}

static void make_sockets(void)
{
	struct sockaddr_nl nl = { .nl_family = AF_NETLINK, .nl_groups = RTMGRP_LINK };
	struct sockaddr_ll ll = { .sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ALL) };
	struct sockaddr_un un;
	struct sockaddr_in a;
	socklen_t ul;
	int one = 1;

	lo_up();

	sks.tcp_listen = socket(AF_INET, SOCK_STREAM, 0);
	lo_addr(&a, 7001);
	if (sks.tcp_listen < 0 || setsockopt(sks.tcp_listen, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) ||
	    bind(sks.tcp_listen, (struct sockaddr *)&a, sizeof(a)) || listen(sks.tcp_listen, 4))
		die("tcp listen");

	sks.udp_bound = socket(AF_INET, SOCK_DGRAM, 0);
	lo_addr(&a, 7002);
	if (sks.udp_bound < 0 || bind(sks.udp_bound, (struct sockaddr *)&a, sizeof(a)))
		die("udp bind");
	sks.udp_conn = socket(AF_INET, SOCK_DGRAM, 0);
	if (sks.udp_conn < 0 || connect(sks.udp_conn, (struct sockaddr *)&a, sizeof(a)))
		die("udp connect");

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sks.unix_pair) || write(sks.unix_pair[0], "hello", 5) != 5)
		die("unix pair");

	ul = abstract_addr(&un);
	sks.dgram_bound = socket(AF_UNIX, SOCK_DGRAM, 0);
	if (sks.dgram_bound < 0 || bind(sks.dgram_bound, (struct sockaddr *)&un, ul))
		die("unix dgram bind");
	sks.dgram_conn = socket(AF_UNIX, SOCK_DGRAM, 0);
	if (sks.dgram_conn < 0 || connect(sks.dgram_conn, (struct sockaddr *)&un, ul))
		die("unix dgram connect");

	sks.nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
	if (sks.nl < 0 || bind(sks.nl, (struct sockaddr *)&nl, sizeof(nl)))
		die("netlink");

	ll.sll_ifindex = if_nametoindex("lo");
	sks.packet = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
	if (sks.packet < 0 || bind(sks.packet, (struct sockaddr *)&ll, sizeof(ll)))
		die("packet");

	/* sock_diag does not show these, dump asks the sockets for their net namespace */
	sks.tcp_unbound = socket(AF_INET, SOCK_STREAM, 0);
	sks.udp_unbound = socket(AF_INET, SOCK_DGRAM, 0);
	sks.nl_unbound = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
	if (sks.tcp_unbound < 0 || sks.udp_unbound < 0 || sks.nl_unbound < 0)
		die("unbound sockets");
}

/* Use the sockets of the task in its net namespace */
static void use_sockets(char *buf, size_t size)
{
	struct sockaddr_in a;
	char c[8] = {};
	int sk, ask;

	lo_addr(&a, 7001);
	sk = socket(AF_INET, SOCK_STREAM, 0);
	if (sk < 0 || connect(sk, (struct sockaddr *)&a, sizeof(a))) {
		snprintf(buf, size, "connect: %s", strerror(errno));
		return;
	}
	ask = accept(sks.tcp_listen, NULL, NULL);
	if (ask < 0 || write(sk, "t", 1) != 1 || read(ask, c, 1) != 1 || c[0] != 't') {
		snprintf(buf, size, "tcp: %s", strerror(errno));
		return;
	}
	close(sk);
	close(ask);

	if (read(sks.unix_pair[1], c, 5) != 5 || memcmp(c, "hello", 5)) {
		snprintf(buf, size, "unix: %s", strerror(errno));
		return;
	}

	if (write(sks.dgram_conn, "d", 1) != 1 || read(sks.dgram_bound, c, 1) != 1 || c[0] != 'd') {
		snprintf(buf, size, "dgram: %s", strerror(errno));
		return;
	}

	if (write(sks.udp_conn, "u", 1) != 1 || read(sks.udp_bound, c, 1) != 1 || c[0] != 'u') {
		snprintf(buf, size, "udp: %s", strerror(errno));
		return;
	}

	snprintf(buf, size, "ok");
}

#if VARIANT == 6
static void run_n2(void)
{
	make_sockets();
	serve(1, use_sockets);
}

static void run_n1(void)
{
	pid_t n2;

	if (getpid() != 1)
		die("N1 is not an init");
	make_sockets();
	n2 = spawn(CLONE_NEWNET);
	if (n2 < 0)
		die("clone");
	if (n2 == 0)
		run_n2();
	start_thread();
	serve(0, use_sockets);
}

static pid_t make_tree(void)
{
	pid_t pid;
	int sk, pair[2];
	struct sockaddr_in a;

	pid = clone_userns(0, "0 100000 65536", "0 100000 65536", 0, CLONE_NEWPID | CLONE_NEWNET, run_n1);

	/* Sockets of T, in its own net namespace */
	lo_addr(&a, 0);
	sk = socket(AF_INET, SOCK_DGRAM, 0);
	if (sk < 0 || bind(sk, (struct sockaddr *)&a, sizeof(a)))
		die("udp");
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) || write(pair[0], "abc", 3) != 3)
		die("unix pair");
	return pid;
}

static int check_after(void)
{
	char buf[1024];
	int k;

	for (k = 0; k < 2; k++) {
		if (ask(k, buf, sizeof(buf))) {
			fail("N%d does not answer", k + 1);
			return -1;
		}
		test_msg("N%d: %s\n", k + 1, buf);
		if (strcmp(buf, "ok")) {
			fail("N%d can't use its sockets: %s", k + 1, buf);
			return -1;
		}
	}
	return 0;
}
#endif

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_pidfd_getfd
#define SYS_pidfd_getfd 438
#endif

static int addr_str(int family, struct sockaddr_storage *ss, socklen_t len, char *out, size_t size)
{
	char a[INET6_ADDRSTRLEN];

	switch (family) {
	case AF_INET: {
		struct sockaddr_in *in = (struct sockaddr_in *)ss;

		inet_ntop(AF_INET, &in->sin_addr, a, sizeof(a));
		return snprintf(out, size, "%s:%d", a, ntohs(in->sin_port));
	}
	case AF_UNIX: {
		struct sockaddr_un *un = (struct sockaddr_un *)ss;
		int n = len - offsetof(struct sockaddr_un, sun_path);

		if (n <= 0)
			return snprintf(out, size, "-");
		if (un->sun_path[0])
			return snprintf(out, size, "%.*s", n, un->sun_path);
		return snprintf(out, size, "@%.*s", n - 1, un->sun_path + 1);
	}
	case AF_NETLINK: {
		struct sockaddr_nl *nl = (struct sockaddr_nl *)ss;

		/* The port id is the pid of the task, the ids of the pid namespaces are checked elsewhere */
		return snprintf(out, size, "nl:%s/%x", nl->nl_pid ? "pid" : "0", nl->nl_groups);
	}
	case AF_PACKET: {
		struct sockaddr_ll *ll = (struct sockaddr_ll *)ss;

		return snprintf(out, size, "ll:%d/%x", ll->sll_ifindex, ntohs(ll->sll_protocol));
	}
	}
	return snprintf(out, size, "?");
}

static int sk_info(int sk, char *out, size_t size)
{
	int domain, type, proto, acc = 0, q = -1, nsfd, len;
	socklen_t l = sizeof(int);
	struct sockaddr_storage ss;
	socklen_t sl;

	if (getsockopt(sk, SOL_SOCKET, SO_DOMAIN, &domain, &l) || getsockopt(sk, SOL_SOCKET, SO_TYPE, &type, &l) ||
	    getsockopt(sk, SOL_SOCKET, SO_PROTOCOL, &proto, &l)) {
		pr_perror("getsockopt");
		return -1;
	}
	getsockopt(sk, SOL_SOCKET, SO_ACCEPTCONN, &acc, &l);

	nsfd = ioctl(sk, SIOCGSKNS);
	if (nsfd < 0) {
		pr_perror("SIOCGSKNS");
		return -1;
	}
	len = snprintf(out, size, " [sk net=%d %d/%d/%d%s", fd_label(nsfd), domain, type, proto, acc ? " listen" : "");
	close(nsfd);

	sl = sizeof(ss);
	memset(&ss, 0, sizeof(ss));
	if (!getsockname(sk, (struct sockaddr *)&ss, &sl)) {
		len += snprintf(out + len, size - len, " local=");
		len += addr_str(domain, &ss, sl, out + len, size - len);
	}
	sl = sizeof(ss);
	memset(&ss, 0, sizeof(ss));
	if (!getpeername(sk, (struct sockaddr *)&ss, &sl)) {
		len += snprintf(out + len, size - len, " peer=");
		len += addr_str(domain, &ss, sl, out + len, size - len);
	}

	if (domain == AF_INET && type == SOCK_STREAM) {
		struct tcp_info ti;
		socklen_t tl = sizeof(ti);

		if (!getsockopt(sk, IPPROTO_TCP, TCP_INFO, &ti, &tl))
			len += snprintf(out + len, size - len, " tcp=%d", ti.tcpi_state);
	}
	if (domain != AF_NETLINK && domain != AF_PACKET && !acc && !ioctl(sk, SIOCINQ, &q))
		len += snprintf(out + len, size - len, " inq=%d", q);
	len += snprintf(out + len, size - len, "]");
	return len;
}

/* The sockets of @pid, by fd */
static int snap_sockets(struct snap *s, pid_t pid)
{
	char path[64], out[4096];
	struct dirent *de;
	int pidfd, len;
	DIR *d;

	pidfd = syscall(SYS_pidfd_open, pid, 0);
	if (pidfd < 0) {
		pr_perror("pidfd_open %d", pid);
		return -1;
	}
	snprintf(path, sizeof(path), "/proc/%d/fd", pid);
	d = opendir(path);
	if (!d) {
		pr_perror("opendir %s", path);
		close(pidfd);
		return -1;
	}

	len = snprintf(out, sizeof(out), "%d sockets:", pid);
	while ((de = readdir(d))) {
		char link[64], target[64];
		ssize_t n;
		int fd, sk, l;

		if (de->d_name[0] == '.')
			continue;
		fd = atoi(de->d_name);
		snprintf(link, sizeof(link), "/proc/%d/fd/%d", pid, fd);
		n = readlink(link, target, sizeof(target) - 1);
		if (n < 0 || strncmp(target, "socket:", 7))
			continue;
		sk = syscall(SYS_pidfd_getfd, pidfd, fd, 0);
		if (sk < 0) {
			pr_perror("pidfd_getfd %d %d", pid, fd);
			closedir(d);
			close(pidfd);
			return -1;
		}
		len += snprintf(out + len, sizeof(out) - len, " %d", fd);
		l = sk_info(sk, out + len, sizeof(out) - len);
		close(sk);
		if (l < 0) {
			closedir(d);
			close(pidfd);
			return -1;
		}
		len += l;
	}
	closedir(d);
	close(pidfd);
	snprintf(out + len, sizeof(out) - len, "\n");
	return snap_add(s, out);
}
#endif

#if VARIANT == 7 || VARIANT == 9
static void set_uts(const char *host, const char *dom)
{
	if (sethostname(host, strlen(host)) || setdomainname(dom, strlen(dom)))
		die("set uts names");
}

static void make_shm(key_t key, const char *data)
{
	int id;
	char *p;

	id = shmget(key, 4096, IPC_CREAT | 0640);
	if (id < 0)
		die("shmget");
	p = shmat(id, NULL, 0);
	if (p == (void *)-1)
		die("shmat");
	strcpy(p, data);
	shmdt(p);
}

static void make_ipc(void)
{
	struct {
		long type;
		char text[16];
	} m = { 1, "first" };
	unsigned short vals[3] = { 3, 0, 7 };
	int q, sem, fd;

	make_shm(0x1234, "shm of C1");

	q = msgget(0x2345, IPC_CREAT | 0600);
	if (q < 0 || msgsnd(q, &m, sizeof(m.text), 0))
		die("msg");
	m.type = 2;
	strcpy(m.text, "second");
	if (msgsnd(q, &m, sizeof(m.text), 0))
		die("msgsnd");

	sem = semget(0x3456, 3, IPC_CREAT | 0660);
	if (sem < 0 || semctl(sem, 0, SETALL, vals))
		die("sem");

	fd = open("/proc/sys/kernel/msgmax", O_WRONLY);
	if (fd < 0 || write(fd, "12345", 5) != 5)
		die("msgmax");
	close(fd);
}

#if VARIANT == 7
static void run_c3(void)
{
	if (unshare(CLONE_NEWUTS | CLONE_NEWIPC))
		die("unshare");
	set_uts("c3-host", "c3-domain");
	make_shm(0x1234, "shm of C3");
	ready_and_sleep();
}

static void run_c1(void)
{
	pid_t c2;

	if (getpid() != 1)
		die("C1 is not an init");
	set_uts("c1-host", "c1-domain");
	make_ipc();

	c2 = spawn(CLONE_NEWUTS);
	if (c2 < 0)
		die("clone");
	if (c2 == 0) {
		set_uts("c2-host", "c2-domain");
		ready_and_sleep();
	}
	clone_userns(0, "0 0 1000", "0 0 1000", 0, 0, run_c3);
	start_thread();
	ready_and_sleep();
}

static pid_t make_tree(void)
{
	return clone_userns(0, "0 100000 65536", "0 100000 65536", 0, CLONE_NEWPID | CLONE_NEWUTS | CLONE_NEWIPC,
			    run_c1);
}

static int check_after(void)
{
	return 0;
}
#endif

/* The columns @cols (a bit mask) of /proc/sysvipc/<name> */
static int sysvipc_info(const char *name, unsigned int cols, char *out, size_t size)
{
	char path[64], line[512];
	int len = 0, first = 1;
	FILE *f;

	snprintf(path, sizeof(path), "/proc/sysvipc/%s", name);
	f = fopen(path, "r");
	if (!f)
		return -1;
	len += snprintf(out + len, size - len, " %s=[", name);
	while (fgets(line, sizeof(line), f)) {
		char *tok, *save;
		int c = 0;

		if (first) {
			first = 0;
			continue;
		}
		for (tok = strtok_r(line, " \t\n", &save); tok; tok = strtok_r(NULL, " \t\n", &save), c++)
			if (c < 32 && (cols & (1u << c)))
				len += snprintf(out + len, size - len, "%s%s", c ? " " : "", tok);
		len += snprintf(out + len, size - len, ";");
	}
	fclose(f);
	len += snprintf(out + len, size - len, "]");
	return len;
}

/* Run in the uts and ipc namespaces of a task */
static int uts_ipc_dump(char *out, size_t size)
{
	struct msqid_ds mq;
	struct utsname u;
	unsigned short vals[3];
	char buf[64] = {};
	int len, l, id, fd;
	char *p;

	if (uname(&u))
		return -1;
	len = snprintf(out, size, " host=%s dom=%s", u.nodename, u.domainname);

	/*
	 * Not the pids and the times: shm "key shmid perms size nattch uid gid
	 * cuid cgid", msg "key msqid perms cbytes qnum uid gid cuid cgid", sem
	 * "key semid perms nsems uid gid cuid cgid".
	 */
	if ((l = sysvipc_info("shm", 0x7cf, out + len, size - len)) < 0)
		return -1;
	len += l;
	if ((l = sysvipc_info("msg", 0x79f, out + len, size - len)) < 0)
		return -1;
	len += l;
	if ((l = sysvipc_info("sem", 0xff, out + len, size - len)) < 0)
		return -1;
	len += l;

	id = shmget(0x1234, 0, 0);
	if (id >= 0) {
		p = shmat(id, NULL, SHM_RDONLY);
		if (p == (void *)-1)
			return -1;
		len += snprintf(out + len, size - len, " shmdata=%.32s", p);
		shmdt(p);
	}
	id = msgget(0x2345, 0);
	if (id >= 0) {
		if (msgctl(id, IPC_STAT, &mq))
			return -1;
		len += snprintf(out + len, size - len, " msgq=%lu/%lu", (unsigned long)mq.msg_qnum,
				(unsigned long)mq.msg_cbytes);
	}
	id = semget(0x3456, 0, 0);
	if (id >= 0) {
		if (semctl(id, 0, GETALL, vals))
			return -1;
		len += snprintf(out + len, size - len, " sem=%d,%d,%d", vals[0], vals[1], vals[2]);
	}

	fd = open("/proc/sys/kernel/msgmax", O_RDONLY);
	if (fd < 0 || read(fd, buf, sizeof(buf) - 1) <= 0)
		return -1;
	close(fd);
	buf[strcspn(buf, "\n")] = 0;
	len += snprintf(out + len, size - len, " msgmax=%s", buf);
	return len;
}

static int uts_ipc_info(pid_t pid, char *out, size_t size)
{
	char path[64], buf[2048];
	int p[2], status, len = -1;
	pid_t c;

	if (pipe(p))
		return -1;
	c = fork();
	if (c < 0)
		return -1;
	if (c == 0) {
		int fd, n;

		snprintf(path, sizeof(path), "/proc/%d/ns/uts", pid);
		fd = open(path, O_RDONLY);
		if (fd < 0 || setns(fd, CLONE_NEWUTS))
			_exit(1);
		snprintf(path, sizeof(path), "/proc/%d/ns/ipc", pid);
		fd = open(path, O_RDONLY);
		if (fd < 0 || setns(fd, CLONE_NEWIPC))
			_exit(1);
		n = uts_ipc_dump(buf, sizeof(buf));
		if (n < 0 || write(p[1], buf, n + 1) < 0)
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
#endif

#if VARIANT == 8 || VARIANT == 9
#if VARIANT == 8
#define MNT_DIR "userns_mntns01.mnt"
#else
#define MNT_DIR "userns_container01.mnt"
#endif

static void do_mount(const char *src, const char *dst, const char *type, unsigned long flags, const char *data)
{
	if (mount(src, dst, type, flags, data)) {
		pr_perror("mount %s on %s", type ? type : src, dst);
		_exit(1);
	}
}

static void write_str(const char *path, const char *str)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);

	if (fd < 0 || write(fd, str, strlen(str)) != (ssize_t)strlen(str))
		die(path);
	close(fd);
}

/*
 * The mounts a mount namespace got when it was copied into a less
 * privileged user namespace are locked: /proc can't be removed (EINVAL).
 */
static const char *lock_state(void)
{
	if (!umount2("/proc", MNT_DETACH))
		return "unlocked";
	return errno == EINVAL ? "locked" : "error";
}

/* What a task of the container sees, after restore ('b': only the locks, before) */
static void check_mounts(char *buf, size_t size, const char *tmp, const char *procdir)
{
	char path[128], data[64] = {};
	int fd, n;

	if (cur_cmd == 'b') {
		snprintf(buf, size, "%s", lock_state());
		return;
	}

	snprintf(path, sizeof(path), "%s/f", tmp);
	fd = open(path, O_RDONLY);
	if (fd < 0 || (n = read(fd, data, sizeof(data) - 1)) < 0) {
		snprintf(buf, size, "read %s: %s", path, strerror(errno));
		return;
	}
	close(fd);
	data[n] = 0;

	/* pid 1 of the proc mount is the init of the pid namespace of the task */
	snprintf(path, sizeof(path), "%s/1/ns/pid", procdir);
	{
		struct stat a, b;

		if (stat(path, &a) || stat("/proc/self/ns/pid", &b)) {
			snprintf(buf, size, "stat %s: %s", path, strerror(errno));
			return;
		}
		if (a.st_ino != b.st_ino) {
			snprintf(buf, size, "%s is not the proc of the pid namespace of the task", procdir);
			return;
		}
	}

	if (mount(NULL, tmp, NULL, MS_REMOUNT, "size=2m")) {
		snprintf(buf, size, "remount %s: %s", tmp, strerror(errno));
		return;
	}
	snprintf(buf, size, "ok %s %s", data, lock_state());
}

#if VARIANT == 8
static void check_m1(char *buf, size_t size)
{
	check_mounts(buf, size, MNT_DIR "/tmp", MNT_DIR "/proc");
}

static void check_m2(char *buf, size_t size)
{
	check_mounts(buf, size, MNT_DIR "/tmp/x", MNT_DIR "/proc2");
}

static void check_m3(char *buf, size_t size)
{
	check_mounts(buf, size, MNT_DIR "/tmp", MNT_DIR "/proc3");
}

static int m3_pipe[2];

/* In the mount namespace of M1, the init of P3 mounts the proc of P3 */
static void run_m3(void)
{
	if (getpid() != 1)
		die("M3 is not an init");
	do_mount("proc", MNT_DIR "/proc3", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
	/* M2 is a copy of the mount namespace with it */
	if (write(m3_pipe[1], "m", 1) != 1)
		die("write");
	serve(2, check_m3);
}

static void run_m2(void)
{
	if (getpid() != 1)
		die("M2 is not an init");
	do_mount("none", MNT_DIR "/tmp", NULL, MS_SLAVE, NULL);
	do_mount("tmpfs", MNT_DIR "/tmp/x", "tmpfs", 0, "size=1m");
	write_str(MNT_DIR "/tmp/x/f", "m2-data");
	do_mount("proc", MNT_DIR "/proc2", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
	/* A slave that is shared too */
	do_mount("none", MNT_DIR "/tmp", NULL, MS_SHARED, NULL);
	serve(1, check_m2);
}

static void run_m1(void)
{
	pid_t m3;
	char c;

	if (getpid() != 1)
		die("M1 is not an init");
	if (pipe(m3_pipe))
		die("pipe");
	do_mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL);
	do_mount("tmpfs", MNT_DIR "/tmp", "tmpfs", 0, "size=1m,mode=755");
	write_str(MNT_DIR "/tmp/f", "m1-data");
	if (mkdir(MNT_DIR "/tmp/sub", 0755) || mkdir(MNT_DIR "/tmp/sub/in", 0755) || mkdir(MNT_DIR "/tmp/x", 0755))
		die("mkdir");
	do_mount("tmpfs", MNT_DIR "/tmp/sub/in", "tmpfs", 0, "size=512k");
	do_mount(MNT_DIR "/tmp/sub", MNT_DIR "/bind", NULL, MS_BIND, NULL);
	do_mount(NULL, MNT_DIR "/bind", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL);
	do_mount("proc", MNT_DIR "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
	/* M2 gets a slave of D/tmp, D/bind2 is a peer of it */
	do_mount("none", MNT_DIR "/tmp", NULL, MS_SHARED, NULL);
	do_mount(MNT_DIR "/tmp/sub", MNT_DIR "/bind2", NULL, MS_BIND, NULL);

	m3 = spawn(CLONE_NEWPID);
	if (m3 < 0)
		die("clone");
	if (m3 == 0)
		run_m3();
	if (read(m3_pipe[0], &c, 1) != 1)
		die("read");

	clone_userns(0, "0 0 1000", "0 0 1000", 0, CLONE_NEWPID | CLONE_NEWNS, run_m2);
	start_thread();
	serve(0, check_m1);
}

static pid_t make_tree(void)
{
	const char *dirs[] = { MNT_DIR,		 MNT_DIR "/tmp",   MNT_DIR "/bind",  MNT_DIR "/bind2",
			       MNT_DIR "/proc", MNT_DIR "/proc2", MNT_DIR "/proc3" };
	size_t i;

	for (i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++)
		if (mkdir(dirs[i], 0755) && errno != EEXIST)
			die("mkdir");
	return clone_userns(0, "0 100000 65536", "0 100000 65536", 0, CLONE_NEWPID | CLONE_NEWNS, run_m1);
}

static int check_before(void)
{
	char buf[1024];
	int k;

	for (k = 0; k < 3; k++) {
		if (ask_cmd(k, 'b', buf, sizeof(buf))) {
			fail("M%d does not answer", k + 1);
			return -1;
		}
		test_msg("M%d before C/R: %s\n", k + 1, buf);
		if (strcmp(buf, "locked")) {
			fail("M%d before C/R: %s, expected locked", k + 1, buf);
			return -1;
		}
	}
	return 0;
}

static int check_after(void)
{
	const char *want[] = { "ok m1-data locked", "ok m2-data locked", "ok m1-data locked" };
	char buf[1024];
	int k;

	for (k = 0; k < 3; k++) {
		if (ask(k, buf, sizeof(buf))) {
			fail("M%d does not answer", k + 1);
			return -1;
		}
		test_msg("M%d: %s\n", k + 1, buf);
		if (strcmp(buf, want[k])) {
			fail("M%d: %s, expected %s", k + 1, buf, want[k]);
			return -1;
		}
	}
	return 0;
}
#endif

#define MAX_PEERS 64
static int peer_ids[MAX_PEERS], nr_peers;

static int peer_label(int id)
{
	int i;

	for (i = 0; i < nr_peers; i++)
		if (peer_ids[i] == id)
			return i;
	if (nr_peers == MAX_PEERS)
		return -1;
	peer_ids[nr_peers] = id;
	return nr_peers++;
}

struct mnt_line {
	char mp[PATH_MAX];
	char text[2048];
};

static int cmp_mnt_line(const void *a, const void *b)
{
	const struct mnt_line *x = a, *y = b;
	int r = strcmp(x->mp, y->mp);

	/* Overmounts at the same place keep their order */
	return r ? r : (x < y ? -1 : 1);
}

#define MAX_MNT_LINES 64

/*
 * The mounts under D in the mountinfo of @pid, with peer groups by label,
 * sorted by mount point: the kernel lists mounts in the order they were
 * attached, which restore does not keep for mounts at different places.
 */
static int mounts_info(pid_t pid, char *out, size_t size)
{
	static struct mnt_line lines[MAX_MNT_LINES];
	char path[64], *line = NULL, cwd[PATH_MAX];
	size_t lsize = 0, dlen;
	int len = 0, n = 0, i;
	FILE *f;

	if (!getcwd(cwd, sizeof(cwd)))
		return -1;
	snprintf(cwd + strlen(cwd), sizeof(cwd) - strlen(cwd), "/%s", MNT_DIR);
	dlen = strlen(cwd);

	snprintf(path, sizeof(path), "/proc/%d/mountinfo", pid);
	f = fopen(path, "r");
	if (!f)
		return -1;
	while (getline(&line, &lsize, f) > 0) {
		char root[PATH_MAX], mp[PATH_MAX], opts[256], type[64], src[256], sopts[512];
		char *sep, *tag, *save;
		int id, pid_, maj, mnr, off = 0, l;

		sep = strstr(line, " - ");
		if (!sep)
			continue;
		*sep = 0;
		if (sscanf(line, "%d %d %d:%d %s %s %s%n", &id, &pid_, &maj, &mnr, root, mp, opts, &off) != 7)
			continue;
		if (strncmp(mp, cwd, dlen) || (mp[dlen] && mp[dlen] != '/'))
			continue;
		if (sscanf(sep + 3, "%63s %255s %511s", type, src, sopts) != 3)
			continue;
		if (n == MAX_MNT_LINES)
			break;
		snprintf(lines[n].mp, sizeof(lines[n].mp), "%s", mp + dlen);
		l = snprintf(lines[n].text, sizeof(lines[n].text), "{%s %s %s %s %s %s", mp + dlen, root, type, src,
			     opts, sopts);
		for (tag = strtok_r(line + off, " ", &save); tag; tag = strtok_r(NULL, " ", &save)) {
			int peer;

			if (sscanf(tag, "shared:%d", &peer) == 1)
				l += snprintf(lines[n].text + l, sizeof(lines[n].text) - l, " shared:%d", peer);
			else if (sscanf(tag, "master:%d", &peer) == 1)
				l += snprintf(lines[n].text + l, sizeof(lines[n].text) - l, " master:%d", peer);
			else
				l += snprintf(lines[n].text + l, sizeof(lines[n].text) - l, " %s", tag);
		}
		snprintf(lines[n].text + l, sizeof(lines[n].text) - l, "}");
		n++;
	}
	free(line);
	fclose(f);

	qsort(lines, n, sizeof(lines[0]), cmp_mnt_line);

	/* The peer groups by label, in the sorted order */
	len += snprintf(out + len, size - len, " mounts=[");
	for (i = 0; i < n; i++) {
		char *p = lines[i].text, *q;
		int peer;

		while ((q = strstr(p, ":")) && (q - p) >= 6 &&
		       (!strncmp(q - 6, "shared", 6) || !strncmp(q - 6, "master", 6))) {
			len += snprintf(out + len, size - len, "%.*s", (int)(q + 1 - p), p);
			peer = strtol(q + 1, &p, 10);
			len += snprintf(out + len, size - len, "%d", peer_label(peer));
		}
		len += snprintf(out + len, size - len, "%s", p);
	}
	len += snprintf(out + len, size - len, "]");
	return len;
}
#endif

#if VARIANT == 9
static void wait_zombie(pid_t pid)
{
	siginfo_t si;

	if (waitid(P_PID, pid, &si, WEXITED | WNOWAIT))
		die("waitid");
}

static void check_container(char *buf, size_t size, const char *tmp, const char *procdir, int seccomp)
{
	char sk[256] = {}, mnt[256] = {}, sc[64] = {};

	if (cur_cmd == 'b') {
		check_mounts(buf, size, tmp, procdir);
		return;
	}
	use_sockets(sk, sizeof(sk));
	check_mounts(mnt, sizeof(mnt), tmp, procdir);
	if (seccomp)
		probe(sc, sizeof(sc));
	snprintf(buf, size, "%s|%s|%s", sk, mnt, sc);
}

static void check_outer(char *buf, size_t size)
{
	check_container(buf, size, MNT_DIR "/tmp", MNT_DIR "/proc", 0);
}

static void check_inner(char *buf, size_t size)
{
	check_container(buf, size, MNT_DIR "/tmp/x", MNT_DIR "/proc2", 1);
}

/* The inner container: init of P2, in UI, with its own namespaces of every type */
static void run_inner(void)
{
	pid_t z;

	if (getpid() != 1)
		die("the inner container is not an init");
	set_uts("inner-host", "inner-domain");
	make_shm(0x1234, "shm of the inner container");
	make_sockets();
	do_mount("none", MNT_DIR "/tmp", NULL, MS_SLAVE, NULL);
	do_mount("tmpfs", MNT_DIR "/tmp/x", "tmpfs", 0, "size=1m");
	write_str(MNT_DIR "/tmp/x/f", "inner-data");
	do_mount("proc", MNT_DIR "/proc2", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);

	z = fork();
	if (z < 0)
		die("fork");
	if (z == 0)
		_exit(4);
	wait_zombie(z);

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
		die("PR_SET_NO_NEW_PRIVS");
	add_filter(SYS_getpriority, 11);
	start_thread();
	serve(1, check_inner);
}

/* The outer container: init of P1, in UO, with its own namespaces of every type */
static void run_outer(void)
{
	pid_t z;

	if (getpid() != 1)
		die("the outer container is not an init");
	set_uts("outer-host", "outer-domain");
	make_ipc();
	make_sockets();
	do_mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL);
	do_mount("tmpfs", MNT_DIR "/tmp", "tmpfs", 0, "size=1m,mode=755");
	write_str(MNT_DIR "/tmp/f", "outer-data");
	if (mkdir(MNT_DIR "/tmp/sub", 0755) || mkdir(MNT_DIR "/tmp/x", 0755))
		die("mkdir");
	do_mount(MNT_DIR "/tmp/sub", MNT_DIR "/bind", NULL, MS_BIND, NULL);
	do_mount(NULL, MNT_DIR "/bind", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL);
	do_mount("proc", MNT_DIR "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
	do_mount("none", MNT_DIR "/tmp", NULL, MS_SHARED, NULL);

	z = fork();
	if (z < 0)
		die("fork");
	if (z == 0) {
		if (setresuid(5, 5, 5))
			die("setresuid");
		_exit(3);
	}
	wait_zombie(z);

	clone_userns(0, "0 0 1000", "0 0 1000", 1,
		     CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC, run_inner);
	start_thread();
	serve(0, check_outer);
}

static pid_t make_tree(void)
{
	const char *dirs[] = { MNT_DIR, MNT_DIR "/tmp", MNT_DIR "/bind", MNT_DIR "/proc", MNT_DIR "/proc2" };
	size_t i;

	for (i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++)
		if (mkdir(dirs[i], 0755) && errno != EEXIST)
			die("mkdir");
	return clone_userns(0, "0 100000 65536", "0 100000 65536", 0,
			    CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC, run_outer);
}

static int check_containers(const char *when)
{
	const char *want[] = { "ok|ok outer-data locked|", "ok|ok inner-data locked|11 0 0 0" };
	char buf[1024];
	int k;

	for (k = 0; k < 2; k++) {
		if (ask(k, buf, sizeof(buf))) {
			fail("Container %d does not answer %s", k, when);
			return -1;
		}
		test_msg("container %d %s: %s\n", k, when, buf);
		if (strcmp(buf, want[k])) {
			fail("Container %d %s: %s, expected %s", k, when, buf, want[k]);
			return -1;
		}
	}
	return 0;
}

static int check_before(void)
{
	char buf[1024];
	int k;

	for (k = 0; k < 2; k++) {
		if (ask_cmd(k, 'b', buf, sizeof(buf)) || strcmp(buf, "locked")) {
			fail("Container %d before C/R: %s, expected locked", k, buf);
			return -1;
		}
	}
	return 0;
}

static int check_after(void)
{
	return check_containers("after C/R");
}
#endif

#if VARIANT == 10
/* The /proc/<Z>/fdinfo dir that K keeps open (see run_z()) */
static char z_fdinfo[64];
static int z_fdinfo_fd = -1;

static void write_self(const char *name, const char *str)
{
	char path[64];
	int fd;

	snprintf(path, sizeof(path), "/proc/self/%s", name);
	fd = open(path, O_WRONLY);
	if (fd < 0)
		die(path);
	if (write(fd, str, strlen(str)) != (ssize_t)strlen(str))
		die(path);
	close(fd);
}

/*
 * Chrome runs in an AppArmor profile of its own: with AppArmor, R1 and R2 go
 * to the one of the test (apparmor.profile, loaded by the checkskip). criu
 * sets it from a proc of an outer pid namespace than the one of R.
 */
static void change_profile(void)
{
	const char *cmd = "changeprofile criu_test";
	int fd;

	if (access("/sys/kernel/security/apparmor", F_OK))
		return;
	fd = open("/proc/thread-self/attr/current", O_WRONLY);
	if (fd < 0)
		die("open attr/current");
	if (write(fd, cmd, strlen(cmd)) != (ssize_t)strlen(cmd))
		die("changeprofile criu_test");
	close(fd);
}

static void run_r(void)
{
	if (getpid() != 1)
		die("R is not an init");
	if (setsid() < 0)
		die("setsid");
	change_profile();
	start_thread();
	ready_and_sleep();
}

static void run_z(void)
{
	int i;

	if (getpid() != 1)
		die("Z is not an init");
	/* The second user namespace of the zygote: Z maps its own uid and gid, as Chrome does */
	if (unshare(CLONE_NEWUSER))
		die("unshare(CLONE_NEWUSER)");
	/* setresuid() in clone_userns() made Z not dumpable, its /proc files would be root's */
	if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0))
		die("PR_SET_DUMPABLE");
	write_self("uid_map", "1000 1000 1");
	write_self("gid_map", "1000 1000 1");
	for (i = 0; i < 2; i++) {
		pid_t r = spawn(CLONE_NEWPID);

		if (r < 0)
			die("clone");
		if (r == 0)
			run_r();
	}
	/*
	 * K keeps /proc/<Z>/fdinfo open, as a Chrome helper keeps a /proc dir
	 * of its zygote, and Z has the oom_score_adj of a Chrome renderer
	 * (inherited by R1, R2 and K). Restore opens that dir in K and writes
	 * the oom_score_adj in each task: both need the tasks it touches to
	 * stay dumpable, and Z restores pid namespaces owned by UB, which made
	 * it lose that flag (the root of a user namespace, as in the uns
	 * flavor, then has no right on a task that is not dumpable).
	 */
	write_self("oom_score_adj", "300");
	snprintf(z_fdinfo, sizeof(z_fdinfo), "/proc/%d/fdinfo", proc_pid());
	z_fdinfo_fd = open(z_fdinfo, O_RDONLY | O_DIRECTORY);
	if (z_fdinfo_fd < 0)
		die(z_fdinfo);
	fork_session(1, 0);
	close(z_fdinfo_fd);
	z_fdinfo_fd = -1;
	start_thread();
	ready_and_sleep();
}

static pid_t make_tree(void)
{
	/* The groups of the user, which the maps of Chrome do not map but its tasks keep */
	gid_t groups[] = { 4, 24, 27, 1000 };

	if (setgroups(4, groups))
		die("setgroups");
	return clone_userns(1000, "1000 1000 1", "1000 1000 1", 1, CLONE_NEWPID | CLONE_NEWNET, run_z);
}

static int check_after(void)
{
	return 0;
}
#endif

#if VARIANT != 5 && VARIANT != 8 && VARIANT != 9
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
	char out[8192];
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
#if VARIANT == 8 || VARIANT == 9
	if ((l = ns_info(pid, "mnt", 1, 0, out + len, sizeof(out) - len)) < 0)
		return -1;
	len += l;
	if ((l = mounts_info(pid, out + len, sizeof(out) - len)) < 0)
		return -1;
	len += l;
#endif
#if VARIANT == 7 || VARIANT == 9
	if ((l = ns_info(pid, "uts", 1, 0, out + len, sizeof(out) - len)) < 0)
		return -1;
	len += l;
	if ((l = ns_info(pid, "ipc", 1, 0, out + len, sizeof(out) - len)) < 0)
		return -1;
	len += l;
	if ((l = uts_ipc_info(pid, out + len, sizeof(out) - len)) < 0)
		return -1;
	len += l;
#endif
	if ((l = ns_info(pid, "net", 1, 0, out + len, sizeof(out) - len)) < 0)
		return -1;
	len += l;
	if ((l = net_info(pid, out + len, sizeof(out) - len)) < 0)
		return -1;
	len += l;
#if VARIANT == 10
	if ((l = read_file_line(pid, "oom_score_adj", out + len, sizeof(out) - len)) < 0)
		return -1;
	len += l;
	if (!access("/sys/kernel/security/apparmor", F_OK)) {
		if ((l = read_file_line(pid, "attr/current", out + len, sizeof(out) - len)) < 0)
			return -1;
		len += l;
	}
#endif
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

#if VARIANT == 5 || VARIANT == 9
#ifndef PTRACE_SECCOMP_GET_FILTER
#define PTRACE_SECCOMP_GET_FILTER 0x420c
#endif

/* The length and a hash of every seccomp filter of thread @tid */
static int filters_info(pid_t tid, char *out, size_t size)
{
	struct sock_filter insns[BPF_MAXINSNS];
	int len = 0, status;
	long i, n;

	/* A zombie can't be traced */
	if (is_zombie(tid) == 1)
		return snprintf(out, size, " filters=zombie");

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
			if (!strncmp(line, "State:", 6))
				norm_state(line);
			len += snprintf(out + len, sizeof(out) - len, " [%s]", line);
		}
	}
	fclose(f);
#if VARIANT == 5 || VARIANT == 9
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
#if VARIANT == 6 || VARIANT == 9
	if (snap_sockets(s, pid))
		return -1;
#endif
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
#if VARIANT == 8 || VARIANT == 9
	nr_peers = 0;
#endif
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
