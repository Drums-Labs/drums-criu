// SPDX-License-Identifier: GPL-2.0
/*
 * The tree for userns-remap: the root task is in its own user and pid
 * namespaces, its uid_map and gid_map are "0 BASE 65536" (the layout of a
 * Drums hardened slot), and
 *   root  uid 0, no groups
 *   t1    groups 4 27 1000, uids 1000 1001 1002, gids 1000 1001 1002, with a
 *         thread that has uids and gids 2000 of its own (raw setresuid), and an
 *         open unlinked (ghost) file
 *   t2    uid and gid 1000, groups 1000, the owner of
 *   t2n   its child in a nested user namespace that maps only "0 1000 1"
 *         (setgroups deny, as the Chrome sandbox does)
 * DIR, a mount point, becomes the root of the tree (its own mount namespace,
 * a proc and a tmpfs /tmpfs where t1 makes t1-file), DIR/tree.err its stdio.
 * Every task and thread writes DIR/before-NAME at start and DIR/after-NAME as
 * soon as DIR/go exists, so run.sh compares the owners the kernel gave them.
 *
 * usage: tree BASE DIR PIDFILE      (as root; DIR mode 1777 with old/, proc/,
 *                                    tmpfs/ and a tree.err of mode 0666)
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *dir;

static int pivot_root(const char *new_root, const char *put_old)
{
	return syscall(SYS_pivot_root, new_root, put_old);
}

static void die(const char *what)
{
	fprintf(stderr, "tree: %s: %s\n", what, strerror(errno));
	exit(1);
}

static void put(const char *name)
{
	char p[4096];
	int fd;

	snprintf(p, sizeof(p), "%s/%s", dir, name);
	fd = open(p, O_CREAT | O_WRONLY | O_TRUNC, 0644);
	if (fd < 0) {
		fprintf(stderr, "tree: create %s: %s\n", p, strerror(errno));
		return;
	}
	close(fd);
}

/* write before-NAME, then wait for DIR/go and write after-NAME, then sleep */
static void cycle(const char *name)
{
	char b[64], a[64], g[4096];

	snprintf(b, sizeof(b), "before-%s", name);
	snprintf(a, sizeof(a), "after-%s", name);
	snprintf(g, sizeof(g), "%s/go", dir);
	put(b);
	while (access(g, F_OK))
		usleep(20000);
	put(a);
	while (1)
		pause();
}

static volatile int thread_ready;

static void *thr(void *arg)
{
	/* only this thread: the raw syscalls, not the glibc wrappers that set all threads */
	if (syscall(SYS_setresgid, 2000, 2000, 2000) || syscall(SYS_setresuid, 2000, 2000, 2000))
		die("thread setres*id");
	thread_ready = 1;
	cycle("t1-thread");
	return NULL;
}

static void write_file(const char *path, const char *s)
{
	int fd = open(path, O_WRONLY);

	if (fd < 0 || write(fd, s, strlen(s)) != (ssize_t)strlen(s))
		die(path);
	close(fd);
}

static void t1(void)
{
	gid_t groups[] = { 4, 27, 1000 };
	char p[4096];
	pthread_t t;
	int fd;

	/* the thread first, while t1 may still set any ids; then t1's own, by raw syscalls too */
	if (pthread_create(&t, NULL, thr, NULL))
		die("pthread_create");
	while (!thread_ready)
		usleep(1000);
	if (syscall(SYS_setgroups, 3, groups) || syscall(SYS_setresgid, 1000, 1001, 1002) ||
	    syscall(SYS_setresuid, 1000, 1001, 1002))
		die("t1 creds");
	/* the id changes made it non-dumpable; CRIU's check of its namespaces runs as the namespace's root */
	prctl(PR_SET_DUMPABLE, 1);
	snprintf(p, sizeof(p), "%s/ghost", dir);
	fd = open(p, O_CREAT | O_RDWR | O_TRUNC, 0640);
	if (fd < 0 || write(fd, "ghost", 5) != 5 || unlink(p))
		die("ghost");
	if (dup2(fd, 10) < 0)
		die("dup2");
	close(fd);
	fd = open("/tmpfs/t1-file", O_CREAT | O_WRONLY | O_TRUNC, 0640);
	if (fd < 0)
		die("tmpfs file");
	close(fd);
	cycle("t1");
}

static void t2(void)
{
	gid_t groups[] = { 1000 };
	int go[2], ready[2];
	char p[64], hp[32], c;
	pid_t pid;

	if (setgroups(1, groups) || setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000))
		die("t2 creds");
	prctl(PR_SET_DUMPABLE, 1);
	if (pipe(go) || pipe(ready))
		die("pipe");
	pid = syscall(SYS_clone, CLONE_NEWUSER | SIGCHLD, NULL, NULL, NULL, NULL);
	if (pid < 0)
		die("t2 clone");
	if (pid == 0) {
		/* the caps of the new namespace made it non-dumpable: its /proc files would be the host root's */
		char self[32] = "";

		prctl(PR_SET_DUMPABLE, 1);
		/* /proc is the host's: its pid there, not the one of this pid namespace */
		if (readlink("/proc/self", self, sizeof(self) - 1) < 0)
			die("readlink /proc/self");
		if (write(ready[1], self, sizeof(self)) != sizeof(self) || read(go[0], &c, 1) != 1)
			die("t2n sync");
		cycle("t2n");
	}
	if (read(ready[0], hp, sizeof(hp)) != sizeof(hp))
		die("t2 sync");
	pid = atoi(hp);
	/* the owner of a user namespace may map its own ids */
	snprintf(p, sizeof(p), "/proc/%d/setgroups", pid);
	write_file(p, "deny");
	snprintf(p, sizeof(p), "/proc/%d/uid_map", pid);
	write_file(p, "0 1000 1");
	snprintf(p, sizeof(p), "/proc/%d/gid_map", pid);
	write_file(p, "0 1000 1");
	if (write(go[1], "g", 1) != 1)
		die("t2 go");
	cycle("t2");
}

int main(int argc, char **argv)
{
	int go[2];
	char m[64];
	pid_t pid;
	FILE *f;
	char c;

	if (argc == 2 && !strcmp(argv[1], "--in-root")) {
		int fd;

		dir = "";
		fd = open("/tree.err", O_RDWR | O_APPEND);
		if (fd < 0 || dup2(fd, 0) < 0 || dup2(fd, 1) < 0 || dup2(fd, 2) < 0)
			die("stdio");
		if (fd > 2)
			close(fd);
		prctl(PR_SET_DUMPABLE, 1);
		setsid();
		if (fork() == 0)
			t1();
		if (fork() == 0)
			t2();
		cycle("root");
	}
	if (argc != 4) {
		fprintf(stderr, "usage: tree BASE DIR PIDFILE\n");
		return 2;
	}
	dir = argv[2];
	if (pipe(go))
		die("pipe");
	pid = syscall(SYS_clone, CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | SIGCHLD, NULL, NULL, NULL, NULL);
	if (pid < 0)
		die("clone");
	if (pid == 0) {
		close(go[1]);
		if (read(go[0], &c, 1) != 1)
			die("wait for the maps");
		close(go[0]);
		if (setresgid(0, 0, 0) || setresuid(0, 0, 0) || setgroups(0, NULL))
			die("root creds");
		prctl(PR_SET_DUMPABLE, 1);
		/* DIR (a mount point) becomes the root, with a proc and a tmpfs of its own, as a slot's tree does */
		if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL))
			die("private /");
		/* the mounts of a new user namespace are locked: the new root is a mount of its own */
		if (mount(dir, dir, NULL, MS_BIND | MS_REC, NULL) || chdir(dir))
			die("bind the root or chdir");
		if (pivot_root(".", "./old") || mount("./old", "./old", NULL, MS_SLAVE | MS_REC, NULL))
			die("pivot_root");
		if (mount("proc", "/proc", "proc", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL))
			die("mount proc");
		if (mount("tmpfs", "/tmpfs", "tmpfs", 0, "mode=1777"))
			die("mount tmpfs");
		if (umount2("./old", MNT_DETACH) || rmdir("/old"))
			die("umount old");
		/* again from the new root, so that no mapping of the tree is outside it */
		execl("/tree", "tree", "--in-root", NULL);
		die("exec /tree");
	}
	close(go[0]);
	snprintf(m, sizeof(m), "0 %s 65536", argv[1]);
	snprintf(argv[0] = malloc(64), 64, "/proc/%d/uid_map", pid);
	write_file(argv[0], m);
	snprintf(argv[0], 64, "/proc/%d/setgroups", pid);
	write_file(argv[0], "allow");
	snprintf(argv[0], 64, "/proc/%d/gid_map", pid);
	write_file(argv[0], m);
	if (write(go[1], "g", 1) != 1)
		die("go");
	f = fopen(argv[3], "w");
	if (!f)
		die("pidfile");
	fprintf(f, "%d\n", pid);
	fclose(f);
	return 0;
}
