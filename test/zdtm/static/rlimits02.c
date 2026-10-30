#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/resource.h>
#include <sys/wait.h>

#include "zdtmtst.h"

const char *test_doc = "Check that dumping a task with RLIMIT_FSIZE 0/0 leaves no SIGXFSZ and keeps the limit";
const char *test_author = "Sahil Jagtap <sahil.jagtap45@gmail.com>";

/*
 * rtkit-daemon sets RLIMIT_FSIZE to 0 for both the soft and the hard limit
 * and keeps the default action of SIGXFSZ (terminate with a core dump).
 * The parasite that criu injects runs with the limits of the task, so any
 * write it does to a regular file queues a SIGXFSZ for the task.
 *
 * The child keeps the default action and has a few threads, like rtkit.
 * If a SIGXFSZ is left for it, it dies when the tree is resumed after a
 * --leave-running dump (or a pre-dump). The parent blocks SIGXFSZ, so a
 * SIGXFSZ left for it stays pending and is seen with sigpending().
 */

#define NR_THREADS 2

static const struct rlimit zero = { 0, 0 };

static void *thread_fn(void *arg)
{
	while (1)
		pause();
	return NULL;
}

static int child(int ready)
{
	pthread_t th[NR_THREADS];
	char c = 0;
	int i;

	for (i = 0; i < NR_THREADS; i++)
		if (pthread_create(&th[i], NULL, thread_fn, NULL))
			_exit(2);
	if (setrlimit(RLIMIT_FSIZE, &zero))
		_exit(3);
	if (write(ready, &c, 1) != 1)
		_exit(4);
	close(ready);
	while (1)
		pause();
	return 0;
}

int main(int argc, char **argv)
{
	struct rlimit saved, rl, crl;
	sigset_t mask, pending;
	int p[2], status, ret, i, failed = 0;
	char c;
	pid_t pid;

	test_init(argc, argv);

	if (getrlimit(RLIMIT_FSIZE, &saved)) {
		pr_perror("Can't get RLIMIT_FSIZE");
		return 1;
	}

	if (pipe(p)) {
		pr_perror("pipe");
		return 1;
	}
	pid = fork();
	if (pid < 0) {
		pr_perror("fork");
		return 1;
	}
	if (pid == 0) {
		close(p[0]);
		return child(p[1]);
	}
	close(p[1]);
	if (read(p[0], &c, 1) != 1) {
		pr_perror("The child failed to set up");
		return 1;
	}
	close(p[0]);

	sigemptyset(&mask);
	sigaddset(&mask, SIGXFSZ);
	if (sigprocmask(SIG_BLOCK, &mask, NULL)) {
		pr_perror("Can't block SIGXFSZ");
		return 1;
	}
	if (setrlimit(RLIMIT_FSIZE, &zero)) {
		pr_perror("Can't set RLIMIT_FSIZE");
		return 1;
	}

	test_daemon();
	test_waitsig();

	/* Read everything before the limit is raised back; nothing is written before that. */
	ret = getrlimit(RLIMIT_FSIZE, &rl);
	sigemptyset(&pending);
	sigpending(&pending);
	if (prlimit(pid, RLIMIT_FSIZE, NULL, &crl))
		crl.rlim_cur = crl.rlim_max = 1;

	/* The test runs as root (suid in its .desc), so it may raise the hard limit back. */
	if (setrlimit(RLIMIT_FSIZE, &saved)) {
		kill(pid, SIGKILL);
		pr_perror("Can't raise RLIMIT_FSIZE back");
		return 1;
	}

	/*
	 * A SIGXFSZ left for the child kills it as soon as it runs again,
	 * so give it a second to run before looking.
	 */
	for (i = 0; i < 10; i++) {
		if (waitpid(pid, &status, WNOHANG) == pid)
			break;
		usleep(100 * 1000);
	}
	if (i < 10) {
		if (WIFSIGNALED(status))
			fail("The child was killed by signal %d", WTERMSIG(status));
		else
			fail("The child exited with status 0x%x", status);
		failed = 1;
	} else {
		kill(pid, SIGKILL);
		waitpid(pid, &status, 0);
	}

	if (ret) {
		fail("Can't get RLIMIT_FSIZE after the dump");
		failed = 1;
	} else if (rl.rlim_cur != 0 || rl.rlim_max != 0) {
		fail("RLIMIT_FSIZE changed: %llu/%llu", (unsigned long long)rl.rlim_cur,
		     (unsigned long long)rl.rlim_max);
		failed = 1;
	}
	if (i == 10 && (crl.rlim_cur != 0 || crl.rlim_max != 0)) {
		fail("The child's RLIMIT_FSIZE changed: %llu/%llu", (unsigned long long)crl.rlim_cur,
		     (unsigned long long)crl.rlim_max);
		failed = 1;
	}
	if (sigismember(&pending, SIGXFSZ)) {
		fail("SIGXFSZ is pending after the dump");
		failed = 1;
	}
	if (failed)
		return 1;

	pass();
	return 0;
}
