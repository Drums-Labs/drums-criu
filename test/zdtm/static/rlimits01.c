#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/resource.h>

#include "zdtmtst.h"

const char *test_doc = "Check that a task with several threads and RLIMIT_FSIZE 0 is restored without a SIGXFSZ";
const char *test_author = "Sahil Jagtap <sahil.jagtap45@gmail.com>";

#define NR_THREADS 3

static void *thread_fn(void *arg)
{
	while (1)
		pause();
	return NULL;
}

int main(int argc, char **argv)
{
	pthread_t th[NR_THREADS];
	struct rlimit rl, saved;
	sigset_t pending;
	int i;

	test_init(argc, argv);

	for (i = 0; i < NR_THREADS; i++) {
		if (pthread_create(&th[i], NULL, thread_fn, NULL)) {
			pr_perror("Can't create a thread");
			return 1;
		}
	}

	if (getrlimit(RLIMIT_FSIZE, &saved)) {
		pr_perror("Can't get RLIMIT_FSIZE");
		return 1;
	}

	/*
	 * rtkit-daemon runs with RLIMIT_FSIZE 0. The default action of SIGXFSZ
	 * is kept on purpose: a SIGXFSZ raised during restore kills the test.
	 */
	rl.rlim_cur = 0;
	rl.rlim_max = saved.rlim_max;
	if (setrlimit(RLIMIT_FSIZE, &rl)) {
		pr_perror("Can't set RLIMIT_FSIZE");
		return 1;
	}

	test_daemon();
	test_waitsig();

	if (getrlimit(RLIMIT_FSIZE, &rl)) {
		/* nothing may be written to the log before the limit is raised */
		setrlimit(RLIMIT_FSIZE, &saved);
		fail("Can't get RLIMIT_FSIZE after restore");
		return 1;
	}
	sigemptyset(&pending);
	sigpending(&pending);

	if (setrlimit(RLIMIT_FSIZE, &saved)) {
		pr_perror("Can't raise RLIMIT_FSIZE back");
		return 1;
	}

	if (rl.rlim_cur != 0 || rl.rlim_max != saved.rlim_max) {
		fail("RLIMIT_FSIZE changed: %llu/%llu", (unsigned long long)rl.rlim_cur, (unsigned long long)rl.rlim_max);
		return 1;
	}
	if (sigismember(&pending, SIGXFSZ)) {
		fail("SIGXFSZ is pending after restore");
		return 1;
	}

	pass();
	return 0;
}
