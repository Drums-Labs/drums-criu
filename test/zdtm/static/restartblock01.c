#include <errno.h>
#include <linux/futex.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc = "Check that poll() and a futex wait with a timeout are not interrupted by C/R "
		       "(--restart-interrupted-syscalls)";
const char *test_author = "Sahil Jagtap <sahil.jagtap45@gmail.com>";

/*
 * Both system calls return -ERESTART_RESTARTBLOCK to the kernel when dump
 * interrupts them. Without --restart-interrupted-syscalls they return EINTR
 * after restore; with it they are made again and wait until T wakes them.
 */

#define TIMEOUT_MS (10 * 60 * 1000)

static int fds[2];
static int futex_word;
static int ready_pipe[2];

struct result {
	int ret, err;
};

static void block_signals(void)
{
	sigset_t all;

	/* SIGTERM of test_waitsig() must not interrupt the waits */
	sigfillset(&all);
	pthread_sigmask(SIG_BLOCK, &all, NULL);
}

static void tell_ready(void)
{
	char c = 'r';

	if (write(ready_pipe[1], &c, 1) != 1)
		pr_perror("write");
}

static void *poll_thread(void *arg)
{
	struct result *r = arg;
	struct pollfd pfd = { .fd = fds[0], .events = POLLIN };

	block_signals();
	tell_ready();
	r->ret = poll(&pfd, 1, TIMEOUT_MS);
	r->err = errno;
	return NULL;
}

static void *futex_thread(void *arg)
{
	struct result *r = arg;
	struct timespec ts = { .tv_sec = TIMEOUT_MS / 1000 };

	block_signals();
	tell_ready();
	r->ret = syscall(SYS_futex, &futex_word, FUTEX_WAIT_PRIVATE, 0, &ts, NULL, 0);
	r->err = errno;
	return NULL;
}

int main(int argc, char **argv)
{
	struct result pr = { -2, 0 }, fr = { -2, 0 };
	pthread_t pt, ft;
	char c;
	int i;

	test_init(argc, argv);

	if (pipe(fds) || pipe(ready_pipe)) {
		pr_perror("pipe");
		return 1;
	}
	if (pthread_create(&pt, NULL, poll_thread, &pr) || pthread_create(&ft, NULL, futex_thread, &fr)) {
		pr_perror("pthread_create");
		return 1;
	}
	for (i = 0; i < 2; i++)
		if (read(ready_pipe[0], &c, 1) != 1) {
			pr_perror("read");
			return 1;
		}
	/* Let the threads enter the system calls */
	usleep(200 * 1000);

	test_daemon();
	test_waitsig();

	/* Wake both */
	if (write(fds[1], "x", 1) != 1) {
		pr_perror("write");
		return 1;
	}
	futex_word = 1;
	while (syscall(SYS_futex, &futex_word, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0) == 0) {
		usleep(10 * 1000);
		if (fr.ret != -2)
			break;
	}
	pthread_join(pt, NULL);
	pthread_join(ft, NULL);

	if (pr.ret != 1) {
		fail("poll() returned %d (%s), not the event of the pipe", pr.ret, strerror(pr.err));
		return 1;
	}
	if (fr.ret != 0) {
		fail("the futex wait returned %d (%s), not the wake", fr.ret, strerror(fr.err));
		return 1;
	}

	pass();
	return 0;
}
