#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/wait.h>

#include "zdtmtst.h"

const char *test_doc = "Check that a POSIX lock on a file the task also maps is restored";
const char *test_author = "Sahil Jagtap <sahil.jagtap45@gmail.com>";

char *filename;
TEST_OPTION(filename, string, "file name", 1);

#define MAP_LEN	 4096
#define LOCK_OFF 128
#define LOCK_LEN 1

/*
 * The task holds a POSIX write lock on a file and maps the same file, as
 * SQLite does with its -shm file. A POSIX lock is dropped when the task
 * closes any descriptor of the file, and the restore of the mapping opens
 * and closes one. A child checks after restore that the parent still owns
 * the lock.
 */
static int check_lock(int fd, pid_t owner)
{
	struct flock lck = {
		.l_type = F_WRLCK,
		.l_whence = SEEK_SET,
		.l_start = LOCK_OFF,
		.l_len = LOCK_LEN,
	};

	if (fcntl(fd, F_GETLK, &lck) < 0) {
		pr_perror("F_GETLK");
		return -1;
	}

	if (lck.l_type != F_WRLCK || lck.l_pid != owner) {
		fail("lock is lost: type %d pid %d (expected %d %d)", lck.l_type, lck.l_pid, F_WRLCK, owner);
		return -1;
	}

	return 0;
}

int main(int argc, char **argv)
{
	struct flock lck = {
		.l_type = F_WRLCK,
		.l_whence = SEEK_SET,
		.l_start = LOCK_OFF,
		.l_len = LOCK_LEN,
	};
	int fd, status, ret = 1;
	char *map;
	pid_t pid;

	test_init(argc, argv);

	fd = open(filename, O_RDWR | O_CREAT | O_EXCL, 0666);
	if (fd < 0) {
		pr_perror("Unable to open %s", filename);
		return 1;
	}

	if (ftruncate(fd, MAP_LEN)) {
		pr_perror("ftruncate");
		goto out;
	}

	map = mmap(NULL, MAP_LEN, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (map == MAP_FAILED) {
		pr_perror("mmap");
		goto out;
	}
	memset(map, 0x5a, MAP_LEN);

	if (fcntl(fd, F_SETLK, &lck) < 0) {
		pr_perror("F_SETLK");
		goto out;
	}

	pid = fork();
	if (pid < 0) {
		pr_perror("fork");
		goto out;
	}

	if (pid == 0) {
		int cfd;

		test_waitsig();

		cfd = open(filename, O_RDWR);
		if (cfd < 0) {
			pr_perror("Unable to open %s", filename);
			exit(1);
		}
		exit(check_lock(cfd, getppid()) ? 1 : 0);
	}

	test_daemon();
	test_waitsig();

	kill(pid, SIGTERM);
	if (waitpid(pid, &status, 0) != pid) {
		pr_perror("waitpid");
		goto out;
	}

	if (!WIFEXITED(status) || WEXITSTATUS(status)) {
		fail("the lock was not found after restore");
		goto out;
	}

	if (map[0] != 0x5a || map[MAP_LEN - 1] != 0x5a) {
		fail("mapping content changed");
		goto out;
	}

	pass();
	ret = 0;
out:
	close(fd);
	unlink(filename);
	return ret;
}
