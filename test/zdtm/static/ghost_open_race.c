#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc = "Many tasks each hold their own open and mapping of two renamed-over files";
const char *test_author = "Sahil Jagtap <sahil.jagtap45@gmail.com>";

/*
 * The shape of a GNOME session after dconf-service rewrites its database:
 * dconf writes ~/.config/dconf/user and /run/user/<uid>/dconf/user by
 * rename(), while every client keeps its own open and mapping of the old
 * inodes.  Both are ghost files at dump time, and their names exist again,
 * so on restore every task opens them through the ".cr_link" fallback of
 * open_path().  Before the fix, the shared reg_file_info path could be left
 * pointing at another task's static buffer and a restore failed with
 * "Can't link ... -> ..." (wrong or empty target).
 */

char *dirname;
TEST_OPTION(dirname, string, "directory name", 1);

#define NR_TASKS 48
#define SZ	 (2 * 4096)
#define NR_MAPS	 32 /* every mapping is opened through open_path() on restore */

static char *path_of(const char *sub, const char *name)
{
	static char buf[2][PATH_MAX];
	static int i;

	i ^= 1;
	snprintf(buf[i], sizeof(buf[i]), "%s/%s/%s", dirname, sub, name);
	return buf[i];
}

static int write_file(const char *path, char c)
{
	char data[SZ];
	int fd;

	memset(data, c, sizeof(data));
	fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0 || write(fd, data, sizeof(data)) != sizeof(data)) {
		pr_perror("can't write %s", path);
		return -1;
	}
	close(fd);
	return 0;
}

static int replace_by_rename(const char *sub, char c)
{
	char tmp[PATH_MAX];

	snprintf(tmp, sizeof(tmp), "%s.XXXXXX", path_of(sub, "user"));
	if (write_file(tmp, c) || rename(tmp, path_of(sub, "user"))) {
		pr_perror("can't replace %s", path_of(sub, "user"));
		return -1;
	}
	return 0;
}

static int check_old(int fd, const char *mem, char c)
{
	char data[SZ];
	struct stat st;
	int i;

	if (fstat(fd, &st) || st.st_nlink != 0)
		return 1;
	if (pread(fd, data, sizeof(data), 0) != sizeof(data))
		return 2;
	for (i = 0; i < SZ; i++)
		if (data[i] != c || mem[i] != c)
			return 3;
	return 0;
}

static int child(int rd, int ready)
{
	const char *subs[2] = { "config", "run" };
	char cs[2] = { 'A', 'B' };
	int fd[2], i, j, ret = 0;
	char *mem[2], b;

	for (i = 0; i < 2; i++) {
		fd[i] = open(path_of(subs[i], "user"), O_RDONLY);
		if (fd[i] < 0)
			return 10;
		for (j = 0; j < NR_MAPS; j++) {
			/* offset 0 every time: the mappings never merge into one VMA */
			mem[i] = mmap(NULL, SZ, PROT_READ, MAP_PRIVATE, fd[i], 0);
			if (mem[i] == MAP_FAILED)
				return 11;
		}
	}
	if (write(ready, "r", 1) != 1)
		return 12;
	close(ready);
	if (read(rd, &b, 1) != 0) /* EOF once the parent saw the signal */
		return 13;
	for (i = 0; i < 2; i++) {
		int r = check_old(fd[i], mem[i], cs[i]);

		if (r)
			ret = 20 + 10 * i + r;
	}
	return ret;
}

int main(int argc, char **argv)
{
	int go[2], ready[2], i, st, bad = 0;
	pid_t pids[NR_TASKS];
	char b;

	test_init(argc, argv);

	if (mkdir(dirname, 0700) || mkdir(path_of("config", ""), 0700) || mkdir(path_of("run", ""), 0700)) {
		pr_perror("can't make dirs");
		return 1;
	}
	if (write_file(path_of("config", "user"), 'A') || write_file(path_of("run", "user"), 'B'))
		return 1;
	if (pipe(go) || pipe(ready)) {
		pr_perror("pipe");
		return 1;
	}

	for (i = 0; i < NR_TASKS; i++) {
		pids[i] = fork();
		if (pids[i] < 0) {
			pr_perror("fork");
			return 1;
		}
		if (pids[i] == 0) {
			close(go[1]);
			close(ready[0]);
			exit(child(go[0], ready[1]));
		}
	}
	close(go[0]);
	close(ready[1]);
	for (i = 0; i < NR_TASKS; i++)
		if (read(ready[0], &b, 1) != 1) {
			pr_perror("a child did not get ready");
			return 1;
		}

	/* the old inodes become ghosts and their names exist again */
	if (replace_by_rename("config", 'X') || replace_by_rename("run", 'Y'))
		return 1;

	test_daemon();
	test_waitsig();

	close(go[1]);
	for (i = 0; i < NR_TASKS; i++) {
		if (waitpid(pids[i], &st, 0) != pids[i] || !WIFEXITED(st) || WEXITSTATUS(st)) {
			fail("task %d: status %x", i, st);
			bad++;
		}
	}
	if (!bad)
		pass();
	return 0;
}
