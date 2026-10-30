/*
 * Watch every path given on the command line with one inotify instance and
 * print one line per event ("EV <wd> <mask> <name>"), flushed, so a test can
 * check which watches still deliver events after a restore.
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/inotify.h>

int main(int argc, char **argv)
{
	char buf[64 * 1024] __attribute__((aligned(__alignof__(struct inotify_event))));
	int fd, i;

	if (argc < 2) {
		fprintf(stderr, "Usage: %s <path>...\n", argv[0]);
		return 1;
	}
	fd = inotify_init();
	if (fd < 0) {
		perror("inotify_init");
		return 1;
	}
	for (i = 1; i < argc; i++) {
		int wd = inotify_add_watch(fd, argv[i], IN_CREATE | IN_DELETE | IN_MODIFY | IN_ATTRIB);

		if (wd < 0) {
			perror(argv[i]);
			return 1;
		}
		printf("WATCH %d %s\n", wd, argv[i]);
	}
	fflush(stdout);
	while (1) {
		ssize_t len = read(fd, buf, sizeof(buf)), off = 0;

		if (len <= 0) {
			perror("read");
			return 1;
		}
		while (off < len) {
			struct inotify_event *ev = (struct inotify_event *)(buf + off);

			printf("EV %d %x %s\n", ev->wd, ev->mask, ev->len ? ev->name : "-");
			off += sizeof(*ev) + ev->len;
		}
		fflush(stdout);
	}
	return 0;
}
