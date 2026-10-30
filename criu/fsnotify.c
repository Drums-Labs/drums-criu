#include <unistd.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <utime.h>
#include <limits.h>
#include <inttypes.h>
#include <stdint.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/inotify.h>
#include <linux/magic.h>
#include <sys/wait.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <aio.h>

#include <sys/fanotify.h>

#include "common/compiler.h"
#include "imgset.h"
#include "fsnotify.h"
#include "fdinfo.h"
#include "mount.h"
#include "filesystems.h"
#include "image.h"
#include "util.h"
#include "crtools.h"
#include "files.h"
#include "files-reg.h"
#include "file-ids.h"
#include "criu-log.h"
#include "kerndat.h"
#include "common/list.h"
#include "common/lock.h"
#include "irmap.h"
#include "cr_options.h"
#include "namespaces.h"
#include "pstree.h"
#include "fault-injection.h"
#include <compel/plugins/std/syscall-codes.h>

#include "protobuf.h"
#include "images/fsnotify.pb-c.h"
#include "images/mnt.pb-c.h"

#undef LOG_PREFIX
#define LOG_PREFIX "fsnotify: "

struct fsnotify_mark_info {
	struct list_head list;
	union {
		InotifyWdEntry *iwe;
		FanotifyMarkEntry *fme;
	};
	struct pprep_head prep; /* XXX union with remap */
	struct file_remap *remap;
};

struct fsnotify_file_info {
	union {
		InotifyFileEntry *ife;
		FanotifyFileEntry *ffe;
	};
	struct list_head marks;
	struct file_desc d;
};

/* File handle */
typedef struct {
	u32 bytes;
	u32 type;
	u64 __handle[16];
} fh_t;

/* Checks if file descriptor @lfd is inotify */
int is_inotify_link(char *link)
{
	return is_anon_link_type(link, "inotify");
}

/* Checks if file descriptor @lfd is fanotify */
int is_fanotify_link(char *link)
{
	return is_anon_link_type(link, "[fanotify]");
}

static void decode_handle(fh_t *handle, FhEntry *img)
{
	memzero(handle, sizeof(*handle));

	handle->type = img->type;
	handle->bytes = img->bytes;

	memcpy(handle->__handle, img->handle, min(pb_repeated_size(img, handle), sizeof(handle->__handle)));
}

static int open_by_handle(void *arg, int fd, int pid)
{
	return syscall(__NR_open_by_handle_at, fd, arg, O_PATH);
}

enum {
	ERR_NO_MOUNT = -1,
	ERR_NO_PATH_IN_MOUNT = -2,
	ERR_GENERIC = -3
};

#define OVL_WALK_MAX_DEPTH	64
#define OVL_WALK_WARN_THRESHOLD	10000

/*
 * Recursively walk a directory tree looking for an inode matching
 * (s_dev, i_ino).  Returns an allocated path string on success,
 * NULL when not found.  The caller is responsible for freeing the
 * returned string via xfree().
 *
 * Note: this function takes ownership of @dirfd and closes it
 * (via fdopendir/closedir) whether it succeeds or fails.
 *
 * @visited is incremented for each inode examined and is used to
 * emit a one-time warning when the walk becomes expensive.
 */
static char *__walk_overlay_dir(int dirfd, const char *base,
				unsigned int s_dev,
				unsigned long i_ino, int depth,
				unsigned long *visited)
{
	DIR *dfd;
	struct dirent *de;
	char *found = NULL;

	if (depth <= 0) {
		close(dirfd);
		return NULL;
	}

	dfd = fdopendir(dirfd);
	if (!dfd) {
		pr_perror("Can't fdopendir for overlay walk");
		close(dirfd);
		return NULL;
	}

	while (1) {
		struct stat st;

		errno = 0;
		de = readdir(dfd);
		if (!de)
			break;

		if (dir_dots(de))
			continue;

		if (fstatat(dirfd, de->d_name, &st,
			    AT_SYMLINK_NOFOLLOW) < 0) {
			pr_debug("overlay walk: fstatat(%s/%s) failed: %s\n",
				 base, de->d_name, strerror(errno));
			continue;
		}

		(*visited)++;
		if (*visited == OVL_WALK_WARN_THRESHOLD)
			pr_warn("overlay walk: examined %lu entries so far "
				"looking for ino %lx, mount may be large\n",
				*visited, i_ino);

		if (MKKDEV(major(st.st_dev), minor(st.st_dev)) == s_dev &&
		    st.st_ino == i_ino) {
			found = xsprintf("%s/%s", base, de->d_name);
			if (!found)
				pr_err("OOM building overlay path for ino %lx\n",
				       i_ino);
			break;
		}

		if (S_ISDIR(st.st_mode)) {
			int subfd;
			char *subbase;

			subfd = openat(dirfd, de->d_name,
				       O_RDONLY | O_DIRECTORY | O_CLOEXEC);
			if (subfd < 0)
				continue;

			subbase = xsprintf("%s/%s", base, de->d_name);
			if (!subbase) {
				close(subfd);
				continue;
			}

			found = __walk_overlay_dir(subfd, subbase,
						   s_dev, i_ino,
						   depth - 1,
						   visited);
			xfree(subbase);
			if (found)
				break;
		}
	}

	if (!de && errno)
		pr_perror("overlay walk: readdir failed on %s", base);

	closedir(dfd);
	return found;
}

/*
 * Try to locate a file on an overlay mount by walking the directory
 * tree and matching (s_dev, i_ino).  Returns an allocated absolute
 * path (e.g. "/tmp/merged/subdir/file") on success, NULL on failure.
 */
static char *find_path_on_overlay(struct mount_info *m,
				  unsigned int s_dev,
				  unsigned long i_ino)
{
	int root_fd, mount_fd;
	unsigned long visited = 0;
	char *base, *found;
	struct stat st;

	root_fd = mntns_get_root_fd(m->nsid);
	if (root_fd < 0)
		return NULL;

	/*
	 * ns_mountpoint has a leading dot, e.g. "./tmp/merged",
	 * which makes it relative to mntns root for openat.
	 */
	mount_fd = openat(root_fd, m->ns_mountpoint, O_RDONLY | O_DIRECTORY);
	if (mount_fd < 0) {
		pr_perror("Can't open overlay mountpoint %s",
			  m->ns_mountpoint);
		return NULL;
	}

	/*
	 * The path stored in f_handle->path must be absolute so
	 * that get_mark_path() can strip the leading "/" and use
	 * openat(mntns_root, path + 1, O_PATH) on restore.
	 * ns_mountpoint + 1 gives us e.g. "/tmp/merged".
	 */
	base = m->ns_mountpoint + 1;

	/* Check if the mountpoint directory itself is the target */
	if (fstat(mount_fd, &st) == 0 &&
	    MKKDEV(major(st.st_dev), minor(st.st_dev)) == s_dev &&
	    st.st_ino == i_ino) {
		close(mount_fd);
		return xstrdup(base);
	}

	found = __walk_overlay_dir(mount_fd, base, s_dev, i_ino,
				   OVL_WALK_MAX_DEPTH, &visited);
	/* mount_fd is consumed by fdopendir inside __walk_overlay_dir */

	if (found)
		pr_debug("overlay walk: found ino %lx after %lu entries\n",
			 i_ino, visited);

	return found;
}

/*
 * Overlay inode index (capture-overlay-index patch).
 *
 * find_path_on_overlay() walks the whole overlay from its mountpoint once
 * PER WATCH, so a tree with N inotify watches on an overlay root costs N
 * walks (on the GNOME desktop: 316 walks, 72M fstatat calls, 114 s with the
 * tasks frozen).  Instead, walk each overlay mount ONCE per dump in exactly
 * the same order (same readdir order, same depth limit, same path strings)
 * and record, for every entry on this superblock, the FIRST path the walk
 * reaches it by.  That first path is what find_path_on_overlay() would have
 * returned for that inode, so lookups are answered identically.
 *
 * Directories on another device are not descended into (they are other
 * mounts: proc, sysfs, tmpfs, devpts), unless another mount of the same
 * superblock exists, in which case nothing is pruned.  Without such a
 * mount no entry of this superblock can be reached below another device,
 * so pruning cannot change any answer.
 *
 * A path from the pre-dump irmap cache (irmap-cache image) is used first
 * when it still resolves to the same (dev, ino) under this mount namespace
 * root; then the index; if the index cannot be built (OOM), the original
 * per-watch walk.  CRIU_OVL_INDEX=0 in the environment restores the
 * original per-watch walk for A/B runs with the same binary.
 */
#define OVL_IDX_BITS 18
#define OVL_IDX_SIZE (1UL << OVL_IDX_BITS)

struct ovl_ient {
	unsigned long ino;
	struct ovl_ient *next;
	char path[];
};

struct ovl_index {
	int mnt_id;
	unsigned int s_dev;
	int state; /* 0 not built, 1 built, -1 failed */
	bool prune;
	unsigned long n_entries, visited;
	struct ovl_ient **tab;
	struct ovl_index *next;
};

static struct ovl_index *ovl_indexes;

static int ovl_ient_cmp(const void *a, const void *b)
{
	const struct ovl_ient *x = *(struct ovl_ient * const *)a, *y = *(struct ovl_ient * const *)b;

	return x->ino < y->ino ? -1 : x->ino > y->ino;
}

static inline unsigned long ovl_idx_hash(unsigned long ino)
{
	return (ino * 0x9E3779B97F4A7C15UL) >> (64 - OVL_IDX_BITS);
}

static struct ovl_ient *ovl_idx_find(struct ovl_index *ix, unsigned long ino)
{
	struct ovl_ient *e;

	for (e = ix->tab[ovl_idx_hash(ino)]; e; e = e->next)
		if (e->ino == ino)
			return e;
	return NULL;
}

/* first path seen wins, as in the per-watch walk */
static int ovl_idx_add(struct ovl_index *ix, unsigned long ino, const char *base, const char *name)
{
	struct ovl_ient *e;
	size_t lb, ln;
	unsigned long h;

	if (ovl_idx_find(ix, ino))
		return 0;

	lb = strlen(base);
	ln = name ? strlen(name) : 0;
	e = xmalloc(sizeof(*e) + lb + (name ? 1 + ln : 0) + 1);
	if (!e)
		return -1;
	memcpy(e->path, base, lb);
	if (name) {
		e->path[lb] = '/';
		memcpy(e->path + lb + 1, name, ln);
		e->path[lb + 1 + ln] = '\0';
	} else
		e->path[lb] = '\0';
	e->ino = ino;
	h = ovl_idx_hash(ino);
	e->next = ix->tab[h];
	ix->tab[h] = e;
	ix->n_entries++;
	return 0;
}

/* mirrors __walk_overlay_dir(): takes ownership of @dirfd */
static int __ovl_index_dir(struct ovl_index *ix, int dirfd, const char *base, int depth)
{
	DIR *dfd;
	struct dirent *de;
	int ret = 0;

	if (depth <= 0) {
		close(dirfd);
		return 0;
	}

	dfd = fdopendir(dirfd);
	if (!dfd) {
		pr_perror("Can't fdopendir for overlay index");
		close(dirfd);
		return 0;
	}

	while (1) {
		struct stat st;
		unsigned int dev;

		errno = 0;
		de = readdir(dfd);
		if (!de)
			break;

		if (dir_dots(de))
			continue;

		if (fstatat(dirfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
			pr_debug("overlay index: fstatat(%s/%s) failed: %s\n", base, de->d_name, strerror(errno));
			continue;
		}

		ix->visited++;
		dev = MKKDEV(major(st.st_dev), minor(st.st_dev));
		if (dev == ix->s_dev && ovl_idx_add(ix, st.st_ino, base, de->d_name)) {
			ret = -1;
			break;
		}

		if (S_ISDIR(st.st_mode)) {
			int subfd;
			char *subbase;

			if (ix->prune && dev != ix->s_dev)
				continue;

			subfd = openat(dirfd, de->d_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
			if (subfd < 0)
				continue;

			subbase = xsprintf("%s/%s", base, de->d_name);
			if (!subbase) {
				close(subfd);
				ret = -1;
				break;
			}

			ret = __ovl_index_dir(ix, subfd, subbase, depth - 1);
			xfree(subbase);
			if (ret)
				break;
		}
	}

	if (!de && errno)
		pr_perror("overlay index: readdir failed on %s", base);

	closedir(dfd);
	return ret;
}

static struct ovl_index *ovl_index_get(struct mount_info *m, unsigned int s_dev)
{
	struct ovl_index *ix;
	struct mount_info *o;
	int root_fd, mount_fd;
	struct stat st;
	const char *base;

	for (ix = ovl_indexes; ix; ix = ix->next)
		if (ix->mnt_id == m->mnt_id && ix->s_dev == s_dev)
			return ix->state == 1 ? ix : NULL;

	ix = xzalloc(sizeof(*ix));
	if (!ix)
		return NULL;
	ix->mnt_id = m->mnt_id;
	ix->s_dev = s_dev;
	ix->state = -1;
	ix->next = ovl_indexes;
	ovl_indexes = ix;

	ix->prune = true;
	for (o = mntinfo; o; o = o->next)
		if (o != m && o->s_dev == s_dev)
			ix->prune = false;

	ix->tab = xzalloc(OVL_IDX_SIZE * sizeof(*ix->tab));
	if (!ix->tab)
		return NULL;

	root_fd = mntns_get_root_fd(m->nsid);
	if (root_fd < 0)
		return NULL;
	mount_fd = openat(root_fd, m->ns_mountpoint, O_RDONLY | O_DIRECTORY);
	if (mount_fd < 0) {
		pr_perror("Can't open overlay mountpoint %s", m->ns_mountpoint);
		return NULL;
	}
	base = m->ns_mountpoint + 1;

	pr_info("overlay index: building for mnt_id %d dev %#x at %s (prune other devices: %s)\n",
		m->mnt_id, s_dev, base, ix->prune ? "yes" : "no");

	/* the mountpoint itself is checked first, as in find_path_on_overlay() */
	if (fstat(mount_fd, &st) == 0 && MKKDEV(major(st.st_dev), minor(st.st_dev)) == s_dev &&
	    ovl_idx_add(ix, st.st_ino, base, NULL)) {
		close(mount_fd);
		return NULL;
	}

	if (__ovl_index_dir(ix, mount_fd, base, OVL_WALK_MAX_DEPTH)) {
		pr_err("overlay index: build failed for mnt_id %d (falling back to per-watch walks)\n", m->mnt_id);
		return NULL;
	}

	ix->state = 1;
	pr_info("overlay index: built for mnt_id %d: %lu inodes indexed, %lu entries examined\n",
		m->mnt_id, ix->n_entries, ix->visited);
	return ix;
}

/*
 * Persistent overlay index (opt-in: CRIU_OVL_INDEX_CACHE=<file>).
 *
 * Every slot of a host shares one read-only lower layer, so the walk of the
 * merged root above finds the same (ino, path) pairs for every lower-layer
 * inode in every dump; it is most of a GNOME session's dump time.  The first
 * dump that builds the full index writes it to <file> (sorted by ino, read
 * back with mmap).  Later dumps look a watched inode up there and use the
 * path only if fstatat() of that path under this mount namespace root still
 * gives the same (dev, ino), as for an irmap cache hit; correctness never
 * depends on the file.  Inodes the file does not have (files created or
 * copied up in this slot) are looked up in an index of the slot's own upper
 * directory (upperdir= of the mount), each entry stat()ed through the merged
 * view.  Only if both miss is the full walk done again.
 */
#define OVL_CACHE_MAGIC 0x3130584349564f44ULL /* "DOVICX01" */

struct ovl_cache_hdr {
	uint64_t magic;
	uint64_t n;
	uint64_t strings_off;
	uint64_t size;
};

struct ovl_cache_rec {
	uint64_t ino;
	uint64_t off;
};

static struct {
	int state; /* 0 not tried, 1 mapped, -1 none */
	const struct ovl_cache_hdr *h;
	size_t len;
	unsigned long hits, stale, misses;
} ovl_cache;

static const char *ovl_cache_path(void)
{
	const char *p = getenv("CRIU_OVL_INDEX_CACHE");

	return (p && *p) ? p : NULL;
}

static const struct ovl_cache_hdr *ovl_cache_map(void)
{
	const char *path = ovl_cache_path();
	struct stat st;
	void *m;
	int fd;

	if (ovl_cache.state)
		return ovl_cache.state == 1 ? ovl_cache.h : NULL;
	ovl_cache.state = -1;
	if (!path)
		return NULL;
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		pr_info("overlay index cache: %s not present yet\n", path);
		return NULL;
	}
	if (fstat(fd, &st) || st.st_size < (off_t)sizeof(struct ovl_cache_hdr)) {
		close(fd);
		return NULL;
	}
	m = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	close(fd);
	if (m == MAP_FAILED)
		return NULL;
	ovl_cache.h = m;
	ovl_cache.len = st.st_size;
	if (ovl_cache.h->magic != OVL_CACHE_MAGIC || ovl_cache.h->size != (uint64_t)st.st_size ||
	    ovl_cache.h->strings_off != sizeof(struct ovl_cache_hdr) + ovl_cache.h->n * sizeof(struct ovl_cache_rec) ||
	    ovl_cache.h->strings_off > (uint64_t)st.st_size) {
		pr_warn("overlay index cache: %s is not a valid cache file, ignored\n", path);
		munmap(m, st.st_size);
		return NULL;
	}
	ovl_cache.state = 1;
	pr_info("overlay index cache: %s mapped, %" PRIu64 " entries\n", path, ovl_cache.h->n);
	return ovl_cache.h;
}

static const char *ovl_cache_find(unsigned long ino)
{
	const struct ovl_cache_hdr *h = ovl_cache_map();
	const struct ovl_cache_rec *r;
	uint64_t lo = 0, hi;

	if (!h)
		return NULL;
	r = (const void *)(h + 1);
	hi = h->n;
	while (lo < hi) {
		uint64_t mid = lo + (hi - lo) / 2;

		if (r[mid].ino < ino)
			lo = mid + 1;
		else
			hi = mid;
	}
	if (lo >= h->n || r[lo].ino != ino || h->strings_off + r[lo].off >= ovl_cache.len)
		return NULL;
	return (const char *)h + h->strings_off + r[lo].off;
}

/* After a full walk: write the index for the next dumps, unless a cache file already exists. */
static void ovl_cache_write(struct ovl_index *ix)
{
	const char *path = ovl_cache_path();
	struct ovl_cache_hdr h = { .magic = OVL_CACHE_MAGIC };
	struct ovl_ient **by;
	uint64_t i, k = 0, off = 0;
	char tmp[PATH_MAX];
	static bool tried;
	FILE *f;

	/* once per dump: every later miss would sort and write the whole index again */
	if (!path || tried || access(path, F_OK) == 0)
		return;
	tried = true;
	by = xmalloc(ix->n_entries * sizeof(*by));
	if (!by)
		return;
	for (i = 0; i < OVL_IDX_SIZE; i++) {
		struct ovl_ient *e;

		for (e = ix->tab[i]; e && k < ix->n_entries; e = e->next)
			by[k++] = e;
	}
	qsort(by, k, sizeof(*by), ovl_ient_cmp);
	snprintf(tmp, sizeof(tmp), "%s.tmp.%d", path, getpid());
	f = fopen(tmp, "w");
	if (!f) {
		pr_perror("overlay index cache: can't create %s", tmp);
		xfree(by);
		return;
	}
	h.n = k;
	h.strings_off = sizeof(h) + k * sizeof(struct ovl_cache_rec);
	for (i = 0; i < k; i++)
		off += strlen(by[i]->path) + 1;
	h.size = h.strings_off + off;
	if (fwrite(&h, sizeof(h), 1, f) != 1)
		goto fail;
	for (i = 0, off = 0; i < k; i++) {
		struct ovl_cache_rec r = { .ino = by[i]->ino, .off = off };

		if (fwrite(&r, sizeof(r), 1, f) != 1)
			goto fail;
		off += strlen(by[i]->path) + 1;
	}
	for (i = 0; i < k; i++)
		if (fwrite(by[i]->path, strlen(by[i]->path) + 1, 1, f) != 1)
			goto fail;
	if (fclose(f)) {
		f = NULL;
		goto fail;
	}
	f = NULL;
	if (rename(tmp, path)) {
		pr_perror("overlay index cache: can't rename %s", tmp);
		unlink(tmp);
	} else
		pr_info("overlay index cache: wrote %" PRIu64 " entries to %s\n", k, path);
	xfree(by);
	return;
fail:
	pr_perror("overlay index cache: can't write %s", tmp);
	if (f)
		fclose(f);
	unlink(tmp);
	xfree(by);
}

static bool ovl_path_is(struct mount_info *m, unsigned int s_dev, unsigned long i_ino, const char *path)
{
	int root_fd = mntns_get_root_fd(m->nsid);
	const char *rel = path;
	struct stat st;

	while (*rel == '/')
		rel++;
	if (*rel == '\0')
		rel = ".";
	return root_fd >= 0 && fstatat(root_fd, rel, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
	       MKKDEV(major(st.st_dev), minor(st.st_dev)) == s_dev && st.st_ino == i_ino;
}

/* the slot's own upper directory, each entry stat()ed through the merged view (its overlay inode number) */
static int __ovl_upper_dir(struct ovl_index *ix, int root_fd, int dirfd, const char *base, int depth)
{
	DIR *dfd;
	struct dirent *de;
	int ret = 0;

	if (depth <= 0) {
		close(dirfd);
		return 0;
	}
	dfd = fdopendir(dirfd);
	if (!dfd) {
		close(dirfd);
		return 0;
	}
	while ((de = readdir(dfd))) {
		const char *rel;
		char *merged;
		struct stat st;

		if (dir_dots(de))
			continue;
		merged = xsprintf("%s/%s", base, de->d_name);
		if (!merged) {
			ret = -1;
			break;
		}
		ix->visited++;
		/* a whiteout or an entry hidden by an opaque parent does not resolve in the merged view: skipped */
		rel = merged;
		while (*rel == '/') /* mount points are './', so paths start with '//': never absolute here */
			rel++;
		if (fstatat(root_fd, rel, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
		    MKKDEV(major(st.st_dev), minor(st.st_dev)) == ix->s_dev) {
			if (ovl_idx_add(ix, st.st_ino, base, de->d_name)) {
				xfree(merged);
				ret = -1;
				break;
			}
			if (S_ISDIR(st.st_mode) && de->d_type == DT_DIR) {
				int sub = openat(dirfd, de->d_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);

				if (sub >= 0 && __ovl_upper_dir(ix, root_fd, sub, merged, depth - 1)) {
					xfree(merged);
					ret = -1;
					break;
				}
			}
		}
		xfree(merged);
	}
	closedir(dfd);
	return ret;
}

static int ovl_upper_add_mountpoint(struct ovl_index *uix, int root_fd, struct mount_info *m)
{
	struct stat st;
	int fd, ret;

	/* ns_mountpoint is "./..." (relative to the mntns root), as in ovl_index_get() */
	fd = openat(root_fd, m->ns_mountpoint, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	ret = fstat(fd, &st);
	close(fd);
	if (ret || MKKDEV(major(st.st_dev), minor(st.st_dev)) != uix->s_dev)
		return 0;
	return ovl_idx_add(uix, st.st_ino, m->ns_mountpoint + 1, NULL);
}

/* one upper index per overlay mount: a dump can see several (slots of one lower, nested mount namespaces) */
static struct ovl_index *ovl_upper_indexes;

static struct ovl_index *ovl_upper_index_get(struct mount_info *m, unsigned int s_dev)
{
	struct ovl_index *uix;
	char upper[PATH_MAX], *p, *e;
	int root_fd, ufd;

	for (uix = ovl_upper_indexes; uix; uix = uix->next)
		if (uix->mnt_id == m->mnt_id && uix->s_dev == s_dev)
			return uix->state == 1 ? uix : NULL;
	uix = xzalloc(sizeof(*uix));
	if (!uix)
		return NULL;
	uix->mnt_id = m->mnt_id;
	uix->s_dev = s_dev;
	uix->state = -1;
	uix->next = ovl_upper_indexes;
	ovl_upper_indexes = uix;
	p = m->options ? strstr(m->options, "upperdir=") : NULL;
	if (!p)
		return NULL;
	p += strlen("upperdir=");
	e = strchr(p, ',');
	snprintf(upper, sizeof(upper), "%.*s", e ? (int)(e - p) : (int)strlen(p), p);
	uix->tab = xzalloc(OVL_IDX_SIZE * sizeof(*uix->tab));
	root_fd = mntns_get_root_fd(m->nsid);
	ufd = open(upper, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (!uix->tab || root_fd < 0 || ufd < 0) {
		pr_info("overlay index cache: no upper index (upper %s: %s)\n", upper, ufd < 0 ? strerror(errno) : "ok");
		if (ufd >= 0)
			close(ufd);
		return NULL;
	}
	/*
	 * The mountpoint itself first, as in ovl_index_get(): the root of the
	 * merged view is a directory of the upper layer, so its inode number
	 * belongs to this slot alone and the cache file never has it.  Chrome
	 * and Electron watch "/" (they watch every component of a path), and
	 * without this entry every such dump fell back to the full walk.
	 */
	if (ovl_upper_add_mountpoint(uix, root_fd, m)) {
		close(ufd);
		return NULL;
	}
	if (__ovl_upper_dir(uix, root_fd, ufd, m->ns_mountpoint + 1, OVL_WALK_MAX_DEPTH))
		return NULL;
	uix->state = 1;
	pr_info("overlay index cache: upper index of %s: %lu inodes, %lu entries examined\n", upper, uix->n_entries, uix->visited);
	return uix;
}

/*
 * Resolve an overlay watch from its own file handle, without any walk.
 *
 * The kernel encodes an overlay inode (fdinfo "fhandle-type:f8") as three
 * pad bytes and a struct ovl_fb (fs/overlayfs/overlayfs.h): version, magic
 * 0xfb, len, flags, type, the uuid of the layer's filesystem, then the real
 * file handle of the inode on that layer (its upper inode if flags has
 * OVL_FH_FLAG_PATH_UPPER, else its lower inode).  The overlay itself cannot
 * decode it (nfs_export is off), but the layer can: open_by_handle_at() on the
 * layer directory named by upperdir= or lowerdir= gives the real inode, whose
 * path below that directory is its path below the mountpoint.  The answer is
 * used only if fstatat() of that path under the mount namespace root gives the
 * watched (dev, ino), as for a cache hit; any other outcome (another
 * namespace's paths, a disconnected dentry, a whiteout, an inode replaced in
 * the upper layer) returns NULL and the caller goes on with its index.
 * CRIU_OVL_HANDLE=0 in the environment turns this lookup off.
 */
#define OVL_FILEID_V1		0xf8
#define OVL_FH_MAGIC		0xfb
#define OVL_FH_FLAG_PATH_UPPER	(1 << 2)
#define OVL_FH_WIRE_OFF		3	/* pad bytes before struct ovl_fb */
#define OVL_FB_FID_OFF		21	/* version, magic, len, flags, type, uuid[16] */

/* the n-th path of option @key (lowerdir= is ':'-separated), with the escapes of seq_show_option() undone */
static int ovl_opt_path(const char *opts, const char *key, int n, char *buf, size_t size)
{
	size_t kl = strlen(key), o = 0;
	const char *p = opts;
	int seg = 0;

	while (p && strncmp(p, key, kl)) {
		p = strchr(p, ',');
		if (p)
			p++;
	}
	if (!p)
		return -1;
	for (p += kl; *p && *p != ','; p++) {
		char c = *p;

		if (c == '\\' && p[1]) {
			if (p[1] >= '0' && p[1] <= '3' && p[2] >= '0' && p[2] <= '7' && p[3] >= '0' && p[3] <= '7') {
				c = (p[1] - '0') * 64 + (p[2] - '0') * 8 + (p[3] - '0');
				p += 3;
			} else {
				c = p[1];
				p++;
			}
		} else if (c == ':') {
			if (seg == n)
				break;
			seg++;
			continue;
		}
		if (seg == n) {
			if (o + 1 >= size)
				return -1;
			buf[o++] = c;
		}
	}
	if (seg != n || o == 0)
		return -1;
	buf[o] = '\0';
	return 0;
}

static char *ovl_fh_lookup(struct mount_info *m, unsigned int s_dev, unsigned long i_ino, const fh_t *h)
{
	const unsigned char *b = (const unsigned char *)h->__handle;
	struct {
		struct file_handle fh;
		unsigned char buf[128];
	} rh;
	char layer[PATH_MAX], lroot[PATH_MAX], fpath[PATH_MAX];
	unsigned int fb_len;
	const char *env = getenv("CRIU_OVL_HANDLE");
	bool upper;
	int n;

	if (env && !strcmp(env, "0")) /* A/B runs with the same binary */
		return NULL;
	if (h->type != OVL_FILEID_V1 || h->bytes > sizeof(h->__handle) || h->bytes < OVL_FH_WIRE_OFF + OVL_FB_FID_OFF + 1 ||
	    b[OVL_FH_WIRE_OFF + 1] != OVL_FH_MAGIC || !m->options)
		return NULL;
	fb_len = b[OVL_FH_WIRE_OFF + 2];
	if (fb_len <= OVL_FB_FID_OFF || OVL_FH_WIRE_OFF + fb_len > h->bytes || fb_len - OVL_FB_FID_OFF > sizeof(rh.buf))
		return NULL;
	upper = b[OVL_FH_WIRE_OFF + 3] & OVL_FH_FLAG_PATH_UPPER;
	rh.fh.handle_bytes = fb_len - OVL_FB_FID_OFF;
	rh.fh.handle_type = b[OVL_FH_WIRE_OFF + 4];
	memcpy(rh.fh.f_handle, b + OVL_FH_WIRE_OFF + OVL_FB_FID_OFF, rh.fh.handle_bytes);

	for (n = 0; upper ? n < 1 : true; n++) {
		size_t ll;
		int lfd, fd;
		char *merged;

		if (ovl_opt_path(m->options, upper ? "upperdir=" : "lowerdir=", n, layer, sizeof(layer)))
			break;
		if (layer[0] != '/')
			continue;
		lfd = open(layer, O_RDONLY | O_DIRECTORY | O_CLOEXEC); /* not O_PATH: open_by_handle_at() wants a real fd */
		if (lfd < 0)
			continue;
		fd = syscall(__NR_open_by_handle_at, lfd, &rh.fh, O_PATH | O_CLOEXEC);
		if (fd < 0 || read_fd_link(lfd, lroot, sizeof(lroot)) < 0 || read_fd_link(fd, fpath, sizeof(fpath)) < 0) {
			pr_debug("overlay handle: ino %lx not opened on %s layer %s: %s\n", i_ino, upper ? "upper" : "lower", layer,
				 strerror(errno));
			if (fd >= 0)
				close(fd);
			close(lfd);
			continue;
		}
		close(fd);
		close(lfd);
		ll = strlen(lroot);
		if (!strcmp(lroot, "/"))
			ll = 0;
		if (strncmp(fpath, lroot, ll) || (fpath[ll] != '/' && fpath[ll] != '\0')) {
			pr_debug("overlay handle: ino %lx: %s is not below layer %s\n", i_ino, fpath, lroot);
			continue;
		}
		merged = xsprintf("%s%s", m->ns_mountpoint + 1, fpath + ll);
		if (!merged)
			return NULL;
		if (ovl_path_is(m, s_dev, i_ino, merged)) {
			pr_debug("overlay handle: hit ino %lx -> %s (%s layer %s)\n", i_ino, merged, upper ? "upper" : "lower", layer);
			return merged;
		}
		pr_debug("overlay handle: ino %lx: %s does not resolve to it in the merged view\n", i_ino, merged);
		xfree(merged);
	}
	return NULL;
}

static char *ovl_lookup_path(struct mount_info *m, unsigned int s_dev, unsigned long i_ino, const fh_t *h)
{
	const char *env = getenv("CRIU_OVL_INDEX");
	struct ovl_index *ix;
	struct ovl_ient *e;
	char *cached;

	if (env && !strcmp(env, "0"))
		return find_path_on_overlay(m, s_dev, i_ino);

	cached = irmap_cache_peek(s_dev, i_ino);
	if (cached) {
		int root_fd = mntns_get_root_fd(m->nsid);
		struct stat st;
		const char *rel = cached[0] == '/' ? cached + 1 : cached;

		while (*rel == '/')
			rel++;
		if (*rel == '\0')
			rel = ".";
		if (root_fd >= 0 && fstatat(root_fd, rel, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
		    MKKDEV(major(st.st_dev), minor(st.st_dev)) == s_dev && st.st_ino == i_ino) {
			pr_debug("overlay index: irmap cache hit ino %lx -> %s\n", i_ino, cached);
			return xstrdup(cached);
		}
		pr_debug("overlay index: irmap cache entry for ino %lx (%s) is stale\n", i_ino, cached);
	}

	if (ovl_cache_path()) {
		const char *p = ovl_cache_find(i_ino);

		if (p && ovl_path_is(m, s_dev, i_ino, p)) {
			ovl_cache.hits++;
			pr_debug("overlay index cache: hit ino %lx -> %s\n", i_ino, p);
			return xstrdup(p);
		}
		if (p) {
			ovl_cache.stale++;
			pr_info("overlay index cache: stale entry ino %lx (%s)\n", i_ino, p);
		}
	}

	/* before any walk, the upper index included: its cost grows with what the slot wrote */
	cached = ovl_fh_lookup(m, s_dev, i_ino, h);
	if (cached)
		return cached;

	if (ovl_cache_path()) {
		struct ovl_index *uix;
		struct ovl_ient *ue;

		uix = ovl_upper_index_get(m, s_dev);
		ue = uix ? ovl_idx_find(uix, i_ino) : NULL;
		if (ue) {
			pr_debug("overlay index cache: upper hit ino %lx -> %s\n", i_ino, ue->path);
			return xstrdup(ue->path);
		}
		ovl_cache.misses++;
		pr_info("overlay index cache: miss ino %lx, full walk\n", i_ino);
	}

	ix = ovl_index_get(m, s_dev);
	if (!ix)
		return find_path_on_overlay(m, s_dev, i_ino);
	if (ovl_cache_path())
		ovl_cache_write(ix);

	e = ovl_idx_find(ix, i_ino);
	if (!e) {
		pr_debug("overlay index: miss ino %lx\n", i_ino);
		return NULL;
	}
	pr_debug("overlay index: hit ino %lx -> %s\n", i_ino, e->path);
	return xstrdup(e->path);
}

static char *alloc_openable(unsigned int s_dev, unsigned long i_ino, FhEntry *f_handle)
{
	struct mount_info *m;
	fh_t handle;
	int fd = -1;
	char *path;
	char suitable_mount_found = 0;

	decode_handle(&handle, f_handle);

	/*
	 * We gonna try to open the handle and then
	 * depending on command line options and type
	 * of the filesystem (tmpfs/devtmpfs do not
	 * preserve their inodes between mounts) we
	 * might need to find out an openable path
	 * get used on restore as a watch destination.
	 */
	for (m = mntinfo; m; m = m->next) {
		char buf[PATH_MAX], *__path;
		int mntfd, openable_fd;
		struct stat st;

		if (m->s_dev != s_dev)
			continue;
		if (!mnt_is_dir(m))
			continue;

		mntfd = __open_mountpoint(m);
		pr_debug("\t\tTrying via mntid %d root %s ns_mountpoint @%s (%d)\n", m->mnt_id, m->root,
			 m->ns_mountpoint, mntfd);
		if (mntfd < 0)
			continue;

		fd = userns_call(open_by_handle, UNS_FDOUT, &handle, sizeof(handle), mntfd);
		close(mntfd);
		if (fd < 0) {
			if (m->fstype->code == FSTYPE__OVERLAYFS) {
				char *ovl_path;

				pr_debug("\t\tHandle open failed on overlay,"
					 " trying dir walk for %lx\n",
					 i_ino);
				ovl_path = ovl_lookup_path(m, s_dev, i_ino, &handle);
				if (ovl_path) {
					if (root_ns_mask & CLONE_NEWNS) {
						f_handle->has_mnt_id = true;
						f_handle->mnt_id = m->mnt_id;
					}
					return ovl_path;
				}
				/*
				 * Mark as found so the caller gets
				 * ERR_NO_PATH_IN_MOUNT and falls
				 * through to irmap lookup.
				 */
				suitable_mount_found = 1;
			}
			continue;
		}
		suitable_mount_found = 1;

		if (read_fd_link(fd, buf, sizeof(buf)) < 0) {
			close(fd);
			goto err;
		}
		close(fd);

		/*
		 * Convert into a relative path.
		 */
		__path = (buf[1] != '\0') ? buf + 1 : ".";
		pr_debug("\t\t\tlink as %s\n", __path);

		mntfd = mntns_get_root_fd(m->nsid);
		if (mntfd < 0)
			goto err;

		openable_fd = openat(mntfd, __path, O_PATH);
		if (openable_fd >= 0) {
			if (fstat(openable_fd, &st)) {
				pr_perror("Can't stat on %s", __path);
				close(openable_fd);
				goto err;
			}
			close(openable_fd);

			pr_debug("\t\t\topenable (inode %s) as %s\n", st.st_ino == i_ino ? "match" : "don't match",
				 __path);

			if (st.st_ino == i_ino) {
				path = xstrdup(buf);
				if (path == NULL)
					return ERR_PTR(ERR_GENERIC);
				if (root_ns_mask & CLONE_NEWNS) {
					f_handle->has_mnt_id = true;
					f_handle->mnt_id = m->mnt_id;
				}
				return path;
			}
		} else
			pr_debug("\t\t\tnot openable as %s (%s)\n", __path, strerror(errno));
	}

err:
	if (suitable_mount_found)
		return ERR_PTR(ERR_NO_PATH_IN_MOUNT);
	return ERR_PTR(ERR_NO_MOUNT);
}

static int open_handle(unsigned int s_dev, unsigned long i_ino, FhEntry *f_handle)
{
	struct mount_info *m;
	int mntfd, fd = -1;
	fh_t handle;

	decode_handle(&handle, f_handle);

	pr_debug("Opening fhandle %x:%llx...\n", s_dev, (unsigned long long)handle.__handle[0]);

	for (m = mntinfo; m; m = m->next) {
		if (m->s_dev != s_dev || !mnt_is_dir(m))
			continue;

		mntfd = __open_mountpoint(m);
		if (mntfd < 0) {
			pr_warn("Can't open mount for s_dev %x, continue\n", s_dev);
			continue;
		}

		fd = userns_call(open_by_handle, UNS_FDOUT, &handle, sizeof(handle), mntfd);
		if (fd >= 0) {
			close(mntfd);
			goto out;
		}
		close(mntfd);
	}
out:
	return fd;
}

int check_open_handle(unsigned int s_dev, unsigned long i_ino, FhEntry *f_handle)
{
	char *path, *irmap_path;
	struct mount_info *mi;

	if (fault_injected(FI_CHECK_OPEN_HANDLE))
		goto fault;

	/*
	 * Always try to fetch watchee path first. There are several reasons:
	 *
	 *  - tmpfs/devtmps do not save inode numbers between mounts,
	 *    so it is critical to have the complete path under our
	 *    hands for restore purpose;
	 *
	 *  - in case of migration the inodes might be changed as well
	 *    so the only portable solution is to carry the whole path
	 *    to the watchee inside image.
	 */
	path = alloc_openable(s_dev, i_ino, f_handle);

	if (!IS_ERR_OR_NULL(path)) {
		pr_debug("\tHandle 0x%x:0x%lx is openable\n", s_dev, i_ino);
		goto out;
	} else if (IS_ERR(path) && PTR_ERR(path) == ERR_NO_MOUNT) {
		goto fault;
	} else if (IS_ERR(path) && PTR_ERR(path) == ERR_GENERIC) {
		goto err;
	}

	mi = lookup_mnt_sdev(s_dev);
	if (mi == NULL) {
		pr_err("Unable to lookup a mount by dev 0x%x\n", s_dev);
		goto err;
	}

	if ((mi->fstype->code == FSTYPE__TMPFS) || (mi->fstype->code == FSTYPE__DEVTMPFS)) {
		pr_err("Can't find suitable path for handle (dev %#x ino %#lx): %d\n", s_dev, i_ino,
		       (int)PTR_ERR(path));
		goto err;
	}

	if (!opts.force_irmap)
		/*
		 * If we're not forced to do irmap, then
		 * say we have no path for watch. Otherwise
		 * do irmap scan even if the handle is
		 * working.
		 *
		 * FIXME -- no need to open-by-handle if
		 * we are in force-irmap and not on tempfs
		 */
		goto out_nopath;

fault:
	pr_warn("\tHandle 0x%x:0x%lx cannot be opened\n", s_dev, i_ino);
	irmap_path = irmap_lookup(s_dev, i_ino);
	if (!irmap_path) {
		pr_err("\tCan't dump that handle\n");
		return -1;
	}
	path = xstrdup(irmap_path);
	if (!path)
		goto err;
out:
	pr_debug("\tDumping %s as path for handle\n", path);
	f_handle->path = path;
out_nopath:
	return 0;
err:
	return -1;
}

static int check_one_wd(InotifyWdEntry *we)
{
	pr_info("wd: wd %#08x s_dev %#08x i_ino %#16" PRIx64 " mask %#08x\n", we->wd, we->s_dev, we->i_ino, we->mask);
	pr_info("\t[fhandle] bytes %#08x type %#08x __handle %#016" PRIx64 ":%#016" PRIx64 "\n", we->f_handle->bytes,
		we->f_handle->type, we->f_handle->handle[0], we->f_handle->handle[1]);

	if (we->mask & KERNEL_FS_EVENT_ON_CHILD)
		pr_warn_once("\t\tDetected FS_EVENT_ON_CHILD bit "
			     "in mask (will be ignored on restore)\n");

	if (check_open_handle(we->s_dev, we->i_ino, we->f_handle)) {
		pr_err("Failed to check handle for inotify wd %#x (dev %#x ino %#" PRIx64 " mask %#x)\n",
		       we->wd, we->s_dev, we->i_ino, we->mask);
		return -1;
	}

	return 0;
}

static int dump_one_inotify(int lfd, u32 id, const struct fd_parms *p)
{
	FileEntry fe = FILE_ENTRY__INIT;
	InotifyFileEntry ie = INOTIFY_FILE_ENTRY__INIT;
	int exit_code = -1, i, ret;

	ret = fd_has_data(lfd);
	if (ret < 0)
		return -1;
	else if (ret > 0)
		pr_warn("The %#08x inotify events will be dropped\n", id);

	ie.id = id;
	ie.flags = p->flags;
	ie.fown = (FownEntry *)&p->fown;

	if (parse_fdinfo(lfd, FD_TYPES__INOTIFY, &ie)) {
		pr_err("Failed to parse fdinfo for inotify id %#x\n", id);
		goto free;
	}

	for (i = 0; i < ie.n_wd; i++)
		if (check_one_wd(ie.wd[i]))
			goto free;

	fe.type = FD_TYPES__INOTIFY;
	fe.id = ie.id;
	fe.ify = &ie;

	pr_info("id %#08x flags %#08x\n", ie.id, ie.flags);
	if (pb_write_one(img_from_set(glob_imgset, CR_FD_FILES), &fe, PB_FILE))
		goto free;

	exit_code = 0;
free:
	for (i = 0; i < ie.n_wd; i++)
		xfree(ie.wd[i]);
	xfree(ie.wd);

	return exit_code;
}

static int pre_dump_one_inotify(int pid, int lfd)
{
	InotifyFileEntry ie = INOTIFY_FILE_ENTRY__INIT;
	int i, ret = -1;

	if (parse_fdinfo_pid(pid, lfd, FD_TYPES__INOTIFY, &ie)) {
		pr_err("Failed to parse fdinfo for inotify (pid %d lfd %d)\n", pid, lfd);
		return -1;
	}

	for (i = 0; i < ie.n_wd; i++) {
		InotifyWdEntry *we = ie.wd[i];

		if (irmap_queue_cache(we->s_dev, we->i_ino, we->f_handle)) {
			pr_err("Failed to queue irmap cache for inotify wd %#x (dev %#x ino %#" PRIx64 ")\n",
			       we->wd, we->s_dev, we->i_ino);
			goto err;
		}

		xfree(we);
	}

	ret = 0;
err:
	for (; i < ie.n_wd; i++)
		xfree(ie.wd[i]);
	xfree(ie.wd);
	return ret;
}

const struct fdtype_ops inotify_dump_ops = {
	.type = FD_TYPES__INOTIFY,
	.dump = dump_one_inotify,
	.pre_dump = pre_dump_one_inotify,
};

static int check_one_mark(FanotifyMarkEntry *fme)
{
	if (fme->type == MARK_TYPE__INODE) {
		BUG_ON(!fme->ie);

		pr_info("mark: s_dev %#08x i_ino %#016" PRIx64 " mask %#08x\n", fme->s_dev, fme->ie->i_ino, fme->mask);

		pr_info("\t[fhandle] bytes %#08x type %#08x __handle %#016" PRIx64 ":%#016" PRIx64 "\n",
			fme->ie->f_handle->bytes, fme->ie->f_handle->type, fme->ie->f_handle->handle[0],
			fme->ie->f_handle->handle[1]);

		if (check_open_handle(fme->s_dev, fme->ie->i_ino, fme->ie->f_handle))
			return -1;
	}

	if (fme->type == MARK_TYPE__MOUNT) {
		struct mount_info *m;

		BUG_ON(!fme->me);

		m = lookup_mnt_id(fme->me->mnt_id);
		if (!m) {
			pr_err("Can't find mnt_id %#x for fanotify mark (mask %#x)\n",
			       fme->me->mnt_id, fme->mask);
			return -1;
		}
		if (!(root_ns_mask & CLONE_NEWNS))
			fme->me->path = m->ns_mountpoint + 1;
		fme->s_dev = m->s_dev;

		pr_info("mark: s_dev %#08x mnt_id  %#08x mask %#08x\n", fme->s_dev, fme->me->mnt_id, fme->mask);
	}

	return 0;
}

static int dump_one_fanotify(int lfd, u32 id, const struct fd_parms *p)
{
	FileEntry fle = FILE_ENTRY__INIT;
	FanotifyFileEntry fe = FANOTIFY_FILE_ENTRY__INIT;
	int ret = -1, i;

	ret = fd_has_data(lfd);
	if (ret < 0)
		return -1;
	else if (ret > 0)
		pr_warn("The %#08x fanotify events will be dropped\n", id);
	ret = -1;

	fe.id = id;
	fe.flags = p->flags;
	fe.fown = (FownEntry *)&p->fown;

	if (parse_fdinfo(lfd, FD_TYPES__FANOTIFY, &fe) < 0) {
		pr_err("Failed to parse fdinfo for fanotify id %#x\n", id);
		goto free;
	}

	for (i = 0; i < fe.n_mark; i++)
		if (check_one_mark(fe.mark[i]))
			goto free;

	pr_info("id %#08x flags %#08x\n", fe.id, fe.flags);

	fle.type = FD_TYPES__FANOTIFY;
	fle.id = fe.id;
	fle.ffy = &fe;

	ret = pb_write_one(img_from_set(glob_imgset, CR_FD_FILES), &fle, PB_FILE);
free:
	for (i = 0; i < fe.n_mark; i++)
		xfree(fe.mark[i]);
	xfree(fe.mark);
	return ret;
}

static int pre_dump_one_fanotify(int pid, int lfd)
{
	FanotifyFileEntry fe = FANOTIFY_FILE_ENTRY__INIT;
	int i, ret = -1;

	if (parse_fdinfo_pid(pid, lfd, FD_TYPES__FANOTIFY, &fe)) {
		pr_err("Failed to parse fdinfo for fanotify (pid %d lfd %d)\n", pid, lfd);
		return -1;
	}

	for (i = 0; i < fe.n_mark; i++) {
		FanotifyMarkEntry *me = fe.mark[i];

		if (me->type == MARK_TYPE__INODE && irmap_queue_cache(me->s_dev, me->ie->i_ino, me->ie->f_handle)) {
			pr_err("Failed to queue irmap cache for fanotify mark (dev %#x ino %#" PRIx64 " mask %#x)\n",
			       me->s_dev, me->ie->i_ino, me->mask);
			goto err;
		}

		xfree(me);
	}

	ret = 0;
err:
	for (; i < fe.n_mark; i++)
		xfree(fe.mark[i]);
	xfree(fe.mark);
	return ret;
}

const struct fdtype_ops fanotify_dump_ops = {
	.type = FD_TYPES__FANOTIFY,
	.dump = dump_one_fanotify,
	.pre_dump = pre_dump_one_fanotify,
};

static char *get_mark_path(const char *who, struct file_remap *remap, FhEntry *f_handle, unsigned long i_ino,
			   unsigned int s_dev, char *buf, int *target)
{
	char *path = NULL;

	if (remap) {
		int mntns_root;

		mntns_root = mntns_get_root_by_mnt_id(remap->rmnt_id);
		if (mntns_root < 0) {
			pr_err("Failed to get mount namespace root for remap (mnt_id %#x path %s)\n",
			       remap->rmnt_id, remap->rpath);
			goto err;
		}

		pr_debug("\t\tRestore %s watch for %#08x:%#016lx (via %s)\n", who, s_dev, i_ino, remap->rpath);
		*target = openat(mntns_root, remap->rpath, O_PATH);
	} else if (f_handle->path) {
		int mntns_root;
		char *fpath = ".";
		int mnt_id = f_handle->has_mnt_id ? (int)f_handle->mnt_id : -1;

		/* irmap cache is collected in the root namespaces. */
		mntns_root = mntns_get_root_by_mnt_id(mnt_id);
		if (mntns_root < 0) {
			pr_err("Failed to get mount namespace root for path hint (mnt_id %d path %s)\n",
			       mnt_id, f_handle->path);
			goto err;
		}

		/* change "/foo" into "foo" and "/" into "." */
		if (f_handle->path[1] != '\0')
			fpath = f_handle->path + 1;

		pr_debug("\t\tRestore with path hint %d:%s\n", mnt_id, fpath);
		*target = openat(mntns_root, fpath, O_PATH);
	} else
		*target = open_handle(s_dev, i_ino, f_handle);

	if (*target < 0) {
		if (remap)
			pr_perror("Unable to open %s via remap %s (dev %#x ino %#lx)",
				  who, remap->rpath, s_dev, i_ino);
		else if (f_handle->path)
			pr_perror("Unable to open %s via path %s (dev %#x ino %#lx)",
				  who, f_handle->path, s_dev, i_ino);
		else
			pr_perror("Unable to open %s by handle (dev %#x ino %#lx)",
				  who, s_dev, i_ino);
		goto err;
	}

	/*
	 * fanotify/inotify open syscalls want path to attach
	 * watch to. But the only thing we have is an FD obtained
	 * via fhandle. Fortunately, when trying to attach the
	 * /proc/pid/fd/ link, we will watch the inode the link
	 * points to, i.e. -- just what we want.
	 */

	sprintf(buf, "/proc/self/fd/%d", *target);
	path = buf;

	if (!pr_quelled(LOG_DEBUG)) {
		char link[PATH_MAX];

		if (read_fd_link(*target, link, sizeof(link)) < 0)
			link[0] = '\0';

		pr_debug("\t\tRestore %s watch for %#08x:%#016lx (via %s -> %s)\n", who, s_dev, i_ino, path, link);
	}
err:
	return path;
}

static int restore_one_inotify(int inotify_fd, struct fsnotify_mark_info *info)
{
	InotifyWdEntry *iwe = info->iwe;
	int ret = -1, target = -1;
	char buf[PSFDS], *path;
	uint32_t mask;

	path = get_mark_path("inotify", info->remap, iwe->f_handle, iwe->i_ino, iwe->s_dev, buf, &target);
	if (!path) {
		pr_err("Failed to get path for inotify wd %#x (dev %#x ino %#" PRIx64 " mask %#x)\n",
		       iwe->wd, iwe->s_dev, iwe->i_ino, iwe->mask);
		goto err;
	}

	mask = iwe->mask & IN_ALL_EVENTS;
	if (iwe->mask & ~IN_ALL_EVENTS) {
		pr_info("\t\tfilter event mask %#x -> %#x\n", iwe->mask, mask);
	}

	if (kdat.has_inotify_setnextwd) {
		if (ioctl(inotify_fd, INOTIFY_IOC_SETNEXTWD, iwe->wd)) {
			pr_perror("Can't set next inotify wd to %#x (dev %#x ino %#" PRIx64 ")",
				  iwe->wd, iwe->s_dev, iwe->i_ino);
			goto err;
		}
	}

	while (1) {
		int wd;

		wd = inotify_add_watch(inotify_fd, path, mask);
		if (wd < 0) {
			pr_perror("Can't add inotify watch for fd %d wd %#x (dev %#x ino %#" PRIx64 " mask %#x)",
				  inotify_fd, iwe->wd, iwe->s_dev, iwe->i_ino, mask);
			break;
		} else if (wd == iwe->wd) {
			ret = 0;
			break;
		} else if (wd > iwe->wd) {
			pr_err("Unsorted inotify watch %#x found (expected %#x, dev %#x ino %#" PRIx64 ")\n",
			       wd, iwe->wd, iwe->s_dev, iwe->i_ino);
			break;
		}

		if (kdat.has_inotify_setnextwd)
			goto err;

		inotify_rm_watch(inotify_fd, wd);
	}

err:
	close_safe(&target);
	return ret;
}

static int restore_one_fanotify(int fd, struct fsnotify_mark_info *mark)
{
	FanotifyMarkEntry *fme = mark->fme;
	unsigned int flags = FAN_MARK_ADD;
	int ret = -1, target = -1;
	char buf[PSFDS], *path = NULL;

	if (fme->type == MARK_TYPE__MOUNT) {
		struct mount_info *m;
		int mntns_root;
		char *p = fme->me->path;
		struct ns_id *nsid = NULL;

		if (root_ns_mask & CLONE_NEWNS) {
			m = lookup_mnt_id(fme->me->mnt_id);
			if (!m) {
				pr_err("Can't find mount mnt_id %#x for fanotify mark (mask %#x)\n",
				       fme->me->mnt_id, fme->mask);
				return -1;
			}
			nsid = m->nsid;
			p = m->ns_mountpoint;
		}

		mntns_root = mntns_get_root_fd(nsid);

		target = openat(mntns_root, p, O_PATH);
		if (target == -1) {
			pr_perror("Unable to open mount point %s (mnt_id %#x)",
				  p, fme->me->mnt_id);
			goto err;
		}

		flags |= FAN_MARK_MOUNT;
		snprintf(buf, sizeof(buf), "/proc/self/fd/%d", target);
		path = buf;
	} else if (fme->type == MARK_TYPE__INODE) {
		path = get_mark_path("fanotify", mark->remap, fme->ie->f_handle, fme->ie->i_ino, fme->s_dev, buf,
				     &target);
		if (!path) {
			pr_err("Failed to get path for fanotify mark (dev %#x ino %#" PRIx64 " mask %#x)\n",
			       fme->s_dev, fme->ie->i_ino, fme->mask);
			goto err;
		}
	} else {
		pr_err("Bad fsnotify mark type %#x (mask %#x)\n", fme->type, fme->mask);
		goto err;
	}

	flags |= fme->mflags;

	if (mark->fme->mask) {
		ret = fanotify_mark(fd, flags, fme->mask, AT_FDCWD, path);
		if (ret) {
			pr_perror("Failed to add fanotify mask %#x on id %#x (dev %#x path %s)",
				  fme->mask, fme->id, fme->s_dev, path);
			goto err;
		}
	}

	if (fme->ignored_mask) {
		ret = fanotify_mark(fd, flags | FAN_MARK_IGNORED_MASK, fme->ignored_mask, AT_FDCWD, path);
		if (ret) {
			pr_perror("Failed to add fanotify ignored-mask %#x on id %#x (dev %#x path %s)",
				  fme->ignored_mask, fme->id, fme->s_dev, path);
			goto err;
		}
	}

err:
	close_safe(&target);
	return ret;
}

static int open_inotify_fd(struct file_desc *d, int *new_fd)
{
	struct fsnotify_file_info *info;
	struct fsnotify_mark_info *wd_info;
	int tmp;

	info = container_of(d, struct fsnotify_file_info, d);

	tmp = inotify_init1(info->ife->flags);
	if (tmp < 0) {
		pr_perror("Can't create inotify fd for id %#08x (flags %#x)",
			  info->ife->id, info->ife->flags);
		return -1;
	}

	list_for_each_entry(wd_info, &info->marks, list) {
		pr_info("\tRestore 0x%x wd for %#08x\n", wd_info->iwe->wd, wd_info->iwe->id);
		if (restore_one_inotify(tmp, wd_info)) {
			pr_err("Failed to restore inotify wd %#x for id %#08x\n",
			       wd_info->iwe->wd, wd_info->iwe->id);
			close_safe(&tmp);
			return -1;
		}
		pr_info("\t 0x%x wd for %#08x is restored\n", wd_info->iwe->wd, wd_info->iwe->id);
	}

	if (restore_fown(tmp, info->ife->fown))
		close_safe(&tmp);

	*new_fd = tmp;
	return 0;
}

static int open_fanotify_fd(struct file_desc *d, int *new_fd)
{
	struct fsnotify_file_info *info;
	struct fsnotify_mark_info *mark;
	unsigned int flags = 0;
	int ret;

	info = container_of(d, struct fsnotify_file_info, d);

	flags = info->ffe->faflags;
	if (info->ffe->flags & O_CLOEXEC)
		flags |= FAN_CLOEXEC;
	if (info->ffe->flags & O_NONBLOCK)
		flags |= FAN_NONBLOCK;

	ret = fanotify_init(flags, info->ffe->evflags);
	if (ret < 0) {
		pr_perror("Can't init fanotify for id %#08x (flags %#x evflags %#x)",
			  info->ffe->id, flags, info->ffe->evflags);
		return -1;
	}

	list_for_each_entry(mark, &info->marks, list) {
		pr_info("\tRestore fanotify for %#08x\n", mark->fme->id);
		if (restore_one_fanotify(ret, mark)) {
			pr_err("Failed to restore fanotify mark for id %#08x\n", mark->fme->id);
			close_safe(&ret);
			return -1;
		}
	}

	if (restore_fown(ret, info->ffe->fown))
		close_safe(&ret);

	*new_fd = ret;
	return 0;
}

static struct file_desc_ops inotify_desc_ops = {
	.type = FD_TYPES__INOTIFY,
	.open = open_inotify_fd,
};

static struct file_desc_ops fanotify_desc_ops = {
	.type = FD_TYPES__FANOTIFY,
	.open = open_fanotify_fd,
};

static int inotify_resolve_remap(struct pprep_head *ph)
{
	struct fsnotify_mark_info *m;

	m = container_of(ph, struct fsnotify_mark_info, prep);
	m->remap = lookup_ghost_remap(m->iwe->s_dev, m->iwe->i_ino);
	return 0;
}

static int fanotify_resolve_remap(struct pprep_head *ph)
{
	struct fsnotify_mark_info *m;

	m = container_of(ph, struct fsnotify_mark_info, prep);
	m->remap = lookup_ghost_remap(m->fme->s_dev, m->fme->ie->i_ino);
	return 0;
}

static int __collect_inotify_mark(struct fsnotify_file_info *p, struct fsnotify_mark_info *mark)
{
	struct fsnotify_mark_info *m;

	/*
	 * We should put marks in wd ascending order. See comment
	 * in restore_one_inotify() for explanation.
	 */
	list_for_each_entry(m, &p->marks, list)
		if (m->iwe->wd > mark->iwe->wd)
			break;

	list_add_tail(&mark->list, &m->list);
	mark->prep.actor = inotify_resolve_remap;
	add_post_prepare_cb(&mark->prep);
	return 0;
}

static int __collect_fanotify_mark(struct fsnotify_file_info *p, struct fsnotify_mark_info *mark)
{
	list_add(&mark->list, &p->marks);
	if (mark->fme->type == MARK_TYPE__INODE) {
		mark->prep.actor = fanotify_resolve_remap;
		add_post_prepare_cb(&mark->prep);
	}
	return 0;
}

static int collect_one_inotify(void *o, ProtobufCMessage *msg, struct cr_img *img)
{
	struct fsnotify_file_info *info = o;
	int i;

	info->ife = pb_msg(msg, InotifyFileEntry);
	INIT_LIST_HEAD(&info->marks);
	pr_info("Collected id %#08x flags %#08x\n", info->ife->id, info->ife->flags);

	for (i = 0; i < info->ife->n_wd; i++) {
		struct fsnotify_mark_info *mark;

		mark = xmalloc(sizeof(*mark));
		if (!mark) {
			pr_err("Failed to allocate inotify mark for id %#08x wd %#x\n",
			       info->ife->id, info->ife->wd[i]->wd);
			return -1;
		}

		mark->iwe = info->ife->wd[i];
		INIT_LIST_HEAD(&mark->list);
		mark->remap = NULL;

		if (__collect_inotify_mark(info, mark)) {
			pr_err("Failed to collect inotify mark for id %#08x wd %#x\n",
			       info->ife->id, info->ife->wd[i]->wd);
			return -1;
		}
	}

	return file_desc_add(&info->d, info->ife->id, &inotify_desc_ops);
}

struct collect_image_info inotify_cinfo = {
	.fd_type = CR_FD_INOTIFY_FILE,
	.pb_type = PB_INOTIFY_FILE,
	.priv_size = sizeof(struct fsnotify_file_info),
	.collect = collect_one_inotify,
};

static int collect_one_fanotify(void *o, ProtobufCMessage *msg, struct cr_img *img)
{
	struct fsnotify_file_info *info = o;
	int i;

	info->ffe = pb_msg(msg, FanotifyFileEntry);
	INIT_LIST_HEAD(&info->marks);
	pr_info("Collected id %#08x flags %#08x\n", info->ffe->id, info->ffe->flags);

	for (i = 0; i < info->ffe->n_mark; i++) {
		struct fsnotify_mark_info *mark;

		mark = xmalloc(sizeof(*mark));
		if (!mark) {
			pr_err("Failed to allocate fanotify mark for id %#08x\n", info->ffe->id);
			return -1;
		}

		mark->fme = info->ffe->mark[i];
		INIT_LIST_HEAD(&mark->list);
		mark->remap = NULL;

		if (__collect_fanotify_mark(info, mark)) {
			pr_err("Failed to collect fanotify mark for id %#08x\n", info->ffe->id);
			return -1;
		}
	}

	return file_desc_add(&info->d, info->ffe->id, &fanotify_desc_ops);
}

struct collect_image_info fanotify_cinfo = {
	.fd_type = CR_FD_FANOTIFY_FILE,
	.pb_type = PB_FANOTIFY_FILE,
	.priv_size = sizeof(struct fsnotify_file_info),
	.collect = collect_one_fanotify,
};

static int collect_one_inotify_mark(void *o, ProtobufCMessage *msg, struct cr_img *i)
{
	struct fsnotify_mark_info *mark = o;
	struct file_desc *d;

	if (!deprecated_ok("separate images for fsnotify marks"))
		return -1;

	mark->iwe = pb_msg(msg, InotifyWdEntry);
	INIT_LIST_HEAD(&mark->list);
	mark->remap = NULL;

	/*
	 * The kernel prior 4.3 might export internal event
	 * mask bits which are not part of user-space API. It
	 * is fixed in kernel but we have to keep backward
	 * compatibility with old images. So mask out
	 * inappropriate bits (in particular fdinfo might
	 * have FS_EVENT_ON_CHILD bit set).
	 */
	mark->iwe->mask &= ~KERNEL_FS_EVENT_ON_CHILD;

	d = find_file_desc_raw(FD_TYPES__INOTIFY, mark->iwe->id);
	if (!d) {
		pr_err("Can't find inotify with id %#08x for wd %#x\n",
		       mark->iwe->id, mark->iwe->wd);
		return -1;
	}

	return __collect_inotify_mark(container_of(d, struct fsnotify_file_info, d), mark);
}

struct collect_image_info inotify_mark_cinfo = {
	.fd_type = CR_FD_INOTIFY_WD,
	.pb_type = PB_INOTIFY_WD,
	.priv_size = sizeof(struct fsnotify_mark_info),
	.collect = collect_one_inotify_mark,
};

static int collect_one_fanotify_mark(void *o, ProtobufCMessage *msg, struct cr_img *i)
{
	struct fsnotify_mark_info *mark = o;
	struct file_desc *d;

	if (!deprecated_ok("separate images for fsnotify marks"))
		return -1;

	mark->fme = pb_msg(msg, FanotifyMarkEntry);
	INIT_LIST_HEAD(&mark->list);
	mark->remap = NULL;

	d = find_file_desc_raw(FD_TYPES__FANOTIFY, mark->fme->id);
	if (!d) {
		pr_err("Can't find fanotify with id %#08x for mark (mask %#x)\n",
		       mark->fme->id, mark->fme->mask);
		return -1;
	}

	return __collect_fanotify_mark(container_of(d, struct fsnotify_file_info, d), mark);
}

struct collect_image_info fanotify_mark_cinfo = {
	.fd_type = CR_FD_FANOTIFY_MARK,
	.pb_type = PB_FANOTIFY_MARK,
	.priv_size = sizeof(struct fsnotify_mark_info),
	.collect = collect_one_fanotify_mark,
};
