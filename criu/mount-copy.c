#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mount.h>
#include <sys/stat.h>

#include "cr_options.h"
#include "fdstore.h"
#include "filesystems.h"
#include "log.h"
#include "mount.h"
#include "mount-v2.h"
#include "namespaces.h"
#include "pstree.h"
#include "rst_info.h"
#include "util.h"
#include "criu-log.h"
#include <signal.h>
#include <sys/wait.h>
#include "xmalloc.h"

#include "image.h"
#include "imgset.h"
#include "images/mnt.pb-c.h"

/*
 * Copied mount namespaces (--nested-pidns).
 *
 * When the root task is in the mount namespace of criu, criu restores no
 * mounts. A nested mount namespace of such a tree is a copy of the one it
 * was created from by unshare() or clone(), most of its mounts are copies
 * of mounts of criu, and its owner may be a nested user namespace, where
 * the kernel locked the copied mounts.
 *
 * Dump finds the base of every nested mount namespace: the mount namespace
 * of criu, or another nested one, whichever it has the most copies of the
 * mounts of. The mounts of the namespace that are copies of mounts of its
 * base (same superblock, root and mount point, and a parent that is a copy
 * too) are marked as copied. The others are its own mounts: new tmpfs and
 * proc mounts, and bind mounts of its mounts.
 *
 * Restore makes the namespace again the way it was made, when a task first
 * needs it, so that its base is complete (a proc of a nested pid namespace
 * is fixed by its init, see restore_nested_proc_mounts()):
 *
 * 1. A helper in the owner of the base copies the base. This copy has the
 *    same locked mounts as the base. criu removes from it the mounts that
 *    the namespace does not have.
 * 2. A helper in the owner of the namespace copies that copy. If the owner
 *    is another user namespace, the kernel locks the copied mounts and
 *    makes the shared ones slaves, as it did on the first copy.
 * 3. criu adds the own mounts, creates the new tmpfs mounts in their owner
 *    and sets the propagation of every mount as dumped.
 */

static bool copy_mode;

bool mnt_ns_copy_mode(void)
{
	return copy_mode;
}

/* The mounts: all of them on dump, the ones of copied mount namespaces on restore */
static struct mount_info *mnt_list(void)
{
	return opts.mode == CR_RESTORE ? copy_mntinfo : mntinfo;
}

/* @path is @root or below it */
static bool path_below(const char *path, const char *root)
{
	size_t len = strlen(root);

	if (!strcmp(root, "/"))
		return true;
	return !strncmp(path, root, len) && (path[len] == '\0' || path[len] == '/');
}

/* Dump */

static struct ns_id *criu_mnt_ns(void)
{
	struct ns_id *ns;

	for (ns = ns_ids; ns != NULL; ns = ns->next)
		if (ns->nd == &mnt_ns_desc && ns->type == NS_CRIU)
			return ns;

	return NULL;
}

/* The mount of @base that @m is a copy of */
static struct mount_info *find_copy_source(struct mount_info *m, struct ns_id *base)
{
	struct mount_info *b;

	for (b = mnt_list(); b != NULL; b = b->next) {
		if (b->nsid != base || b->copy_used)
			continue;
		if (b->s_dev != m->s_dev || strcmp(b->root, m->root) || strcmp(b->ns_mountpoint, m->ns_mountpoint))
			continue;
		if (m->parent ? (!b->parent || m->parent->copied_from != b->parent) : b->parent != NULL)
			continue;
		return b;
	}

	return NULL;
}

static int mark_copies_tree(struct mount_info *m, struct ns_id *base)
{
	struct mount_info *c, *src;
	int n = 0;

	src = find_copy_source(m, base);
	if (src) {
		m->copied_from = src;
		m->copied = true;
		src->copy_used = true;
		n++;
	}

	list_for_each_entry(c, &m->children, siblings)
		n += mark_copies_tree(c, base);

	return n;
}

static void unmark_copies(struct ns_id *ns)
{
	struct mount_info *m;

	for (m = mnt_list(); m != NULL; m = m->next) {
		if (m->nsid == ns) {
			m->copied_from = NULL;
			m->copied = false;
		}
		m->copy_used = false;
	}
}

static int owner_level(struct ns_id *ns)
{
	unsigned int id;
	int fd, level;

	fd = mnt_ns_owner(ns, &level, &id);
	if (fd < 0)
		return -1;
	close(fd);

	return level;
}

/* An error, or only information if the namespace can be restored by mount-v2 */
#define copy_pr(strict, fmt, ...)                         \
	do {                                              \
		if (strict)                               \
			pr_err(fmt, ##__VA_ARGS__);       \
		else                                      \
			pr_info(fmt, ##__VA_ARGS__);      \
	} while (0)

/* A bind source of @m among the other mounts of its namespace */
static struct mount_info *find_bind_source(struct mount_info *m, bool done_only)
{
	struct mount_info *s, *best = NULL;

	for (s = mnt_list(); s != NULL; s = s->next) {
		if (s == m || s->nsid != m->nsid || s->s_dev != m->s_dev || !path_below(m->root, s->root))
			continue;
		if (done_only && s->rst_fd < 0)
			continue;
		/* The first mount of the superblock is not a bind of a later one */
		if (!done_only && !s->copied && s->mnt_id > m->mnt_id && !strcmp(s->root, m->root))
			continue;
		if (!best || strlen(s->root) > strlen(best->root))
			best = s;
	}

	return best;
}

static int check_own_mount(struct mount_info *m, bool strict)
{
	struct mount_info *s;

	if (m->external || m->need_plugin || m->deleted) {
		copy_pr(strict, "Can't dump the external, plugin or deleted mount %d of the copied mount namespace %u\n",
		       m->mnt_id, m->nsid->id);
		return -1;
	}

	if (find_bind_source(m, false))
		return 0;

	if (m->fstype->code != FSTYPE__TMPFS && m->fstype->code != FSTYPE__PROC) {
		copy_pr(strict, "Can't dump the %s mount %d of the copied mount namespace %u: "
		       "only new tmpfs and proc mounts and bind mounts of its mounts are supported\n",
		       m->fstype->name, m->mnt_id, m->nsid->id);
		return -1;
	}

	/* A superblock of the namespace is not in another one but as copies */
	for (s = mnt_list(); s != NULL; s = s->next) {
		if (s->nsid == m->nsid || s->s_dev != m->s_dev)
			continue;
		if (s->nsid->type == NS_CRIU || !s->copied) {
			copy_pr(strict, "The %s mount %d of the copied mount namespace %u shares its superblock with mount "
			       "%d of mount namespace %u\n",
			       m->fstype->name, m->mnt_id, m->nsid->id, s->mnt_id, s->nsid->id);
			return -1;
		}
	}

	return 0;
}

static int check_copy(struct ns_id *ns, bool strict)
{
	struct mount_info *m;

	if (!ns->mnt.mntinfo_tree->copied) {
		copy_pr(strict,
			"The root of mount namespace %u is not a copy of a mount of another one, "
			"pivot_root() in a copied mount namespace is not supported\n",
			ns->id);
		return -1;
	}

	for (m = mntinfo; m != NULL; m = m->next)
		if (m->nsid == ns && !m->copied && check_own_mount(m, strict))
			return -1;

	return 0;
}

/*
 * Find the base of the nested mount namespaces and mark their copied
 * mounts. When the root task is in the mount namespace of criu, every
 * nested one is a copied one. Else the ones owned by a nested user
 * namespace are, if they can be: the others are restored by mount-v2 as
 * before, without the locks of their mounts. The bases are chosen among
 * the mount namespace of criu (if the root task is in it) and the ones
 * with a less or as nested owner.
 */
static int collect_copied_mnt_namespaces(void)
{
	bool strict = !(root_ns_mask & CLONE_NEWNS);
	struct ns_id *criu_ns = NULL, *ns, *best, *order[64];
	int nr = 0, i, j, levels[64];
	struct mount_info *m;
	bool changed;

	if (strict) {
		criu_ns = criu_mnt_ns();
		if (!criu_ns) {
			pr_err("No mount namespace of criu\n");
			return -1;
		}
	}

	for (ns = ns_ids; ns != NULL; ns = ns->next) {
		int level;

		if (ns->nd != &mnt_ns_desc || ns->type == NS_CRIU)
			continue;
		if (nr == ARRAY_SIZE(order)) {
			pr_err("Too many mount namespaces\n");
			return -1;
		}
		level = owner_level(ns);
		if (level < 0)
			return -1;
		/* Sorted by the level of the owner */
		for (i = nr; i > 0 && levels[i - 1] > level; i--) {
			order[i] = order[i - 1];
			levels[i] = levels[i - 1];
		}
		order[i] = ns;
		levels[i] = level;
		nr++;
	}

	for (i = 0; i < nr; i++) {
		int n, best_n = -1;

		ns = order[i];
		if (strict ? ns->type != NS_OTHER : (ns->type != NS_OTHER || levels[i] == 0))
			continue;

		best = NULL;
		if (criu_ns) {
			best = criu_ns;
			best_n = mark_copies_tree(ns->mnt.mntinfo_tree, criu_ns);
			unmark_copies(ns);
		}
		for (j = 0; j < i; j++) {
			n = mark_copies_tree(ns->mnt.mntinfo_tree, order[j]);
			unmark_copies(ns);
			if (n > best_n) {
				best = order[j];
				best_n = n;
			}
		}
		if (!best)
			continue;

		mark_copies_tree(ns->mnt.mntinfo_tree, best);
		for (m = mntinfo; m != NULL; m = m->next)
			m->copy_used = false;

		ns->mnt.base = best;
		ns->mnt.copy = true;
		pr_info("Mount namespace %u is a copy of mount namespace %u with %d copied mounts\n", ns->id,
			best->id, best_n);
	}

	/* The own mounts, once every namespace has its copies; a fallback changes the others */
	for (changed = true; changed;) {
		changed = false;
		for (i = 0; i < nr; i++) {
			ns = order[i];
			if (!ns->mnt.copy || !check_copy(ns, strict))
				continue;
			if (strict)
				return -1;
			unmark_copies(ns);
			ns->mnt.copy = false;
			changed = true;
			pr_info("Mount namespace %u is restored as a new one, its mounts are not locked\n", ns->id);
		}
	}

	for (i = 0; i < nr; i++)
		if (order[i]->mnt.copy)
			copy_mode = true;

	return 0;
}

/*
 * Called by collect_mnt_namespaces() on dump. *done is set if the root task
 * is in the mount namespace of criu: the mounts of criu are not validated.
 */
int collect_mnt_ns_copies(bool *done)
{
	struct ns_id *ns;

	*done = false;
	if (!opts.nested_pidns)
		return 0;

	for (ns = ns_ids; ns != NULL; ns = ns->next)
		if (ns->nd == &mnt_ns_desc && ns->type == NS_OTHER)
			break;
	if (!ns)
		return 0;

	*done = !(root_ns_mask & CLONE_NEWNS);
	return collect_copied_mnt_namespaces();
}

/* The fields of a copied mount namespace in the mount image */
void dump_mnt_copy_fields(struct mount_info *pm, struct MntEntry *me)
{
	if (!pm->nsid->mnt.copy)
		return;

	if (pm->copied) {
		me->has_copied = true;
		me->copied = true;
	}
	if (!pm->parent) {
		me->has_base_mnt_ns_id = true;
		me->base_mnt_ns_id = pm->nsid->mnt.base->type == NS_CRIU ? 0 : pm->nsid->mnt.base->id;
	}
}

/* Restore */

/* Called when the images are read: mount images of mount namespaces other than the one of the root task */
void rst_mnt_copy_mode(void)
{
	copy_mode = true;
}

/* The images have the mounts of mount namespace @id, the root task being in the one of criu */
bool rst_copied_mnt_ns_img(unsigned int id)
{
	struct cr_img *img;
	bool ret;

	img = open_image(CR_FD_MNTS, O_RSTR, id);
	if (!img)
		return false;
	ret = !empty_image(img);
	close_image(img);

	return ret;
}

struct copy_ns_arg {
	int from_fd;
	int userns_fd;
	int ns_fd;
};

static int copy_mnt_ns_child(void *_arg)
{
	struct copy_ns_arg *arg = _arg;

	if (setns(arg->from_fd, CLONE_NEWNS)) {
		pr_perror("Can't enter a mount namespace to copy");
		return 1;
	}
	if (arg->userns_fd >= 0 && setns(arg->userns_fd, CLONE_NEWUSER)) {
		pr_perror("Can't enter the user namespace of a mount namespace");
		return 1;
	}
	if (unshare(CLONE_NEWNS)) {
		pr_perror("Can't copy a mount namespace");
		return 1;
	}

	arg->ns_fd = open_proc(PROC_SELF, "ns/mnt");
	return arg->ns_fd < 0;
}

/* A copy of the mount namespace of @from_fd, owned by @userns (the one of the root task if NULL) */
static int copy_mnt_ns(int from_fd, struct ns_id *userns)
{
	struct copy_ns_arg arg = { .from_fd = from_fd, .userns_fd = -1, .ns_fd = -1 };
	int ret;

	if (userns) {
		arg.userns_fd = fdstore_get(userns->user.nsfd_id);
		if (arg.userns_fd < 0)
			return -1;
	}

	ret = call_in_child_process(copy_mnt_ns_child, &arg);
	close_safe(&arg.userns_fd);
	if (ret || arg.ns_fd < 0) {
		close_safe(&arg.ns_fd);
		return -1;
	}

	return arg.ns_fd;
}

/* A mount of the copy of the base, from /proc/self/mountinfo */
struct live_mnt {
	int id, parent_id;
	char *root, *mp; /* the mount point without the leading / */
	struct live_mnt *parent;
	bool used;
};

/* Undo the octal escapes of mountinfo */
static void unescape(char *s)
{
	char *d = s;

	while (*s) {
		if (s[0] == '\\' && s[1] >= '0' && s[1] <= '3' && s[2] >= '0' && s[2] <= '7' && s[3] >= '0' &&
		    s[3] <= '7') {
			*d++ = (s[1] - '0') * 64 + (s[2] - '0') * 8 + (s[3] - '0');
			s += 4;
		} else
			*d++ = *s++;
	}
	*d = '\0';
}

static void free_live(struct live_mnt *live, int n)
{
	int i;

	for (i = 0; i < n; i++) {
		xfree(live[i].root);
		xfree(live[i].mp);
	}
	xfree(live);
}

static int parse_live(struct live_mnt **ret)
{
	struct live_mnt *live = NULL;
	char *line = NULL;
	size_t size = 0;
	int n = 0, i, j;
	FILE *f;

	f = fopen_proc(PROC_SELF, "mountinfo");
	if (!f)
		return -1;

	while (getline(&line, &size, f) > 0) {
		char root[PATH_MAX], mp[PATH_MAX];
		struct live_mnt *l;

		if (xrealloc_safe(&live, (n + 1) * sizeof(*live)))
			goto err;
		l = &live[n];
		memset(l, 0, sizeof(*l));
		if (sscanf(line, "%d %d %*u:%*u %4095s %4095s", &l->id, &l->parent_id, root, mp) != 4) {
			pr_err("Can't parse mountinfo: %s\n", line);
			goto err;
		}
		unescape(root);
		unescape(mp);
		l->root = xstrdup(root);
		l->mp = xstrdup(mp[1] ? mp + 1 : "");
		n++;
		if (!l->root || !l->mp)
			goto err;
	}

	for (i = 0; i < n; i++)
		for (j = 0; j < n; j++)
			if (i != j && live[j].id == live[i].parent_id)
				live[i].parent = &live[j];

	free(line);
	fclose(f);
	*ret = live;
	return n;
err:
	free(line);
	fclose(f);
	free_live(live, n);
	return -1;
}

static bool mnt_is_root_mp(const char *mp)
{
	return !strcmp(mp, "/") || !strcmp(mp, "");
}

/* Match the copied mounts of @d and below with the live ones */
static int match_live_tree(struct mount_info *d, struct live_mnt *live, int n)
{
	struct mount_info *c;
	struct live_mnt *pl = d->parent ? d->parent->copy_live : NULL;
	int i;

	d->copy_live = NULL;
	if (d->copied) {
		const char *mp = d->ns_mountpoint;

		while (*mp == '/')
			mp++;
		for (i = 0; i < n; i++) {
			struct live_mnt *l = &live[i];

			if (l->used || strcmp(l->mp, mp) || strcmp(l->root, d->root))
				continue;
			if (d->parent ? l->parent != pl : (l->parent && !mnt_is_root_mp(d->ns_mountpoint)))
				continue;
			break;
		}
		if (i == n) {
			pr_err("The copied mount %d @ %s of mount namespace %u is not in its base\n", d->mnt_id,
			       d->ns_mountpoint, d->nsid->id);
			return -1;
		}
		live[i].used = true;
		d->copy_live = &live[i];
	}

	list_for_each_entry(c, &d->children, siblings)
		if (match_live_tree(c, live, n))
			return -1;

	return 0;
}

/*
 * Step 1: in the copy of the base, keep only the mounts that @ns has. The
 * outermost mount that is not kept is removed with what is below it, an
 * overmount at the same place first.
 */
static int strip_copy(struct ns_id *ns)
{
	struct live_mnt *live;
	int n, i, removed;

	if (chdir("/"))
		return -1;

	do {
		n = parse_live(&live);
		if (n < 0)
			return -1;
		if (match_live_tree(ns->mnt.mntinfo_tree, live, n)) {
			free_live(live, n);
			return -1;
		}

		removed = 0;
		for (i = 0; i < n; i++) {
			struct live_mnt *l = &live[i];
			char path[PATH_MAX];

			if (l->used || !l->parent || !l->parent->used)
				continue;
			snprintf(path, sizeof(path), "./%s", l->mp);
			pr_info("Removing %s from the copy of the base of mount namespace %u\n", path, ns->id);
			if (umount2(path, MNT_DETACH)) {
				pr_perror("Can't remove %s from the copy", path);
				free_live(live, n);
				return -1;
			}
			removed++;
			break;
		}
		free_live(live, n);
	} while (removed);

	return 0;
}

static int open_mnt_path(struct mount_info *d)
{
	char path[PATH_MAX];

	snprintf(path, sizeof(path), ".%s", d->ns_mountpoint);
	d->rst_fd = open(path, O_PATH | O_NOFOLLOW);
	if (d->rst_fd < 0) {
		pr_perror("Can't open %s", path);
		return -1;
	}

	return 0;
}

struct fsmount_arg {
	struct mount_info *mi;
	struct ns_id *userns;
	int mfd;
};

static int fsmount_child(void *_arg)
{
	struct fsmount_arg *arg = _arg;
	int fd;

	if (arg->userns) {
		fd = fdstore_get(arg->userns->user.nsfd_id);
		if (fd < 0)
			return 1;
		if (setns(fd, CLONE_NEWUSER)) {
			pr_perror("Can't enter user namespace %u", arg->userns->id);
			close(fd);
			return 1;
		}
		close(fd);
	}

	arg->mfd = mnt_fsmount(arg->mi, arg->mi->fstype->name, arg->mi->sb_flags, arg->mi->flags, arg->userns);
	return arg->mfd < 0;
}

/* A new tmpfs or proc for the own mount @d, in its owner (see tmpfs_sb_owner()) */
static int new_own_mount(struct mount_info *d)
{
	struct fsmount_arg arg = { .mi = d, .mfd = -1 };

	if (d->sb_userns_id) {
		arg.userns = lookup_ns_by_id(d->sb_userns_id, &user_ns_desc);
		if (!arg.userns || !arg.userns->user.parent) {
			pr_err("No nested user namespace %u for mount %d\n", d->sb_userns_id, d->mnt_id);
			return -1;
		}
	}

	/* The caller is in the mount namespace, owned by the user namespace */
	if (call_in_child_process(fsmount_child, &arg) || arg.mfd < 0) {
		pr_err("Can't create mount %d\n", d->mnt_id);
		close_safe(&arg.mfd);
		return -1;
	}

	return arg.mfd;
}

static int restore_own_tmpfs(struct mount_info *d);

static int mount_own(struct mount_info *d)
{
	char path[PATH_MAX];
	struct mount_info *src;
	int tree, ret;
	bool bind;

	snprintf(path, sizeof(path), ".%s", d->ns_mountpoint);

	src = find_bind_source(d, true);
	bind = src != NULL;
	if (bind) {
		const char *rel = d->root + strlen(src->root);

		while (*rel == '/')
			rel++;
		tree = sys_open_tree(src->rst_fd, rel, OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_EMPTY_PATH);
		if (tree < 0) {
			pr_perror("Can't clone %s of mount %d for mount %d", d->root, src->mnt_id, d->mnt_id);
			return -1;
		}
	} else {
		tree = new_own_mount(d);
		if (tree < 0)
			return -1;
	}

	ret = sys_move_mount(tree, "", AT_FDCWD, path, MOVE_MOUNT_F_EMPTY_PATH);
	close(tree);
	if (ret) {
		pr_perror("Can't mount %d on %s", d->mnt_id, path);
		return -1;
	}

	if (bind && mount(NULL, path, NULL, MS_REMOUNT | MS_BIND | (d->flags & MS_MNT_KNOWN_FLAGS), NULL)) {
		pr_perror("Can't set the flags of mount %d", d->mnt_id);
		return -1;
	}

	if (open_mnt_path(d))
		return -1;

	if (!bind && d->fstype->code == FSTYPE__TMPFS && restore_own_tmpfs(d))
		return -1;

	pr_info("Mounted own %s mount %d on %s%s\n", d->fstype->name, d->mnt_id, d->ns_mountpoint,
		bind ? " (bind)" : "");
	return 0;
}

/* The mount namespace of criu, where tar is */
static int criu_mntns_id = -1;

/* Called by criu when it reads the images */
int rst_pin_criu_mnt_ns(void)
{
	int fd;

	if (criu_mntns_id >= 0)
		return 0;

	fd = open_proc(PROC_SELF, "ns/mnt");
	if (fd < 0)
		return -1;
	criu_mntns_id = fdstore_add(fd);
	close(fd);

	return criu_mntns_id < 0 ? -1 : 0;
}

/*
 * The content of a new own tmpfs: tar runs in the mount namespace of criu,
 * as the caller may be in one without it, in the tmpfs, as root of the
 * owner of the tmpfs if it is a nested user namespace (see tmpfs_dump()).
 */
static int restore_own_tmpfs(struct mount_info *d)
{
	struct ns_id *userns = NULL;
	sigset_t blockmask, oldmask;
	int status, ret = -1;
	struct cr_img *img;
	pid_t pid;

	img = open_image(CR_FD_TMPFS_DEV, O_RSTR, d->s_dev);
	if (img && empty_image(img)) {
		close_image(img);
		img = open_image(CR_FD_TMPFS_IMG, O_RSTR, d->mnt_id);
	}
	if (!img)
		return -1;
	if (empty_image(img)) {
		pr_err("No content for tmpfs %d\n", d->mnt_id);
		close_image(img);
		return -1;
	}

	if (d->sb_userns_id) {
		userns = lookup_ns_by_id(d->sb_userns_id, &user_ns_desc);
		if (!userns || !userns->user.parent) {
			pr_err("No nested user namespace %u for tmpfs %d\n", d->sb_userns_id, d->mnt_id);
			close_image(img);
			return -1;
		}
	}

	sigemptyset(&blockmask);
	sigaddset(&blockmask, SIGCHLD);
	sigprocmask(SIG_BLOCK, &blockmask, &oldmask);

	pid = fork();
	if (pid < 0) {
		pr_perror("Can't fork");
		goto out;
	}
	if (pid == 0) {
		int fd, log = log_get_fd();

		sigprocmask(SIG_SETMASK, &oldmask, NULL);
		fd = fdstore_get(criu_mntns_id);
		if (fd < 0 || setns(fd, CLONE_NEWNS) || fchdir(d->rst_fd)) {
			pr_perror("Can't go to tmpfs %d", d->mnt_id);
			_exit(1);
		}
		if (userns) {
			fd = fdstore_get(userns->user.nsfd_id);
			if (fd < 0 || setns(fd, CLONE_NEWUSER) || setgid(0) || setuid(0)) {
				pr_perror("Can't become root of user namespace %u", userns->id);
				_exit(1);
			}
		}
		if (dup2(img_raw_fd(img), STDIN_FILENO) < 0 || dup2(log, STDOUT_FILENO) < 0 ||
		    dup2(log, STDERR_FILENO) < 0)
			_exit(1);
		execlp("tar", "tar", "--extract", "--gzip", "--no-unquote", "--no-wildcards",
		       "--preserve-permissions", "--directory", ".", NULL);
		_exit(1);
	}

	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status))
		pr_err("Can't restore the content of tmpfs %d: %d\n", d->mnt_id, status);
	else
		ret = 0;
out:
	sigprocmask(SIG_SETMASK, &oldmask, NULL);
	close_image(img);
	return ret;
}

/* Step 3: the own mounts, parents and bind sources first */
static int mount_own_mounts(struct ns_id *ns)
{
	struct mount_info *d;
	bool progress = true, left = true;

	for (d = mnt_list(); d != NULL; d = d->next)
		if (d->nsid == ns && d->copied && open_mnt_path(d))
			return -1;

	while (left && progress) {
		left = progress = false;
		for (d = mnt_list(); d != NULL; d = d->next) {
			struct mount_info *src;

			if (d->nsid != ns || d->rst_fd >= 0)
				continue;
			src = find_bind_source(d, false);
			if (d->parent->rst_fd < 0 || (src && src->rst_fd < 0)) {
				left = true;
				continue;
			}
			if (mount_own(d))
				return -1;
			progress = true;
		}
	}

	if (left) {
		pr_err("Can't restore the own mounts of mount namespace %u in order\n", ns->id);
		return -1;
	}

	return 0;
}

/* Step 3: the propagation of every mount as dumped */
static int set_propagation(struct ns_id *ns, struct ns_id *base)
{
	/* The copy made the shared mounts slaves */
	bool slave_copies = ns->user_ns != base->user_ns;
	struct mount_info *d, *p;

	for (d = mnt_list(); d != NULL; d = d->next) {
		char path[PATH_MAX];

		if (d->nsid != ns)
			continue;
		snprintf(path, sizeof(path), ".%s", d->ns_mountpoint);

		if (d->flags & MS_UNBINDABLE) {
			if (mount(NULL, path, NULL, MS_UNBINDABLE, NULL))
				goto err;
			continue;
		}

		if (!d->shared_id && !d->master_id) {
			if (mount(NULL, path, NULL, MS_PRIVATE, NULL))
				goto err;
			continue;
		}

		if (!d->shared_id) {
			/* A slave of a group of another namespace stays as the copy made it */
			if (d->copied)
				continue;
			pr_err("Can't make the own mount %d of mount namespace %u a slave\n", d->mnt_id, ns->id);
			return -1;
		}

		/*
		 * A peer of a mount of the namespace restored before: the kernel
		 * sets the group (and the master) of private mounts only.
		 */
		for (p = mnt_list(); p != d; p = p->next)
			if (p->nsid == ns && p->shared_id == d->shared_id)
				break;
		if (p != d) {
			if (mount(NULL, path, NULL, MS_PRIVATE, NULL) ||
			    sys_move_mount(p->rst_fd, "", d->rst_fd, "",
					   MOVE_MOUNT_SET_GROUP | MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH))
				goto err;
			continue;
		}

		/*
		 * The first one of its group: a copy that is shared keeps its
		 * group, a slave one keeps its master and gets a group, an own
		 * one gets a new group. A copy into another user namespace is a
		 * slave: with no master in the images, the namespace dropped it.
		 */
		if (d->copied && !d->master_id && slave_copies && mount(NULL, path, NULL, MS_PRIVATE, NULL))
			goto err;
		if (mount(NULL, path, NULL, MS_SHARED, NULL))
			goto err;
	}

	return 0;
err:
	pr_perror("Can't set the propagation of mount %d (%s)", d->mnt_id, d->ns_mountpoint);
	return -1;
}

static int build_copied_mnt_ns(struct ns_id *ns);

static int get_base_fd(struct ns_id *ns, struct ns_id **base)
{
	unsigned int id = ns->mnt.base_id;

	if (id == 0) {
		*base = lookup_ns_by_id(root_item->ids->mnt_ns_id, &mnt_ns_desc);
	} else {
		/* A copied one, or one of mount-v2 */
		*base = lookup_ns_by_id(id, &mnt_ns_desc);
		if (*base && (*base)->mnt.copy && build_copied_mnt_ns(*base))
			return -1;
	}
	if (!*base) {
		pr_err("No base mount namespace %u for %u\n", id, ns->id);
		return -1;
	}

	return fdstore_get((*base)->mnt.nsfd_id);
}

static int build_copied_mnt_ns(struct ns_id *ns)
{
	struct ns_id *base;
	int orig, bfd, ifd = -1, nfd = -1, rfd, ret = -1;
	struct mount_info *d;

	if (futex_get(&ns->mnt.built))
		return 0;

	pr_info("Building the copied mount namespace %u\n", ns->id);

	orig = open_proc(PROC_SELF, "ns/mnt");
	if (orig < 0)
		return -1;

	bfd = get_base_fd(ns, &base);
	if (bfd < 0)
		goto out;

	/* 1. A copy of the base in its owner, with only the mounts of the namespace */
	ifd = copy_mnt_ns(bfd, base->user_ns);
	close(bfd);
	if (ifd < 0)
		goto out;
	if (setns(ifd, CLONE_NEWNS)) {
		pr_perror("Can't enter the copy of mount namespace %u", base->id);
		goto out;
	}
	if (strip_copy(ns))
		goto out;

	/* 2. A copy of that in the owner of the namespace */
	nfd = copy_mnt_ns(ifd, ns->user_ns);
	if (nfd < 0)
		goto out;
	if (setns(nfd, CLONE_NEWNS)) {
		pr_perror("Can't enter mount namespace %u", ns->id);
		goto out;
	}
	if (chdir("/"))
		goto out;

	/* 3. The own mounts and the propagation */
	for (d = mnt_list(); d != NULL; d = d->next)
		if (d->nsid == ns)
			d->rst_fd = -1;
	if (mount_own_mounts(ns) || set_propagation(ns, base))
		goto out;

	rfd = open_proc(PROC_SELF, "root");
	if (rfd < 0)
		goto out;
	ns->mnt.root_fd_id = fdstore_add(rfd);
	close(rfd);
	ns->mnt.nsfd_id = fdstore_add(nfd);
	if (ns->mnt.nsfd_id < 0 || ns->mnt.root_fd_id < 0)
		goto out;

	futex_set(&ns->mnt.built, 1);
	pr_info("Built the copied mount namespace %u from %u\n", ns->id, base->id);
	ret = 0;
out:
	for (d = mnt_list(); d != NULL; d = d->next)
		if (d->nsid == ns)
			close_safe(&d->rst_fd);
	close_safe(&ifd);
	close_safe(&nfd);
	if (setns(orig, CLONE_NEWNS)) {
		pr_perror("Can't go back to the mount namespace");
		ret = -1;
	}
	close(orig);
	return ret;
}

/*
 * Make sure the copied mount namespace @ns exists. Helpers are forked in
 * the pid namespace of the caller, under the last_pid lock.
 */
int rst_get_copied_mnt_ns(struct ns_id *ns)
{
	int ret;

	if (!copy_mode || opts.mode != CR_RESTORE || !ns->mnt.copy || futex_get(&ns->mnt.built))
		return 0;

	lock_last_pid();
	ret = build_copied_mnt_ns(ns);
	unlock_last_pid();

	return ret;
}

/* Called by the root task, in the mount namespace of criu */
int prepare_copied_mnt_ns(void)
{
	struct ns_id *root;
	int fd;

	if (!copy_mode || (root_ns_mask & CLONE_NEWNS))
		return 0;

	/* The base of copied ones, and tasks come back to it */
	root = lookup_ns_by_id(root_item->ids->mnt_ns_id, &mnt_ns_desc);
	if (!root) {
		pr_err("No mount namespace for the root task\n");
		return -1;
	}
	fd = open_proc(PROC_SELF, "ns/mnt");
	if (fd < 0)
		return -1;
	root->mnt.nsfd_id = fdstore_add(fd);
	close(fd);
	fd = open_proc(PROC_SELF, "root");
	if (fd < 0)
		return -1;
	root->mnt.root_fd_id = fdstore_add(fd);
	close(fd);
	if (root->mnt.nsfd_id < 0 || root->mnt.root_fd_id < 0)
		return -1;

	return 0;
}

/* A task enters its mount namespace */
int restore_task_copied_mnt_ns(struct pstree_item *item)
{
	struct ns_id *ns;
	int fd, ret;

	if (!copy_mode || (root_ns_mask & CLONE_NEWNS) || !item->ids || !item->ids->has_mnt_ns_id)
		return 0;

	ns = lookup_ns_by_id(item->ids->mnt_ns_id, &mnt_ns_desc);
	if (!ns) {
		pr_err("No mount namespace %u\n", item->ids->mnt_ns_id);
		return -1;
	}
	if (rst_get_copied_mnt_ns(ns))
		return -1;

	fd = fdstore_get(ns->mnt.nsfd_id);
	if (fd < 0)
		return -1;
	ret = setns(fd, CLONE_NEWNS);
	if (ret)
		pr_perror("Can't enter mount namespace %u", ns->id);
	close(fd);

	return ret;
}
