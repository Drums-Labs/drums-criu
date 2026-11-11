#include <unistd.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <grp.h>
#include <sys/un.h>
#include <stdarg.h>
#include <signal.h>
#include <sched.h>
#include <sys/capability.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <limits.h>
#include <ctype.h>
#include <stdint.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/fsuid.h>
#include <stdio.h>
#include <dirent.h>
#include <linux/securebits.h>

#include "page.h"
#include "rst-malloc.h"
#include "cr_options.h"
#include "imgset.h"
#include "uts_ns.h"
#include "ipc_ns.h"
#include "timens.h"
#include "mount.h"
#include "pstree.h"
#include "namespaces.h"
#include "net.h"
#include "cgroup.h"
#include "fdstore.h"
#include "kerndat.h"
#include "util-caps.h"
#include "filesystems.h"

#include "protobuf.h"
#include "util.h"
#include "rst_info.h"
#include "clone-noasan.h"
#include "common/scm.h"
#include "images/ns.pb-c.h"
#include "images/userns.pb-c.h"
#include "images/creds.pb-c.h"
#include "images/pidns.pb-c.h"

static struct ns_desc *ns_desc_array[] = {
	&net_ns_desc,  &uts_ns_desc, &ipc_ns_desc,  &pid_ns_desc,
	&user_ns_desc, &mnt_ns_desc, &time_ns_desc, &cgroup_ns_desc,
};

static unsigned int join_ns_flags;

static int collect_pid_namespaces(bool);

int check_namespace_opts(void)
{
	errno = EINVAL;
	if (join_ns_flags & opts.empty_ns) {
		pr_err("Conflicting flags: --join-ns and --empty-ns\n");
		return -1;
	}
	if (join_ns_flags & CLONE_NEWUSER)
		pr_warn("join-ns with user-namespace is not fully tested and dangerous\n");

	errno = 0;
	return 0;
}

static int check_int_str(char *str)
{
	char *endptr;
	long val;

	if (str == NULL)
		return 0;

	if (*str == '\0') {
		str = NULL;
		return 0;
	}

	errno = EINVAL;
	val = strtol(str, &endptr, 10);
	if ((errno == ERANGE) || (endptr == str) || (*endptr != '\0') || (val < 0) || (val > 65535)) {
		str = NULL;
		return -1;
	}

	errno = 0;
	return 0;
}

static int check_ns_file(char *ns_file)
{
	int pid, ret, proc_dir;

	if (!check_int_str(ns_file)) {
		pid = atoi(ns_file);
		if (pid <= 0) {
			pr_err("Invalid join_ns pid %s\n", ns_file);
			return -1;
		}
		proc_dir = open_pid_proc(pid);
		if (proc_dir < 0) {
			pr_err("Invalid join_ns pid: /proc/%s not found\n", ns_file);
			return -1;
		}
		return 0;
	}

	ret = access(ns_file, 0);
	if (ret < 0) {
		pr_perror("Can't access join-ns file %s", ns_file);
		return -1;
	}
	return 0;
}

static int set_user_extra_opts(struct join_ns *jn, char *extra_opts)
{
	char *uid, *gid, *aux;

	if (extra_opts == NULL) {
		jn->extra_opts.user_extra.uid = NULL;
		jn->extra_opts.user_extra.gid = NULL;
		return 0;
	}

	uid = extra_opts;
	aux = strchr(extra_opts, ',');
	if (aux == NULL) {
		gid = NULL;
	} else {
		*aux = '\0';
		gid = aux + 1;
	}

	if (check_int_str(uid) || check_int_str(gid))
		return -1;

	jn->extra_opts.user_extra.uid = uid;
	jn->extra_opts.user_extra.gid = gid;

	return 0;
}

int join_ns_add(const char *type, char *ns_file, char *extra_opts)
{
	struct join_ns *jn;

	if (check_ns_file(ns_file))
		return -1;

	jn = xmalloc(sizeof(*jn));
	if (!jn)
		return -1;

	jn->ns_file = xstrdup(ns_file);
	if (!jn->ns_file) {
		xfree(jn);
		return -1;
	}

	if (!strncmp(type, "net", 4)) {
		jn->nd = &net_ns_desc;
		join_ns_flags |= CLONE_NEWNET;
	} else if (!strncmp(type, "uts", 4)) {
		jn->nd = &uts_ns_desc;
		join_ns_flags |= CLONE_NEWUTS;
	} else if (!strncmp(type, "time", 5)) {
		jn->nd = &time_ns_desc;
		join_ns_flags |= CLONE_NEWTIME;
	} else if (!strncmp(type, "ipc", 4)) {
		jn->nd = &ipc_ns_desc;
		join_ns_flags |= CLONE_NEWIPC;
	} else if (!strncmp(type, "pid", 4)) {
		pr_err("join-ns pid namespace not supported\n");
		goto err;
	} else if (!strncmp(type, "user", 5)) {
		jn->nd = &user_ns_desc;
		if (set_user_extra_opts(jn, extra_opts)) {
			pr_err("invalid user namespace extra_opts %s\n", extra_opts);
			goto err;
		}
		join_ns_flags |= CLONE_NEWUSER;
	} else if (!strncmp(type, "mnt", 4)) {
		jn->nd = &mnt_ns_desc;
		join_ns_flags |= CLONE_NEWNS;
	} else {
		pr_err("invalid namespace type %s\n", type);
		goto err;
	}

	list_add_tail(&jn->list, &opts.join_ns);
	pr_info("Added %s:%s join namespace\n", type, ns_file);
	return 0;
err:
	xfree(jn->ns_file);
	xfree(jn);
	return -1;
}

static unsigned int parse_ns_link(char *link, size_t len, struct ns_desc *d)
{
	unsigned long kid = 0;
	char *end;

	if (len >= d->len + 2) {
		if (link[d->len] == ':' && !memcmp(link, d->str, d->len)) {
			kid = strtoul(&link[d->len + 2], &end, 10);
			if (end && *end == ']')
				BUG_ON(kid > UINT_MAX);
			else
				kid = 0;
		}
	}

	return (unsigned int)kid;
}

bool check_ns_proc(struct fd_link *link)
{
	unsigned int i, kid;

	for (i = 0; i < ARRAY_SIZE(ns_desc_array); i++) {
		kid = parse_ns_link(link->name + 1, link->len - 1, ns_desc_array[i]);
		if (!kid)
			continue;

		link->ns_d = ns_desc_array[i];
		link->ns_kid = kid;
		return true;
	}

	return false;
}

int switch_ns(int pid, struct ns_desc *nd, int *rst)
{
	int nsfd;
	int ret;

	nsfd = open_proc(pid, "ns/%s", nd->str);
	if (nsfd < 0)
		return -1;

	ret = switch_ns_by_fd(nsfd, nd, rst);

	close(nsfd);

	return ret;
}

int switch_ns_by_fd(int nsfd, struct ns_desc *nd, int *rst)
{
	int ret = -1, old_ns = -1;

	if (rst) {
		old_ns = open_proc(PROC_SELF, "ns/%s", nd->str);
		if (old_ns < 0)
			goto err_ns;
	}

	ret = setns(nsfd, nd->cflag);
	if (ret < 0) {
		pr_perror("Can't setns %d/%s", nsfd, nd->str);
		goto err_set;
	}

	if (rst)
		*rst = old_ns;
	return 0;

err_set:
	close_safe(&old_ns);
err_ns:
	return -1;
}

int restore_ns(int rst, struct ns_desc *nd)
{
	int ret;

	ret = setns(rst, nd->cflag);
	if (ret < 0)
		pr_perror("Can't restore ns back");

	close(rst);

	return ret;
}

int switch_mnt_ns(int pid, int *rst, int *cwd_fd)
{
	int fd;

	if (!cwd_fd)
		return switch_ns(pid, &mnt_ns_desc, rst);

	fd = open(".", O_PATH);
	if (fd < 0) {
		pr_perror("unable to open current directory");
		return -1;
	}

	if (switch_ns(pid, &mnt_ns_desc, rst)) {
		close(fd);
		return -1;
	}

	*cwd_fd = fd;
	return 0;
}

int restore_mnt_ns(int rst, int *cwd_fd)
{
	int exit_code = -1;

	if (restore_ns(rst, &mnt_ns_desc))
		goto err_restore;

	if (cwd_fd && fchdir(*cwd_fd)) {
		pr_perror("Unable to restore current directory");
		goto err_restore;
	}

	exit_code = 0;
err_restore:
	if (cwd_fd)
		close_safe(cwd_fd);

	return exit_code;
}

struct ns_id *ns_ids = NULL;
static unsigned int ns_next_id = 1;
unsigned long root_ns_mask = 0;

static void nsid_add(struct ns_id *ns, struct ns_desc *nd, unsigned int id, pid_t pid)
{
	ns->nd = nd;
	ns->id = id;
	ns->ns_pid = pid;
	ns->next = ns_ids;
	ns_ids = ns;

	pr_info("Add %s ns %d pid %d\n", nd->str, ns->id, ns->ns_pid);
}

static struct ns_id *rst_new_ns_id(unsigned int id, pid_t pid, struct ns_desc *nd, enum ns_type type)
{
	struct ns_id *nsid;

	nsid = shmalloc(sizeof(*nsid));
	if (nsid) {
		nsid->type = type;
		nsid_add(nsid, nd, id, pid);
		nsid->ns_populated = false;
		nsid->user_ns = NULL;

		if (nd == &user_ns_desc)
			memset(&nsid->user, 0, sizeof(nsid->user));

		if (nd == &net_ns_desc) {
			INIT_LIST_HEAD(&nsid->net.ids);
			INIT_LIST_HEAD(&nsid->net.links);
			nsid->net.netns = NULL;
		}

		if (nd == &pid_ns_desc) {
			memset(&nsid->pid, 0, sizeof(nsid->pid));
			futex_init(&nsid->pid.created);
		}
	}

	return nsid;
}

int rst_add_ns_id(unsigned int id, struct pstree_item *i, struct ns_desc *nd)
{
	pid_t pid = vpid(i);
	struct ns_id *nsid;

	nsid = lookup_ns_by_id(id, nd);
	if (nsid) {
		if (pid_rst_prio(pid, nsid->ns_pid))
			nsid->ns_pid = pid;
		return 0;
	}

	nsid = rst_new_ns_id(id, pid, nd, i == root_item ? NS_ROOT : NS_OTHER);
	if (nsid == NULL)
		return -1;

	return 0;
}

/*
 * The pid namespace in which @i creates its children. It is nested in the
 * one of @i, and it may have no tasks in the images.
 */
int rst_add_pid_for_children_ns_id(unsigned int id, struct pstree_item *i)
{
	if (lookup_ns_by_id(id, &pid_ns_desc))
		return 0;

	return rst_new_ns_id(id, vpid(i), &pid_ns_desc, NS_OTHER) ? 0 : -1;
}

struct ns_id *lookup_ns_by_kid(unsigned int kid, struct ns_desc *nd)
{
	struct ns_id *nsid;

	for (nsid = ns_ids; nsid != NULL; nsid = nsid->next)
		if (nsid->kid == kid && nsid->nd->cflag == nd->cflag)
			return nsid;

	return NULL;
}

struct ns_id *lookup_ns_by_id(unsigned int id, struct ns_desc *nd)
{
	struct ns_id *nsid;

	for (nsid = ns_ids; nsid != NULL; nsid = nsid->next)
		if (nsid->id == id && nsid->nd == nd)
			return nsid;

	return NULL;
}

/*
 * For all namespaces we support, there are two supported
 * tasks-to-namespaces layout.
 *
 * If root task lives in the same namespace as criu does
 * all other tasks should live in it too and we do NOT dump
 * this namespace. On restore tasks inherit the respective
 * namespace from criu.
 *
 * If root task lives in its own namespace, then all other
 * tasks may live in it. Sometimes (CLONE_SUBNS) there can
 * be more than one namespace of that type. For this case
 * we dump all namespace's info and recreate them on restore.
 */

int walk_namespaces(struct ns_desc *nd, int (*cb)(struct ns_id *, void *), void *oarg)
{
	int ret = 0;
	struct ns_id *ns;

	for (ns = ns_ids; ns != NULL; ns = ns->next) {
		if (ns->nd != nd)
			continue;

		if (ns->type == NS_CRIU) {
			if (root_ns_mask & nd->cflag)
				continue;

			ret = cb(ns, oarg);
			break;
		}

		ret = cb(ns, oarg);
		if (ret)
			break;
	}

	return ret;
}

static unsigned int generate_ns_id(int pid, unsigned int kid, struct ns_desc *nd, struct ns_id **ns_ret)
{
	struct ns_id *nsid;
	enum ns_type type;

	nsid = lookup_ns_by_kid(kid, nd);
	if (nsid)
		goto found;

	if (pid != getpid()) {
		type = NS_OTHER;
		if (pid == root_item->pid->real) {
			BUG_ON(root_ns_mask & nd->cflag);
			pr_info("Will take %s namespace in the image\n", nd->str);
			root_ns_mask |= nd->cflag;
			type = NS_ROOT;
		} else if ((nd->cflag & ~CLONE_SUBNS) &&
			   !(opts.nested_pidns && (nd == &pid_ns_desc || nd == &user_ns_desc || nd == &uts_ns_desc ||
						   nd == &ipc_ns_desc))) {
			pr_err("Can't dump nested %s namespace for %d\n", nd->str, pid);
			return 0;
		}
	} else
		type = NS_CRIU;

	nsid = xzalloc(sizeof(*nsid));
	if (!nsid)
		return 0;

	nsid->type = type;
	nsid->kid = kid;
	nsid->ns_populated = true;
	nsid_add(nsid, nd, ns_next_id++, pid);

	if (nd == &net_ns_desc) {
		INIT_LIST_HEAD(&nsid->net.ids);
		INIT_LIST_HEAD(&nsid->net.links);
	}

found:
	if (ns_ret)
		*ns_ret = nsid;
	return nsid->id;
}

static unsigned int __get_ns_id(int pid, struct ns_desc *nd, protobuf_c_boolean *supported, struct ns_id **ns)
{
	int proc_dir;
	unsigned int kid;
	char ns_path[32];
	struct stat st;

	proc_dir = open_pid_proc(pid);
	if (proc_dir < 0)
		return 0;

	snprintf(ns_path, sizeof(ns_path), "ns/%s", nd->str);

	if (fstatat(proc_dir, ns_path, &st, 0)) {
		if (errno == ENOENT) {
			/* The namespace is unsupported */
			kid = 0;
			goto out;
		}
		pr_perror("Unable to stat %s", ns_path);
		return 0;
	}
	kid = st.st_ino;
	BUG_ON(!kid);

out:
	if (supported)
		*supported = kid != 0;
	return generate_ns_id(pid, kid, nd, ns);
}

static unsigned int get_ns_id(int pid, struct ns_desc *nd, protobuf_c_boolean *supported)
{
	return __get_ns_id(pid, nd, supported, NULL);
}

int dump_one_ns_file(int lfd, u32 id, const struct fd_parms *p)
{
	struct cr_img *img;
	FileEntry fe = FILE_ENTRY__INIT;
	NsFileEntry nfe = NS_FILE_ENTRY__INIT;
	struct fd_link *link = p->link;
	struct ns_id *nsid;

	nsid = lookup_ns_by_kid(link->ns_kid, link->ns_d);
	if (!nsid) {
		pr_err("No NS ID with kid %u\n", link->ns_kid);
		return -1;
	}

	nfe.id = id;
	nfe.ns_id = nsid->id;
	nfe.ns_cflag = link->ns_d->cflag;
	nfe.flags = p->flags;

	fe.type = FD_TYPES__NS;
	fe.id = nfe.id;
	fe.nsf = &nfe;

	img = img_from_set(glob_imgset, CR_FD_FILES);
	return pb_write_one(img, &fe, PB_FILE);
}

const struct fdtype_ops nsfile_dump_ops = {
	.type = FD_TYPES__NS,
	.dump = dump_one_ns_file,
};

struct ns_file_info {
	struct file_desc d;
	NsFileEntry *nfe;
};

static int open_ns_fd(struct file_desc *d, int *new_fd)
{
	struct ns_file_info *nfi = container_of(d, struct ns_file_info, d);
	struct pstree_item *item, *t;
	struct ns_desc *nd = NULL;
	struct ns_id *ns;
	int nsfd_id, fd;
	char path[64];

	for (ns = ns_ids; ns != NULL; ns = ns->next) {
		if (ns->id != nfi->nfe->ns_id)
			continue;
		/* Check for CLONE_XXX as we use fdstore only if flag is set */
		if (ns->nd == &net_ns_desc && (root_ns_mask & CLONE_NEWNET))
			nsfd_id = ns->net.nsfd_id;
		else
			break;
		fd = fdstore_get(nsfd_id);
		if (fd < 0) {
			return -1;
		}
		goto out;
	}

	/*
	 * Find out who can open us.
	 *
	 * FIXME I need a hash or RBtree here.
	 */
	for_each_pstree_item(t) {
		TaskKobjIdsEntry *ids = t->ids;

		if (ids->pid_ns_id == nfi->nfe->ns_id) {
			item = t;
			nd = &pid_ns_desc;
			break;
		} else if (ids->net_ns_id == nfi->nfe->ns_id) {
			item = t;
			nd = &net_ns_desc;
			break;
		} else if (ids->user_ns_id == nfi->nfe->ns_id) {
			item = t;
			nd = &user_ns_desc;
			break;
		} else if (ids->ipc_ns_id == nfi->nfe->ns_id) {
			item = t;
			nd = &ipc_ns_desc;
			break;
		} else if (ids->uts_ns_id == nfi->nfe->ns_id) {
			item = t;
			nd = &uts_ns_desc;
			break;
		} else if (ids->mnt_ns_id == nfi->nfe->ns_id) {
			item = t;
			nd = &mnt_ns_desc;
			break;
		} else if (ids->cgroup_ns_id == nfi->nfe->ns_id) {
			item = t;
			nd = &cgroup_ns_desc;
			break;
		} else if (ids->time_ns_id == nfi->nfe->ns_id) {
			item = t;
			nd = &time_ns_desc;
			break;
		}
	}

	if (!nd || !item) {
		pr_err("Can't find suitable NS ID for %#x\n", nfi->nfe->ns_id);
		return -1;
	}

	if (nd->cflag != nfi->nfe->ns_cflag) {
		pr_err("Clone flag mismatch for %#x\n", nfi->nfe->ns_id);
		return -1;
	}

	snprintf(path, sizeof(path) - 1, "/proc/%d/ns/%s", vpid(item), nd->str);
	path[sizeof(path) - 1] = '\0';

	fd = open(path, nfi->nfe->flags);
	if (fd < 0) {
		pr_perror("Can't open file %s on restore", path);
		return fd;
	}
out:
	*new_fd = fd;
	return 0;
}

static struct file_desc_ops ns_desc_ops = {
	.type = FD_TYPES__NS,
	.open = open_ns_fd,
};

static int collect_one_nsfile(void *o, ProtobufCMessage *base, struct cr_img *img)
{
	struct ns_file_info *nfi = o;

	nfi->nfe = pb_msg(base, NsFileEntry);
	pr_info("Collected ns file ID %#x NS-ID %#x\n", nfi->nfe->id, nfi->nfe->ns_id);
	return file_desc_add(&nfi->d, nfi->nfe->id, &ns_desc_ops);
}

struct collect_image_info nsfile_cinfo = {
	.fd_type = CR_FD_NS_FILES,
	.pb_type = PB_NS_FILE,
	.priv_size = sizeof(struct ns_file_info),
	.collect = collect_one_nsfile,
};

/*
 * Same as dump_task_ns_ids(), but
 * a) doesn't keep IDs (don't need them)
 * b) generates them for mount and netns only
 *    mnt ones are needed for open_mount() in
 *    inotify pred-dump
 *    net ones are needed for parasite socket
 */

int predump_task_ns_ids(struct pstree_item *item)
{
	int pid = item->pid->real;

	if (!__get_ns_id(pid, &net_ns_desc, NULL, &dmpi(item)->netns))
		return -1;

	if (!get_ns_id(pid, &mnt_ns_desc, NULL))
		return -1;

	return 0;
}

int dump_task_ns_ids(struct pstree_item *item)
{
	int pid = item->pid->real;
	TaskKobjIdsEntry *ids = item->ids;

	ids->has_pid_ns_id = true;
	ids->pid_ns_id = get_ns_id(pid, &pid_ns_desc, NULL);
	if (!ids->pid_ns_id) {
		pr_err("Can't make pidns id\n");
		return -1;
	}

	ids->has_net_ns_id = true;
	ids->net_ns_id = __get_ns_id(pid, &net_ns_desc, NULL, &dmpi(item)->netns);
	if (!ids->net_ns_id) {
		pr_err("Can't make netns id\n");
		return -1;
	}

	ids->has_ipc_ns_id = true;
	ids->ipc_ns_id = get_ns_id(pid, &ipc_ns_desc, NULL);
	if (!ids->ipc_ns_id) {
		pr_err("Can't make ipcns id\n");
		return -1;
	}

	ids->has_uts_ns_id = true;
	ids->uts_ns_id = get_ns_id(pid, &uts_ns_desc, NULL);
	if (!ids->uts_ns_id) {
		pr_err("Can't make utsns id\n");
		return -1;
	}

	ids->time_ns_id = get_ns_id(pid, &time_ns_desc, &ids->has_time_ns_id);
	if (!ids->time_ns_id) {
		pr_err("Can't make timens id\n");
		return -1;
	}
	if (ids->has_time_ns_id) {
		unsigned int id;
		protobuf_c_boolean supported = false;
		id = get_ns_id(pid, &time_for_children_ns_desc, &supported);
		if (!supported || !id) {
			pr_err("Can't make timens id\n");
			return -1;
		}
		if (id != ids->time_ns_id) {
			pr_err("Can't dump nested time namespace for %d\n", pid);
			return -1;
		}
	}

	ids->has_mnt_ns_id = true;
	ids->mnt_ns_id = get_ns_id(pid, &mnt_ns_desc, NULL);
	if (!ids->mnt_ns_id) {
		pr_err("Can't make mntns id\n");
		return -1;
	}

	ids->has_user_ns_id = true;
	ids->user_ns_id = get_ns_id(pid, &user_ns_desc, NULL);
	if (!ids->user_ns_id) {
		pr_err("Can't make userns id\n");
		return -1;
	}

	ids->cgroup_ns_id = get_ns_id(pid, &cgroup_ns_desc, &ids->has_cgroup_ns_id);
	if (!ids->cgroup_ns_id) {
		pr_err("Can't make cgroup id\n");
		return -1;
	}

	return 0;
}

static UsernsEntry userns_entry = USERNS_ENTRY__INIT;
#define INVALID_ID (~0U)

static unsigned int userns_id(unsigned int id, UidGidExtent **map, int n)
{
	int i;

	if (!(root_ns_mask & CLONE_NEWUSER))
		return id;

	for (i = 0; i < n; i++) {
		if (map[i]->lower_first <= id && map[i]->lower_first + map[i]->count > id)
			return map[i]->first + (id - map[i]->lower_first);
	}

	return INVALID_ID;
}

static unsigned int host_id(unsigned int id, UidGidExtent **map, int n)
{
	int i;

	if (!(root_ns_mask & CLONE_NEWUSER))
		return id;

	for (i = 0; i < n; i++) {
		if (map[i]->first <= id && map[i]->first + map[i]->count > id)
			return map[i]->lower_first + (id - map[i]->first);
	}

	return INVALID_ID;
}

static uid_t host_uid(uid_t uid)
{
	UsernsEntry *e = &userns_entry;
	return host_id(uid, e->uid_map, e->n_uid_map);
}

static gid_t host_gid(gid_t gid)
{
	UsernsEntry *e = &userns_entry;
	return host_id(gid, e->gid_map, e->n_gid_map);
}

uid_t userns_uid(uid_t uid)
{
	UsernsEntry *e = &userns_entry;
	return userns_id(uid, e->uid_map, e->n_uid_map);
}

gid_t userns_gid(gid_t gid)
{
	UsernsEntry *e = &userns_entry;
	return userns_id(gid, e->gid_map, e->n_gid_map);
}

static int parse_id_map_file(FILE *f, UidGidExtent ***pb_exts)
{
	UidGidExtent *extents = NULL;
	int len = 0, size = 0, ret, i;

	ret = -1;
	while (1) {
		UidGidExtent *ext;

		if (len == size) {
			UidGidExtent *t;

			size = size * 2 + 1;
			t = xrealloc(extents, size * sizeof(UidGidExtent));
			if (t == NULL)
				break;
			extents = t;
		}

		ext = &extents[len];

		uid_gid_extent__init(ext);
		ret = fscanf(f, "%d %d %d", &ext->first, &ext->lower_first, &ext->count);
		if (ret != 3) {
			if (ferror(f)) {
				pr_perror("Unable to parse extents: %d", ret);
				ret = -1;
			} else
				ret = 0;
			break;
		}
		pr_info("id_map: %d %d %d\n", ext->first, ext->lower_first, ext->count);
		len++;
	}

	if (ret)
		goto err;

	if (len) {
		*pb_exts = xmalloc(sizeof(UidGidExtent *) * len);
		if (*pb_exts == NULL)
			goto err;

		for (i = 0; i < len; i++)
			(*pb_exts)[i] = &extents[i];
	} else {
		xfree(extents);
		*pb_exts = NULL;
	}

	return len;
err:
	xfree(extents);
	return -1;
}

static int parse_id_map(pid_t pid, char *name, UidGidExtent ***pb_exts)
{
	FILE *f;
	int ret;

	f = fopen_proc(pid, "%s", name);
	if (f == NULL)
		return -1;

	ret = parse_id_map_file(f, pb_exts);
	fclose(f);

	return ret;
}

int collect_user_ns(struct ns_id *ns, void *oarg)
{
	/*
	 * User namespace is dumped before files to get uid and gid
	 * mappings, which are used for converting local id-s to
	 * userns id-s (userns_uid(), userns_gid())
	 */
	if (dump_user_ns(root_item->pid->real, root_item->ids->user_ns_id))
		return -1;

	return 0;
}

int collect_user_namespaces(bool for_dump)
{
	if (!for_dump)
		return 0;

	if (!(root_ns_mask & CLONE_NEWUSER))
		return 0;

	return walk_namespaces(&user_ns_desc, collect_user_ns, NULL);
}

static int check_user_ns(int pid)
{
	int status;
	pid_t chld;

	chld = fork();
	if (chld == -1) {
		pr_perror("Unable to fork a process");
		return -1;
	}

	if (chld == 0) {
		struct __user_cap_data_struct data[_LINUX_CAPABILITY_U32S_3];
		struct __user_cap_header_struct hdr;
		uid_t uid;
		gid_t gid;

		uid = host_uid(0);
		gid = host_gid(0);
		if (uid == INVALID_ID || gid == INVALID_ID) {
			pr_err("Unable to convert uid or gid\n");
			exit(1);
		}

		if (prctl(PR_SET_KEEPCAPS, 1)) {
			pr_perror("Unable to set PR_SET_KEEPCAPS");
			exit(1);
		}

		if (setresgid(gid, gid, gid)) {
			pr_perror("Unable to set group ID");
			exit(1);
		}

		if (setgroups(0, NULL) < 0) {
			pr_perror("Unable to drop supplementary groups");
			exit(1);
		}

		if (setresuid(uid, uid, uid)) {
			pr_perror("Unable to set user ID");
			exit(1);
		}

		hdr.version = _LINUX_CAPABILITY_VERSION_3;
		hdr.pid = 0;

		if (capget(&hdr, data) < 0) {
			pr_perror("capget");
			exit(1);
		}
		data[0].effective = data[0].permitted;
		data[1].effective = data[1].permitted;
		if (capset(&hdr, data) < 0) {
			pr_perror("capset");
			exit(1);
		}

		/*
		 * Check that we are able to enter into other namespaces
		 * from the target userns namespace. This signs that these
		 * namespaces were created from the target userns.
		 */

		if (switch_ns(pid, &user_ns_desc, NULL))
			exit(1);

		if ((root_ns_mask & CLONE_NEWNET) && switch_ns(pid, &net_ns_desc, NULL))
			exit(1);
		if ((root_ns_mask & CLONE_NEWUTS) && switch_ns(pid, &uts_ns_desc, NULL))
			exit(1);
		if ((root_ns_mask & CLONE_NEWTIME) && switch_ns(pid, &time_ns_desc, NULL))
			exit(1);
		if ((root_ns_mask & CLONE_NEWIPC) && switch_ns(pid, &ipc_ns_desc, NULL))
			exit(1);
		if ((root_ns_mask & CLONE_NEWNS) && switch_ns(pid, &mnt_ns_desc, NULL))
			exit(1);
		exit(0);
	}

	if (waitpid(chld, &status, 0) != chld) {
		pr_perror("Unable to wait for PID %d", chld);
		return -1;
	}

	if (status) {
		pr_err("One or more namespaces doesn't belong to the target user namespace\n");
		return -1;
	}

	return 0;
}

int dump_user_ns(pid_t pid, int ns_id)
{
	UsernsEntry *e = &userns_entry;
	struct cr_img *img;
	int ret;

	ret = parse_id_map(pid, "uid_map", &e->uid_map);
	if (ret < 0)
		/*
		 * The uid_map, gid_map and binfmt_misc are cleaned up in
		 * free_userns_data later, so we don't need to clean these up in error
		 * cases.
		 */
		return -1;

	e->n_uid_map = ret;

	ret = parse_id_map(pid, "gid_map", &e->gid_map);
	if (ret < 0)
		return -1;
	e->n_gid_map = ret;

	if (check_user_ns(pid))
		return -1;

	ret = binfmt_misc_dump_sandboxed(pid, &e->binfmt_misc);
	if (ret < 0)
		return -1;
	e->n_binfmt_misc = ret;

	img = open_image(CR_FD_USERNS, O_DUMP, ns_id);
	if (!img)
		return -1;
	ret = pb_write_one(img, e, PB_USERNS);
	close_image(img);
	if (ret < 0)
		return -1;

	return 0;
}

static void free_userns_tree(void);

void free_userns_data(void)
{
	free_userns_tree();

	if (userns_entry.n_uid_map > 0) {
		xfree(userns_entry.uid_map[0]);
		xfree(userns_entry.uid_map);
	}
	if (userns_entry.n_gid_map > 0) {
		xfree(userns_entry.gid_map[0]);
		xfree(userns_entry.gid_map);
	}
	if (userns_entry.n_binfmt_misc > 0)
		free_pb_binfmt_misc_entries(userns_entry.binfmt_misc, userns_entry.n_binfmt_misc);
}

static int do_dump_namespaces(struct ns_id *ns)
{
	int ret;

	ret = switch_ns(ns->ns_pid, ns->nd, NULL);
	if (ret)
		return ret;

	switch (ns->nd->cflag) {
	case CLONE_NEWUTS:
		pr_info("Dump UTS namespace %d via %d\n", ns->id, ns->ns_pid);
		ret = dump_uts_ns(ns->id);
		break;
	case CLONE_NEWTIME:
		pr_info("Dump TIME namespace %d via %d\n", ns->id, ns->ns_pid);
		ret = dump_time_ns(ns->id);
		break;
	case CLONE_NEWIPC:
		pr_info("Dump IPC namespace %d via %d\n", ns->id, ns->ns_pid);
		ret = dump_ipc_ns(ns->id);
		break;
	case CLONE_NEWNET:
		pr_info("Dump NET namespace info %d via %d\n", ns->id, ns->ns_pid);
		ret = dump_net_ns(ns);
		break;
	default:
		pr_err("Unknown namespace flag %x\n", ns->nd->cflag);
		break;
	}

	return ret;
}

int dump_namespaces(struct pstree_item *item, unsigned int ns_flags)
{
	struct pid *ns_pid = item->pid;
	struct ns_id *ns;
	int pid, nr = 0;
	int ret = 0;

	/*
	 * The setns syscall is cool, we can switch to the other
	 * namespace and then return back to our initial one, but
	 * for me it's much easier just to fork another task and
	 * let it do the job, all the more so it can be done in
	 * parallel with task dumping routine.
	 *
	 * However, the question how to dump sockets from the target
	 * net namespace with this is still open
	 */

	pr_info("Dumping %d(%d)'s namespaces\n", ns_pid->ns[0].virt, ns_pid->real);

	if ((ns_flags & CLONE_NEWPID) && ns_pid->ns[0].virt != INIT_PID) {
		char *val = NULL;

		ns = lookup_ns_by_id(item->ids->pid_ns_id, &pid_ns_desc);
		if (ns) {
			char id[64];
			snprintf(id, sizeof(id), "pid[%u]", ns->kid);
			val = external_lookup_by_key(id);
			if (IS_ERR_OR_NULL(val))
				val = NULL;
		}

		if (!val) {
			pr_err("Can't dump a pid namespace without the process init\n");
			return -1;
		}
	}

	/* Several ipc namespaces dump shm pages in parallel */
	if (share_page_ids())
		return -1;

	for (ns = ns_ids; ns; ns = ns->next) {
		/* Skip current namespaces, which are in the list too  */
		if (ns->type == NS_CRIU)
			continue;

		switch (ns->nd->cflag) {
		/* No data for pid namespaces to dump */
		case CLONE_NEWPID:
		/* Dumped explicitly with dump_mnt_namespaces() */
		case CLONE_NEWNS:
		/* Userns is dumped before dumping tasks */
		case CLONE_NEWUSER:
		/* handled separately in cgroup dumping code */
		case CLONE_NEWCGROUP:
			continue;
		}

		pid = fork();
		if (pid < 0) {
			pr_perror("Can't fork ns dumper");
			return -1;
		}

		if (pid == 0) {
			ret = do_dump_namespaces(ns);
			exit(ret);
		}

		nr++;
	}

	while (nr > 0) {
		int status;

		ret = waitpid(-1, &status, 0);
		if (ret < 0) {
			pr_perror("Can't wait ns dumper");
			return -1;
		}

		if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
			pr_err("Namespaces dumping finished with error %d\n", status);
			return -1;
		}

		nr--;
	}

	pr_info("Namespaces dump complete\n");
	return 0;
}

static int write_id_map(pid_t pid, UidGidExtent **extents, int n, char *id_map)
{
	char buf[PAGE_SIZE];
	int off = 0, i;
	int fd;

	/*
	 *  We can perform only a single write (that may contain multiple
	 *  newline-delimited records) to a uid_map and a gid_map files.
	 */
	for (i = 0; i < n; i++) {
		int len;

		len = snprintf(buf + off, sizeof(buf) - off, "%u %u %u\n", extents[i]->first, extents[i]->lower_first,
			       extents[i]->count);
		if (len < 0) {
			pr_perror("Unable to form the user/group mappings buffer");
			return -1;
		} else if (len >= sizeof(buf) - off) {
			pr_err("The user/group mappings buffer truncated\n");
			return -1;
		}
		off += len;
	}

	fd = open_proc_rw(pid, "%s", id_map);
	if (fd < 0)
		return -1;
	if (write(fd, buf, off) != off) {
		pr_perror("Unable to write into %s", id_map);
		close(fd);
		return -1;
	}
	close(fd);

	return 0;
}

static int usernsd_pid;

static void unsc_msg_init_flags(struct unsc_msg *m, uns_call_t *c, int *x, void *arg, size_t asize, int fd, pid_t *pid,
				bool send_creds)
{
	struct cmsghdr *ch;
	struct ucred *ucred;

	m->h.msg_iov = m->iov;
	m->h.msg_iovlen = 2;

	m->iov[0].iov_base = c;
	m->iov[0].iov_len = sizeof(*c);
	m->iov[1].iov_base = x;
	m->iov[1].iov_len = sizeof(*x);

	if (arg) {
		m->iov[2].iov_base = arg;
		m->iov[2].iov_len = asize;
		m->h.msg_iovlen++;
	}

	m->h.msg_name = NULL;
	m->h.msg_namelen = 0;
	m->h.msg_flags = 0;

	m->h.msg_control = &m->c;

	/* Need to memzero because of:
	 * https://bugs.debian.org/cgi-bin/bugreport.cgi?bug=514917
	 */
	memzero(&m->c, sizeof(m->c));

	m->h.msg_controllen = 0;
	ch = NULL;

	if (send_creds) {
		m->h.msg_controllen = CMSG_SPACE(sizeof(struct ucred));
		ch = CMSG_FIRSTHDR(&m->h);
		ch->cmsg_len = CMSG_LEN(sizeof(struct ucred));
		ch->cmsg_level = SOL_SOCKET;
		ch->cmsg_type = SCM_CREDENTIALS;

		ucred = (struct ucred *)CMSG_DATA(ch);
		if (pid)
			ucred->pid = *pid;
		else
			ucred->pid = getpid();
		ucred->uid = getuid();
		ucred->gid = getgid();
	}

	if (fd >= 0) {
		m->h.msg_controllen += CMSG_SPACE(sizeof(int));
		if (ch)
			ch = CMSG_NXTHDR(&m->h, ch);
		else
			ch = CMSG_FIRSTHDR(&m->h);
		BUG_ON(!ch);
		ch->cmsg_len = CMSG_LEN(sizeof(int));
		ch->cmsg_level = SOL_SOCKET;
		ch->cmsg_type = SCM_RIGHTS;
		*((int *)CMSG_DATA(ch)) = fd;
	}
}

void unsc_msg_init(struct unsc_msg *m, uns_call_t *c, int *x, void *arg, size_t asize, int fd, pid_t *pid)
{
	unsc_msg_init_flags(m, c, x, arg, asize, fd, pid, true);
}

void unsc_msg_init_nocreds(struct unsc_msg *m, uns_call_t *c, int *x, void *arg, size_t asize, int fd)
{
	unsc_msg_init_flags(m, c, x, arg, asize, fd, NULL, false);
}

void unsc_msg_pid_fd(struct unsc_msg *um, pid_t *pid, int *fd)
{
	struct cmsghdr *ch;
	struct ucred *ucred;

	ch = CMSG_FIRSTHDR(&um->h);
	if (ch && ch->cmsg_level == SOL_SOCKET && ch->cmsg_type == SCM_CREDENTIALS) {
		BUG_ON(ch->cmsg_len != CMSG_LEN(sizeof(struct ucred)));
		if (pid) {
			ucred = (struct ucred *)CMSG_DATA(ch);
			*pid = ucred->pid;
		}
		ch = CMSG_NXTHDR(&um->h, ch);
	} else {
		if (pid)
			*pid = -1;
	}

	if (ch && ch->cmsg_len == CMSG_LEN(sizeof(int))) {
		BUG_ON(ch->cmsg_level != SOL_SOCKET);
		BUG_ON(ch->cmsg_type != SCM_RIGHTS);
		*fd = *((int *)CMSG_DATA(ch));
	} else {
		*fd = -1;
	}
}

static int usernsd(int sk)
{
	pr_info("uns: Daemon started\n");

	while (1) {
		struct unsc_msg um;
		static char msg[MAX_UNSFD_MSG_SIZE];
		uns_call_t call;
		int flags, fd, ret;
		pid_t pid;

		unsc_msg_init(&um, &call, &flags, msg, sizeof(msg), 0, NULL);
		if (recvmsg(sk, &um.h, 0) <= 0) {
			pr_perror("uns: recv req error");
			return -1;
		}

		unsc_msg_pid_fd(&um, &pid, &fd);
		pr_debug("uns: daemon calls %p (%d, %d, %x)\n", call, pid, fd, flags);

		/*
		 * Caller has sent us bare address of the routine it
		 * wants to call. Since the caller is fork()-ed from the
		 * same process as the daemon is, the latter has exactly
		 * the same code at exactly the same address as the
		 * former guy has. So go ahead and just call one!
		 */

		ret = call(msg, fd, pid);

		if (fd >= 0)
			close(fd);

		if (flags & UNS_ASYNC) {
			/*
			 * Async call failed and the called doesn't know
			 * about it. Exit now and let the stop_usernsd()
			 * check the exit code and abort the restoration.
			 *
			 * We'd get there either by the end of restore or
			 * from the next userns_call() due to failed
			 * sendmsg() in there.
			 */
			if (ret < 0) {
				pr_err("uns: Async call failed. Exiting\n");
				return -1;
			}

			continue;
		}

		if (flags & UNS_FDOUT)
			fd = ret;
		else
			fd = -1;

		unsc_msg_init(&um, &call, &ret, NULL, 0, fd, NULL);
		if (sendmsg(sk, &um.h, 0) <= 0) {
			pr_perror("uns: send resp error");
			return -1;
		}

		if (fd >= 0)
			close(fd);
	}
}

int __userns_call(const char *func_name, uns_call_t call, int flags, void *arg, size_t arg_size, int fd)
{
	int ret, res, sk;
	bool async = flags & UNS_ASYNC;
	struct unsc_msg um;

	if (unlikely(arg_size > MAX_UNSFD_MSG_SIZE)) {
		pr_err("uns: message size exceeded\n");
		return -1;
	}

	if (!usernsd_pid)
		return call(arg, fd, getpid());

	sk = get_service_fd(USERNSD_SK);
	if (sk < 0) {
		pr_err("Cannot get USERNSD_SK fd\n");
		return -1;
	}
	pr_debug("uns: calling %s (%d, %x)\n", func_name, fd, flags);

	if (!async)
		/*
		 * Why don't we lock for async requests? Because
		 * they just put the request in the daemon's
		 * queue and do not wait for the response. Thus
		 * when daemon response there's only one client
		 * waiting for it in recvmsg below, so he
		 * responses to proper caller.
		 */
		mutex_lock(&task_entries->userns_sync_lock);
	else
		/*
		 * If we want the callback to give us and FD then
		 * we should NOT do the asynchronous call.
		 */
		BUG_ON(flags & UNS_FDOUT);

	/* Send the request */

	unsc_msg_init(&um, &call, &flags, arg, arg_size, fd, NULL);
	ret = sendmsg(sk, &um.h, 0);
	if (ret <= 0) {
		pr_perror("uns: send req error");
		ret = -1;
		goto out;
	}

	if (async) {
		ret = 0;
		goto out;
	}

	/* Get the response back */

	unsc_msg_init(&um, &call, &res, NULL, 0, 0, NULL);
	ret = recvmsg(sk, &um.h, 0);
	if (ret <= 0) {
		pr_perror("uns: recv resp error");
		ret = -1;
		goto out;
	}

	/* Decode the result and return */

	if (flags & UNS_FDOUT)
		unsc_msg_pid_fd(&um, NULL, &ret);
	else
		ret = res;
out:
	if (!async)
		mutex_unlock(&task_entries->userns_sync_lock);

	return ret;
}

int start_unix_cred_daemon(pid_t *pid, int (*daemon_func)(int sk), bool passcred)
{
	int sk[2];
	int one = 1;

	/*
	 * Seqpacket to
	 *
	 * a) Help daemon distinguish individual requests from
	 *    each other easily. Stream socket require manual
	 *    messages boundaries.
	 *
	 * b) Make callers note the daemon death by seeing the
	 *    disconnected socket. In case of dgram socket
	 *    callers would just get stuck in receiving the
	 *    response.
	 */

	if (socketpair(PF_UNIX, SOCK_SEQPACKET, 0, sk)) {
		pr_perror("Can't make usernsd socket");
		return -1;
	}

	if (passcred) {
		if (setsockopt(sk[0], SOL_SOCKET, SO_PASSCRED, &one, sizeof(one)) < 0) {
			pr_perror("failed to setsockopt");
			close(sk[0]);
			close(sk[1]);
			return -1;
		}

		if (setsockopt(sk[1], SOL_SOCKET, SO_PASSCRED, &one, sizeof(1)) < 0) {
			pr_perror("failed to setsockopt");
			close(sk[0]);
			close(sk[1]);
			return -1;
		}
	}

	*pid = fork();
	if (*pid < 0) {
		pr_perror("Can't unix daemon");
		close(sk[0]);
		close(sk[1]);
		return -1;
	}

	if (*pid == 0) {
		int ret;
		close(sk[0]);
		ret = daemon_func(sk[1]);
		exit(ret);
	}
	close(sk[1]);

	return sk[0];
}

static int start_usernsd(void)
{
	int sk;

	if (!(root_ns_mask & CLONE_NEWUSER))
		return 0;

	sk = start_unix_cred_daemon(&usernsd_pid, usernsd, true);
	if (sk < 0) {
		pr_err("failed to start usernsd\n");
		return -1;
	}

	if (install_service_fd(USERNSD_SK, sk) < 0) {
		kill(usernsd_pid, SIGKILL);
		waitpid(usernsd_pid, NULL, 0);
		return -1;
	}

	return 0;
}

static int exit_usernsd(void *arg, int fd, pid_t pid)
{
	int code = *(int *)arg;
	pr_info("uns: `- daemon exits w/ %d\n", code);
	exit(code);
}

int stop_usernsd(void)
{
	int ret = 0;

	if (usernsd_pid) {
		int status = -1;
		sigset_t blockmask, oldmask;

		/*
		 * Don't let the sigchld_handler() mess with us
		 * calling waitpid() on the exited daemon. The
		 * same is done in cr_system().
		 */

		sigemptyset(&blockmask);
		sigaddset(&blockmask, SIGCHLD);
		sigprocmask(SIG_BLOCK, &blockmask, &oldmask);

		/*
		 * Send a message to make sure the daemon _has_
		 * proceeded all its queue of asynchronous requests.
		 *
		 * All the restoring processes might have already
		 * closed their USERNSD_SK descriptors, but daemon
		 * still has its in connected state -- this is us
		 * who hold the last reference on the peer.
		 *
		 * If daemon has exited "in advance" due to async
		 * call or socket error, the userns_call() and the
		 * waitpid() below would both fail and we'll see
		 * bad exit status.
		 */

		userns_call(exit_usernsd, UNS_ASYNC, &ret, sizeof(ret), -1);
		waitpid(usernsd_pid, &status, 0);

		if (WIFEXITED(status))
			ret = WEXITSTATUS(status);
		else
			ret = -1;

		usernsd_pid = 0;
		sigprocmask(SIG_SETMASK, &oldmask, NULL);

		if (ret != 0)
			pr_err("uns: daemon exited abnormally\n");
		else
			pr_info("uns: daemon stopped\n");
	}

	return ret;
}

/*
 * --userns-remap [u:|g:]FROM:TO:COUNT (restore only, repeatable): the host
 * ids FROM..FROM+COUNT-1 of the user namespace of the root task become
 * TO..TO+COUNT-1. Only the lower_first of the extents of its uid_map and
 * gid_map change, right after its image is read, so the maps prepare_userns()
 * writes are the new ones. Everything else in the images is kept as seen
 * inside that namespace (task creds, file owners of ghost files, tmpfs
 * contents, sockets, ttys, SysV IPC) or as seen from the parent of a nested
 * user namespace (its maps and owner), so none of it is shifted.
 */
int add_userns_remap(const char *arg)
{
	struct userns_remap m = { .uid = true, .gid = true }, *n;
	unsigned long long v[3];
	const char *p = arg;
	char *end;
	unsigned int i;

	if (p[0] == 'u' && p[1] == ':') {
		m.gid = false;
		p += 2;
	} else if (p[0] == 'g' && p[1] == ':') {
		m.uid = false;
		p += 2;
	}

	for (i = 0; i < 3; i++) {
		if (!isdigit((unsigned char)*p))
			goto bad;
		errno = 0;
		v[i] = strtoull(p, &end, 10);
		if (errno || end == p || *end != (i < 2 ? ':' : '\0'))
			goto bad;
		p = end + 1;
	}
	/* (uid_t)-1 is not an id */
	if (v[2] == 0 || v[0] + v[2] > UINT32_MAX || v[1] + v[2] > UINT32_MAX)
		goto bad;
	m.from = v[0];
	m.to = v[1];
	m.count = v[2];

	for (i = 0; i < opts.n_userns_remap; i++) {
		struct userns_remap *o = &opts.userns_remap[i];

		if (!((o->uid && m.uid) || (o->gid && m.gid)))
			continue;
		if ((unsigned long long)o->from + o->count > m.from && (unsigned long long)m.from + m.count > o->from) {
			pr_err("--userns-remap %s overlaps another --userns-remap of the same ids\n", arg);
			return -1;
		}
	}

	n = xrealloc(opts.userns_remap, (opts.n_userns_remap + 1) * sizeof(*n));
	if (!n)
		return -1;
	n[opts.n_userns_remap++] = m;
	opts.userns_remap = n;
	return 0;
bad:
	pr_err("--userns-remap %s: want [u:|g:]FROM:TO:COUNT with COUNT > 0 and no id above %u\n", arg, UINT32_MAX - 1);
	return -1;
}

/* Apply opts.userns_remap to the uid (or gid) map of the root user namespace */
int userns_remap_extents(UidGidExtent **map, size_t n, bool uid)
{
	const char *kind = uid ? "uid" : "gid";
	unsigned int *lower = NULL, r;
	bool *used = NULL;
	int ret = -1;
	size_t i, j;

	if (!opts.n_userns_remap)
		return 0;

	lower = xmalloc(sizeof(*lower) * (n ? n : 1));
	used = xzalloc(sizeof(*used) * opts.n_userns_remap);
	if (!lower || !used)
		goto out;

	for (i = 0; i < n; i++) {
		unsigned long long lo = map[i]->lower_first, hi = lo + map[i]->count;

		lower[i] = map[i]->lower_first;
		for (r = 0; r < opts.n_userns_remap; r++) {
			struct userns_remap *m = &opts.userns_remap[r];
			unsigned long long f = m->from, t = f + m->count;

			if (!(uid ? m->uid : m->gid) || hi <= f || lo >= t)
				continue;
			if (lo < f || hi > t) {
				pr_err("The %s_map extent %u %u %u of the root user namespace straddles --userns-remap %u:%u:%u\n",
				       kind, map[i]->first, map[i]->lower_first, map[i]->count, m->from, m->to, m->count);
				goto out;
			}
			lower[i] = m->to + (unsigned int)(lo - f);
			used[r] = true;
			break;
		}
	}

	for (r = 0; r < opts.n_userns_remap; r++) {
		struct userns_remap *m = &opts.userns_remap[r];

		if ((uid ? m->uid : m->gid) && !used[r]) {
			pr_err("--userns-remap %u:%u:%u matches no %s_map extent of the root user namespace\n", m->from, m->to,
			       m->count, kind);
			goto out;
		}
	}

	for (i = 0; i < n; i++)
		for (j = i + 1; j < n; j++)
			if ((unsigned long long)lower[i] + map[i]->count > lower[j] &&
			    (unsigned long long)lower[j] + map[j]->count > lower[i]) {
				pr_err("--userns-remap makes the %s_map extents %u and %u overlap on the host\n", kind,
				       map[i]->first, map[j]->first);
				goto out;
			}

	for (i = 0; i < n; i++) {
		if (lower[i] == map[i]->lower_first)
			continue;
		pr_info("userns remap: %s_map %u %u %u -> %u %u %u\n", kind, map[i]->first, map[i]->lower_first, map[i]->count,
			map[i]->first, lower[i], map[i]->count);
		map[i]->lower_first = lower[i];
	}
	ret = 0;
out:
	xfree(lower);
	xfree(used);
	return ret;
}

static int read_user_ns_img(void)
{
	struct ns_id *ns;
	struct cr_img *img;
	int ret;

	if (!(root_ns_mask & CLONE_NEWUSER)) {
		if (opts.n_userns_remap) {
			pr_err("--userns-remap: the root task has no user namespace of its own in the images\n");
			return -1;
		}
		return 0;
	}

	ns = lookup_ns_by_id(root_item->ids->user_ns_id, &user_ns_desc);
	if (!ns) {
		pr_err("Can not find user ns\n");
		return -1;
	}

	img = open_image(CR_FD_USERNS, O_RSTR, root_item->ids->user_ns_id);
	if (!img)
		return -1;
	ret = pb_read_one(img, &ns->user.e, PB_USERNS);
	close_image(img);
	if (ret < 0) {
		pr_err("Can not read userns object\n");
		return -1;
	}

	if (userns_remap_extents(ns->user.e->uid_map, ns->user.e->n_uid_map, true) ||
	    userns_remap_extents(ns->user.e->gid_map, ns->user.e->n_gid_map, false))
		return -1;

	return 0;
}

int prepare_userns(struct pstree_item *item)
{
	struct ns_id *ns;
	UsernsEntry *e;

	ns = lookup_ns_by_id(item->ids->user_ns_id, &user_ns_desc);
	if (!ns) {
		pr_err("Can not find user ns\n");
		return -1;
	}
	e = ns->user.e;
	if (!e) {
		pr_err("userns image was not pre-read\n");
		return -1;
	}

	if (write_id_map(item->pid->real, e->uid_map, e->n_uid_map, "uid_map"))
		return -1;

	if (write_id_map(item->pid->real, e->gid_map, e->n_gid_map, "gid_map"))
		return -1;

	return 0;
}

int restore_userns_binfmt_misc(struct pstree_item *item)
{
	struct ns_id *ns;
	UsernsEntry *e;
	int ret;

	ns = lookup_ns_by_id(item->ids->user_ns_id, &user_ns_desc);
	if (!ns) {
		pr_err("Can not find user ns\n");
		return -1;
	}
	e = ns->user.e;
	if (!e) {
		pr_err("userns image was not pre-read\n");
		return -1;
	}

	ret = binfmt_misc_restore_sandboxed(item->pid->real, e->binfmt_misc, e->n_binfmt_misc);

	userns_entry__free_unpacked(ns->user.e, NULL);
	ns->user.e = NULL;

	return ret ? -1 : 0;
}

int collect_namespaces(bool for_dump)
{
	int ret;

	ret = collect_user_namespaces(for_dump);
	if (ret < 0)
		return ret;

	ret = collect_mnt_namespaces(for_dump);
	if (ret < 0)
		return ret;

	ret = collect_net_namespaces(for_dump);
	if (ret < 0)
		return ret;

	ret = collect_pid_namespaces(for_dump);
	if (ret < 0)
		return ret;

	return 0;
}

int prepare_userns_creds(void)
{
	if (!opts.unprivileged || has_cap_setuid(opts.cap_eff)) {
		/* UID and GID must be set after restoring /proc/PID/{uid,gid}_maps */
		if (setuid(0) || setgid(0) || setgroups(0, NULL)) {
			pr_perror("Unable to initialize id-s");
			return -1;
		}
	}

	/*
	 * This flag is dropped after entering userns, but is
	 * required to access files in /proc, so put one here
	 * temporarily. It will be set to proper value at the
	 * very end.
	 */
	if (prctl(PR_SET_DUMPABLE, 1, 0)) {
		pr_perror("Unable to set PR_SET_DUMPABLE");
		return -1;
	}

	return 0;
}

static int get_join_ns_fd(struct join_ns *jn)
{
	int pid, fd;
	char nsf[32];
	char *pnsf;

	pid = atoi(jn->ns_file);
	if (pid > 0) {
		snprintf(nsf, sizeof(nsf), "/proc/%d/ns/%s", pid, jn->nd->str);
		pnsf = nsf;
	} else {
		pnsf = jn->ns_file;
	}

	fd = open(pnsf, O_RDONLY);
	if (fd < 0) {
		pr_perror("Can't open ns file %s", pnsf);
		return -1;
	}
	jn->ns_fd = fd;
	return 0;
}

static int switch_join_ns(struct join_ns *jn)
{
	struct stat st, self_st;
	char buf[32];

	if (jn->nd == &user_ns_desc) {
		/* It is not permitted to use setns() to reenter the caller's current
		 * user namespace.  This prevents a caller that has dropped capabilities
		 * from regaining those capabilities via a call to setns()
		 */
		if (fstat(jn->ns_fd, &st) == -1) {
			pr_perror("Can't get ns file %s stat", jn->ns_file);
			return -1;
		}

		snprintf(buf, sizeof(buf), "/proc/self/ns/%s", jn->nd->str);
		if (stat(buf, &self_st) == -1) {
			pr_perror("Can't get ns file %s stat", buf);
			return -1;
		}

		if (st.st_ino == self_st.st_ino)
			return 0;
	}

	if (setns(jn->ns_fd, jn->nd->cflag)) {
		pr_perror("Failed to setns when join-ns %s:%s", jn->nd->str, jn->ns_file);
		return -1;
	}

	return 0;
}

static int switch_user_join_ns(struct join_ns *jn)
{
	uid_t uid;
	gid_t gid;

	if (jn == NULL)
		return 0;

	if (switch_join_ns(jn))
		return -1;

	if (jn->extra_opts.user_extra.uid == NULL)
		uid = getuid();
	else
		uid = atoi(jn->extra_opts.user_extra.uid);

	if (jn->extra_opts.user_extra.gid == NULL)
		gid = getgid();
	else
		gid = atoi(jn->extra_opts.user_extra.gid);

	/* FIXME:
	 * if err occurs in setuid/setgid, should we just alert or
	 * return an error
	 */
	if (setuid(uid)) {
		pr_perror("setuid failed while joining userns");
		return -1;
	}
	if (setgid(gid)) {
		pr_perror("setgid failed while joining userns");
		return -1;
	}

	return 0;
}

int join_namespaces(void)
{
	struct join_ns *jn, *user_jn = NULL;
	int ret = -1;

	list_for_each_entry(jn, &opts.join_ns, list)
		if (get_join_ns_fd(jn))
			goto err_out;

	list_for_each_entry(jn, &opts.join_ns, list)
		if (jn->nd == &user_ns_desc) {
			user_jn = jn;
		} else {
			if (switch_join_ns(jn))
				goto err_out;
		}

	if (switch_user_join_ns(user_jn))
		goto err_out;

	ret = 0;
err_out:
	list_for_each_entry(jn, &opts.join_ns, list)
		close_safe(&jn->ns_fd);
	return ret;
}

int prepare_namespace(struct pstree_item *item, unsigned long clone_flags)
{
	pid_t pid = vpid(item);
	sigset_t sig_mask;
	int id, ret = -1;

	pr_info("Restoring namespaces %d flags 0x%lx\n", vpid(item), clone_flags);

	if (block_sigmask(&sig_mask, SIGCHLD) < 0)
		return -1;

	if ((clone_flags & CLONE_NEWUSER) && prepare_userns_creds())
		return -1;

	/*
	 * On netns restore we launch an IP tool, thus we
	 * have to restore it _before_ altering the mount
	 * tree (i.e. -- mnt_ns restoring)
	 */

	id = ns_per_id ? item->ids->uts_ns_id : pid;
	if ((clone_flags & CLONE_NEWUTS) && prepare_utsns(id))
		goto out;
	id = ns_per_id ? item->ids->ipc_ns_id : pid;
	if ((clone_flags & CLONE_NEWIPC) && prepare_ipc_ns(id))
		goto out;

	if (prepare_net_namespaces())
		goto out;

	if (prepare_nested_uts_ipc_ns())
		goto out;

	if (prepare_copied_mnt_ns())
		goto out;

	/*
	 * This one is special -- there can be several mount
	 * namespaces and prepare_mnt_ns handles them itself.
	 */
	if (prepare_mnt_ns())
		goto out;

	ret = 0;
out:
	if (restore_sigmask(&sig_mask) < 0)
		ret = -1;

	return ret;
}

static int read_pid_ns_img(void)
{
	struct ns_id *ns;
	PidnsEntry *e;

	for (ns = ns_ids; ns != NULL; ns = ns->next) {
		struct cr_img *img;
		int ret;

		if (ns->nd != &pid_ns_desc)
			continue;

		img = open_image(CR_FD_PIDNS, O_RSTR, ns->id);
		if (!img)
			return -1;

		ret = pb_read_one_eof(img, &e, PB_PIDNS);
		close_image(img);
		if (ret < 0) {
			pr_err("Can not read pidns object\n");
			return -1;
		}
		if (ret > 0)
			ns->ext_key = e->ext_key;
	}

	return 0;
}

/*
 * Read the tree of pid namespaces nested below the one of the root task
 * (dumped with --nested-pidns) into the pid namespaces of the tasks.
 */
int read_nested_pid_ns_img(void)
{
	struct ns_id *ns;
	PidnsEntry *e;

	for (ns = ns_ids; ns != NULL; ns = ns->next) {
		struct cr_img *img;
		int ret;

		if (ns->nd != &pid_ns_desc)
			continue;

		img = open_image(CR_FD_PIDNS, O_RSTR, ns->id);
		if (!img)
			return -1;

		ret = pb_read_one_eof(img, &e, PB_PIDNS);
		close_image(img);
		if (ret < 0) {
			pr_err("Can not read pidns object\n");
			return -1;
		}
		if (ret == 0)
			continue;

		/* Without init_pid, a task unshared it and it has no init yet */
		if (e->has_init_pid || e->has_parent_id) {
			if (!e->has_parent_id || !e->has_level || (e->has_init_pid && !e->init_pid) || !e->level ||
			    e->ext_key) {
				pr_err("Bad nested pid namespace %u in the images\n", ns->id);
				pidns_entry__free_unpacked(e, NULL);
				return -1;
			}
			ns->pid.parent = lookup_ns_by_id(e->parent_id, &pid_ns_desc);
			if (!ns->pid.parent) {
				pr_err("No parent pid namespace %u for %u\n", e->parent_id, ns->id);
				pidns_entry__free_unpacked(e, NULL);
				return -1;
			}
			ns->pid.init_pid = e->has_init_pid ? e->init_pid : 0;
			ns->pid.level = e->level;
			pr_info("Nested pid namespace %u: parent %u, init %d, level %u\n", ns->id, e->parent_id,
				e->init_pid, e->level);
		}
		pidns_entry__free_unpacked(e, NULL);
	}

	return 0;
}

int prepare_namespace_before_tasks(void)
{
	if (start_usernsd())
		goto err_unds;

	if (netns_keep_nsfd())
		goto err_netns;

	if (mntns_maybe_create_roots())
		goto err_mnt;

	if (read_mnt_ns_img())
		goto err_img;

	if (read_net_ns_img())
		goto err_img;

	if (read_pid_ns_img())
		goto err_img;

	if (read_user_ns_img())
		goto err_img;

	return 0;

err_img:
	cleanup_mnt_ns();
err_mnt:
	/*
	 * Nothing, netns' descriptor will be closed
	 * on criu exit
	 */
err_netns:
	stop_usernsd();
err_unds:
	return -1;
}

struct ns_desc pid_ns_desc = NS_DESC_ENTRY(CLONE_NEWPID, "pid");
struct ns_desc user_ns_desc = NS_DESC_ENTRY(CLONE_NEWUSER, "user");

static int collect_pid_ns(struct ns_id *ns, void *oarg)
{
	PidnsEntry e = PIDNS_ENTRY__INIT;
	struct cr_img *img;
	int ret;
	char id[64], *val;

	pr_info("Collecting pidns %d/%d\n", ns->id, ns->ns_pid);

	snprintf(id, sizeof(id), "pid[%u]", ns->kid);
	val = external_lookup_by_key(id);
	if (PTR_RET(val))
		return 0;

	/*
	 * Only if the user marked the PID namespace as external
	 * via --external pid[<inode>]:<label> the pidns
	 * image is written.
	 */

	pr_debug("The %s pidns is external\n", id);
	ns->ext_key = e.ext_key = val;

	img = open_image(CR_FD_PIDNS, O_DUMP, ns->id);
	if (!img)
		return -1;
	ret = pb_write_one(img, &e, PB_PIDNS);
	close_image(img);

	return ret;
}

static int dump_nested_pid_ns(struct ns_id *ns)
{
	PidnsEntry e = PIDNS_ENTRY__INIT;
	struct cr_img *img;
	int ret;

	e.has_parent_id = e.has_level = true;
	e.parent_id = ns->pid.parent->id;
	e.has_init_pid = ns->pid.init_pid != 0;
	e.init_pid = ns->pid.init_pid;
	e.level = ns->pid.level;

	pr_info("Dumping nested pidns %u: parent %u, init %d, level %u\n", ns->id, e.parent_id, e.init_pid, e.level);

	img = open_image(CR_FD_PIDNS, O_DUMP, ns->id);
	if (!img)
		return -1;
	ret = pb_write_one(img, &e, PB_PIDNS);
	close_image(img);

	return ret;
}

static int collect_pid_namespaces(bool for_dump)
{
	struct ns_id *ns;

	if (!for_dump)
		return 0;

	/*
	 * walk_namespaces() stops at the pid namespace of CRIU, so the
	 * nested ones are written here.
	 */
	for (ns = ns_ids; ns != NULL; ns = ns->next) {
		if (ns->nd != &pid_ns_desc || ns->type != NS_OTHER)
			continue;
		if (dump_nested_pid_ns(ns))
			return -1;
	}

	return walk_namespaces(&pid_ns_desc, collect_pid_ns, NULL);
}

#ifndef NSIO
#define NSIO 0xb7
#endif
#ifndef NS_GET_USERNS
#define NS_GET_USERNS _IO(NSIO, 0x1)
#endif
#ifndef NS_GET_PARENT
#define NS_GET_PARENT _IO(NSIO, 0x2)
#endif

/* The inode numbers of the parent and of the owner of a task's pid namespace */
static int get_pid_ns_parent(pid_t pid, unsigned int *parent_kid, unsigned int *owner_kid)
{
	int fd, nfd, ret = -1;
	struct stat st;

	fd = open_proc(pid, "ns/pid");
	if (fd < 0)
		return -1;

	nfd = ioctl(fd, NS_GET_PARENT);
	if (nfd < 0) {
		pr_perror("Can't get the parent pid namespace of %d", pid);
		goto out;
	}
	if (fstat(nfd, &st)) {
		pr_perror("Can't stat the parent pid namespace of %d", pid);
		close(nfd);
		goto out;
	}
	close(nfd);
	*parent_kid = st.st_ino;

	nfd = ioctl(fd, NS_GET_USERNS);
	if (nfd < 0) {
		pr_perror("Can't get the owner of the pid namespace of %d", pid);
		goto out;
	}
	if (fstat(nfd, &st)) {
		pr_perror("Can't stat the owner of the pid namespace of %d", pid);
		close(nfd);
		goto out;
	}
	close(nfd);
	*owner_kid = st.st_ino;
	ret = 0;
out:
	close(fd);
	return ret;
}

/*
 * The pid namespace in which a task creates its children, if it is not its
 * own one. After unshare(CLONE_NEWPID) the namespace has no init until the
 * task forks, and /proc has no link for it yet. After setns() it is one of
 * the pid namespaces of the tree. The other threads of the task must create
 * their children in their own pid namespace.
 */
static int collect_pid_for_children(struct pstree_item *item, unsigned int level)
{
	pid_t pid = item->pid->real;
	struct ns_id *own, *ns;
	char path[64];
	int dir, i;

	own = lookup_ns_by_id(item->ids->pid_ns_id, &pid_ns_desc);
	BUG_ON(!own);

	dir = open_pid_proc(pid);
	if (dir < 0)
		return -1;

	for (i = 0; i < item->nr_threads; i++) {
		pid_t tid = item->threads[i].real;
		struct stat st;

		snprintf(path, sizeof(path), "task/%d/ns/pid_for_children", tid);
		if (fstatat(dir, path, &st, 0)) {
			if (errno != ENOENT) {
				pr_perror("Can't stat the pid namespace for children of %d", tid);
				return -1;
			}
			st.st_ino = 0;
		}

		if (st.st_ino == own->kid)
			continue;

		if (tid != pid) {
			pr_err("Thread %d of %d has a pid namespace for children other than its own, not supported\n",
			       tid, pid);
			return -1;
		}

		if (st.st_ino) {
			ns = lookup_ns_by_kid(st.st_ino, &pid_ns_desc);
			if (!ns || ns->type != NS_OTHER) {
				pr_err("The pid namespace for children of %d has no tasks in the tree\n", pid);
				return -1;
			}
		} else {
			ns = xzalloc(sizeof(*ns));
			if (!ns)
				return -1;
			ns->type = NS_OTHER;
			ns->ns_populated = true;
			nsid_add(ns, &pid_ns_desc, ns_next_id++, pid);
			ns->pid.parent = own;
			ns->pid.level = level + 1;
			pr_info("Pid namespace %u: unshared by %d, no init yet, level %u, parent %u\n", ns->id, pid,
				ns->pid.level, own->id);
		}

		item->ids->has_pid_for_children_ns_id = true;
		item->ids->pid_for_children_ns_id = ns->id;
		pr_info("Task %d creates its children in pid namespace %u\n", pid, ns->id);
	}

	return 0;
}

/* The pid namespace for children of a task is its own or nested in it */
static int check_pid_for_children(struct pstree_item *item)
{
	struct ns_id *own, *ns, *p;

	if (!item->ids || !item->ids->has_pid_for_children_ns_id)
		return 0;

	own = lookup_ns_by_id(item->ids->pid_ns_id, &pid_ns_desc);
	ns = lookup_ns_by_id(item->ids->pid_for_children_ns_id, &pid_ns_desc);
	BUG_ON(!own || !ns);

	for (p = ns; p && p != own; p = p->pid.parent)
		;
	if (!p) {
		pr_err("The pid namespace for children of %d is not nested in its own\n", item->pid->real);
		return -1;
	}

	return 0;
}

/*
 * With --nested-pidns, find the tree of pid namespaces nested below
 * the one of the root task. Every nested pid namespace must have its
 * init in the tree, created by a task of the parent pid namespace,
 * and the other tasks in it must be children of tasks in it too, or
 * of tasks that create their children in it (pid_for_children), so
 * restore can create every pid namespace with its init. A pid
 * namespace for children without an init is kept too. Run after
 * collect_pstree_ids().
 */
/* On dump, a task is in a net namespace other than the one of the root task */
bool has_nested_net_ns(void)
{
	struct ns_id *ns;

	for (ns = ns_ids; ns != NULL; ns = ns->next)
		if (ns->nd == &net_ns_desc && ns->type == NS_OTHER)
			return true;

	return false;
}

/* On dump, a task is in a uts or ipc namespace other than the one of the root task */
bool has_nested_uts_ipc_ns(void)
{
	struct ns_id *ns;

	for (ns = ns_ids; ns != NULL; ns = ns->next)
		if ((ns->nd == &uts_ns_desc || ns->nd == &ipc_ns_desc) && ns->type == NS_OTHER)
			return true;

	return false;
}

static struct userns_node *lookup_userns_node(unsigned int kid);

int collect_nested_pid_namespaces(void)
{
	int root_levels = dmpi(root_item)->nr_ns_levels;
	struct ns_id *root_ns, *root_userns, *ns;
	struct pstree_item *item;

	root_ns = lookup_ns_by_id(root_item->ids->pid_ns_id, &pid_ns_desc);
	root_userns = lookup_ns_by_id(root_item->ids->user_ns_id, &user_ns_desc);
	if (!root_ns || !root_userns) {
		pr_err("Can't find the namespaces of the root task\n");
		return -1;
	}

	if (!root_levels) {
		for (ns = ns_ids; ns != NULL; ns = ns->next) {
			if (ns->nd == &pid_ns_desc && ns->type == NS_OTHER) {
				pr_err("Nested pid namespaces need NSpid in /proc/<pid>/status\n");
				return -1;
			}
		}
		return 0;
	}

	for_each_pstree_item(item) {
		struct dmp_info *di = dmpi(item);
		struct pstree_item *parent = item->parent;
		pid_t pid = item->pid->real;
		unsigned int level;
		pid_t own;

		if (di->nr_ns_levels < root_levels) {
			pr_err("Task %d has %d pid namespace levels, the root task has %d\n", pid, di->nr_ns_levels,
			       root_levels);
			return -1;
		}
		level = di->nr_ns_levels - root_levels;
		own = di->ns_pid[di->nr_ns_levels - 1];

		if (level && (!di->ns_pgid || !di->ns_sid)) {
			pr_err("Task %d: nested pid namespaces need NSpgid and NSsid\n", pid);
			return -1;
		}

		if (item->pid->state == TASK_DEAD) {
			/* Zombies have no namespaces in /proc, they are in the one of the parent */
			if (dmpi(parent)->nr_ns_levels != di->nr_ns_levels) {
				pr_err("Zombie %d is in another pid namespace than its parent\n", pid);
				return -1;
			}
			continue;
		}

		if (collect_pid_for_children(item, level))
			return -1;

		ns = lookup_ns_by_id(item->ids->pid_ns_id, &pid_ns_desc);
		BUG_ON(!ns);

		if (!level) {
			if (ns != root_ns) {
				pr_err("Task %d is in a pid namespace at the level of the root task\n", pid);
				return -1;
			}
			continue;
		}

		BUG_ON(ns->type != NS_OTHER);

		if (ns->pid.level && ns->pid.level != level) {
			pr_err("Task %d is %u pid namespace levels below the root task, its namespace %u\n", pid,
			       level, ns->pid.level);
			return -1;
		}
		ns->pid.level = level;

		if (own == INIT_PID) {
			unsigned int parent_kid, owner_kid;
			struct ns_id *pns;

			if (get_pid_ns_parent(pid, &parent_kid, &owner_kid))
				return -1;

			/* collect_user_ns_tree() found the owners of the namespaces of the tree */
			if (owner_kid != root_userns->kid && !lookup_userns_node(owner_kid)) {
				pr_err("The pid namespace of %d is owned by a user namespace out of the tree\n", pid);
				return -1;
			}

			pns = lookup_ns_by_kid(parent_kid, &pid_ns_desc);
			if (!pns || pns->id != parent->ids->pid_ns_id) {
				pr_err("Init %d of a pid namespace was not created by a task of the parent one\n", pid);
				return -1;
			}

			ns->pid.parent = pns;
			ns->pid.init_pid = di->ns_pid[root_levels - 1];
			pr_info("Pid namespace %u: init %d (%d), level %u, parent %u\n", ns->id, ns->pid.init_pid, pid,
				level, pns->id);
		} else if (parent->ids->pid_ns_id != item->ids->pid_ns_id &&
			   (!parent->ids->has_pid_for_children_ns_id ||
			    parent->ids->pid_for_children_ns_id != item->ids->pid_ns_id)) {
			pr_err("Task %d is in a nested pid namespace, but neither its init nor a child of a task in it\n",
			       pid);
			return -1;
		}
	}

	for (ns = ns_ids; ns != NULL; ns = ns->next) {
		if (ns->nd != &pid_ns_desc || ns->type != NS_OTHER)
			continue;
		/* Unshared, the task that made it will create its init */
		if (!ns->kid)
			continue;
		if (!ns->pid.init_pid) {
			pr_err("Can't dump a nested pid namespace without the process init\n");
			return -1;
		}
	}

	for_each_pstree_item(item)
		if (item->pid->state != TASK_DEAD && check_pid_for_children(item))
			return -1;

	return 0;
}

#ifndef NS_GET_OWNER_UID
#define NS_GET_OWNER_UID _IO(NSIO, 0x4)
#endif

/*
 * The tree of user namespaces of the dumped tasks (--nested-pidns): the
 * one of the root task, and below it the ones that tasks are in, that own
 * a namespace of the tree, or that are between those.
 */
struct userns_node {
	unsigned int kid;
	unsigned int id;
	int fd;
	pid_t pid; /* a task in it, if any */
	struct userns_node *parent;
	struct userns_node *next;
	UsernsEntry *e;
};

static struct userns_node *userns_tree;

static struct userns_node *lookup_userns_node(unsigned int kid)
{
	struct userns_node *n;

	for (n = userns_tree; n != NULL; n = n->next)
		if (n->kid == kid)
			return n;

	return NULL;
}

/*
 * On dump with --nested-pidns: the user namespace that owns the mount
 * namespace @mntns, how many levels it is below the one of the root task
 * and its id in the images. Returns its fd, or -1 on error.
 */
int mnt_ns_owner(struct ns_id *mntns, int *level, unsigned int *userns_id)
{
	struct userns_node *n;
	struct stat st;
	int fd, ufd;

	fd = open_proc(mntns->ns_pid, "ns/mnt");
	if (fd < 0)
		return -1;
	ufd = ioctl(fd, NS_GET_USERNS);
	close(fd);
	if (ufd < 0) {
		pr_perror("Can't get the owner of mount namespace %u", mntns->id);
		return -1;
	}
	if (fstat(ufd, &st)) {
		pr_perror("Can't stat the owner of mount namespace %u", mntns->id);
		close(ufd);
		return -1;
	}

	n = lookup_userns_node(st.st_ino);
	if (!n) {
		pr_err("Mount namespace %u is owned by a user namespace out of the tree\n", mntns->id);
		close(ufd);
		return -1;
	}
	*userns_id = n->id;
	for (*level = 0; n->parent; n = n->parent)
		(*level)++;

	return ufd;
}

static struct userns_node *alloc_userns_node(int fd, unsigned int kid)
{
	struct userns_node *n;

	n = xzalloc(sizeof(*n));
	if (!n)
		return NULL;
	n->e = xmalloc(sizeof(*n->e));
	if (!n->e) {
		xfree(n);
		return NULL;
	}
	userns_entry__init(n->e);
	n->fd = fd;
	n->kid = kid;

	return n;
}

static void free_userns_node(struct userns_node *n)
{
	UsernsEntry *e = n->e;
	int i;

	close_safe(&n->fd);
	if (e->n_uid_map > 0)
		xfree(e->uid_map[0]);
	xfree(e->uid_map);
	if (e->n_gid_map > 0)
		xfree(e->gid_map[0]);
	xfree(e->gid_map);
	xfree(e->owned_pidns_ids);
	for (i = 0; i < e->n_owned_ns; i++)
		xfree(e->owned_ns[i]);
	xfree(e->owned_ns);
	xfree(e);
	xfree(n);
}

static void free_userns_tree(void)
{
	struct userns_node *n;

	while (userns_tree) {
		n = userns_tree;
		userns_tree = n->next;
		free_userns_node(n);
	}
}

/*
 * Find the node of the user namespace of @fd, adding it and the ones
 * between it and the tree. @fd is taken. *ret is NULL if the user
 * namespace is not nested in the one of the root task.
 */
static int add_userns_node(int fd, struct userns_node **ret)
{
	struct userns_node *chain = NULL, *last = NULL, *n;
	struct stat st;
	int pfd;

	while (1) {
		if (fstat(fd, &st)) {
			pr_perror("Can't stat a user namespace");
			close(fd);
			goto err;
		}

		n = lookup_userns_node(st.st_ino);
		if (n) {
			close(fd);
			break;
		}

		n = alloc_userns_node(fd, st.st_ino);
		if (!n) {
			close(fd);
			goto err;
		}
		if (last) {
			last->parent = n;
			last->next = n;
		} else
			chain = n;
		last = n;

		pfd = ioctl(fd, NS_GET_PARENT);
		if (pfd < 0) {
			if (errno != EPERM) {
				pr_perror("Can't get the parent of a user namespace");
				goto err;
			}
			/* The top one for criu, the tree is not above it */
			n = NULL;
			break;
		}
		fd = pfd;
	}

	if (!n) {
		while (chain) {
			n = chain;
			chain = n->next;
			free_userns_node(n);
		}
		*ret = NULL;
		return 0;
	}

	if (last) {
		last->parent = n;
		last->next = userns_tree;
		userns_tree = chain;
		n = chain;
	}
	*ret = n;
	return 0;
err:
	while (chain) {
		n = chain;
		chain = n->next;
		free_userns_node(n);
	}
	return -1;
}

/* Open a namespace of the tree by a task in it, -2 if it is not there */
static int open_tree_ns(struct ns_id *ns)
{
	struct stat st;
	int fd;

	fd = open_proc(ns->ns_pid, "ns/%s", ns->nd->str);
	if (fd < 0)
		return -1;

	if (fstat(fd, &st)) {
		pr_perror("Can't stat the %s namespace of %d", ns->nd->str, ns->ns_pid);
		close(fd);
		return -1;
	}

	if (st.st_ino != ns->kid) {
		close(fd);
		return -2;
	}

	return fd;
}

static int add_owned_ns(struct userns_node *n, struct ns_id *ns)
{
	UsernsEntry *e = n->e;

	if (ns->nd == &pid_ns_desc) {
		if (xrealloc_safe(&e->owned_pidns_ids, (e->n_owned_pidns_ids + 1) * sizeof(*e->owned_pidns_ids)))
			return -1;
		e->owned_pidns_ids[e->n_owned_pidns_ids++] = ns->id;
	} else {
		UsernsOwnedNs *o;

		if (xrealloc_safe(&e->owned_ns, (e->n_owned_ns + 1) * sizeof(*e->owned_ns)))
			return -1;
		o = xmalloc(sizeof(*o));
		if (!o)
			return -1;
		userns_owned_ns__init(o);
		o->type = (char *)ns->nd->str;
		o->id = ns->id;
		e->owned_ns[e->n_owned_ns++] = o;
	}

	return 0;
}

#define USERNS_MAP_BUF 16384

struct userns_info {
	unsigned int owner_uid;
	char uid_map[USERNS_MAP_BUF];
	char gid_map[USERNS_MAP_BUF];
	char setgroups[16];
};

static int read_self_file(const char *name, char *buf, size_t size)
{
	size_t len = 0;
	ssize_t ret;
	int fd;

	fd = openat(get_service_fd(PROC_FD_OFF), name, O_RDONLY);
	if (fd < 0) {
		pr_perror("Can't open %s", name);
		return -1;
	}

	while (len < size - 1) {
		ret = read(fd, buf + len, size - 1 - len);
		if (ret < 0) {
			pr_perror("Can't read %s", name);
			close(fd);
			return -1;
		}
		if (ret == 0)
			break;
		len += ret;
	}
	buf[len] = '\0';
	close(fd);

	return 0;
}

/*
 * Read the owner, the maps and setgroups of a nested user namespace as
 * seen from its parent: from a child of criu that enters the parent,
 * asks for the owner, then enters the user namespace itself, where
 * /proc/self/uid_map shows the map as seen from the parent. The user
 * namespace may have no task.
 */
static int read_nested_userns_info(struct userns_node *n, unsigned int criu_kid, struct userns_info *info)
{
	int status;
	pid_t pid;

	pid = fork();
	if (pid < 0) {
		pr_perror("Can't fork");
		return -1;
	}

	if (pid == 0) {
		if (n->parent->kid != criu_kid && setns(n->parent->fd, CLONE_NEWUSER)) {
			pr_perror("Can't enter the parent of user namespace %u", n->id);
			_exit(1);
		}
		if (ioctl(n->fd, NS_GET_OWNER_UID, &info->owner_uid)) {
			pr_perror("Can't get the owner of user namespace %u", n->id);
			_exit(1);
		}
		if (setns(n->fd, CLONE_NEWUSER)) {
			pr_perror("Can't enter user namespace %u", n->id);
			_exit(1);
		}
		if (read_self_file("self/uid_map", info->uid_map, sizeof(info->uid_map)) ||
		    read_self_file("self/gid_map", info->gid_map, sizeof(info->gid_map)) ||
		    read_self_file("self/setgroups", info->setgroups, sizeof(info->setgroups)))
			_exit(1);
		_exit(0);
	}

	if (waitpid(pid, &status, 0) != pid) {
		pr_perror("Can't wait for %d", pid);
		return -1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status)) {
		pr_err("Can't read user namespace %u\n", n->id);
		return -1;
	}

	return 0;
}

static int parse_id_map_buf(char *buf, UidGidExtent ***pb_exts)
{
	FILE *f;
	int ret;

	if (!buf[0]) {
		*pb_exts = NULL;
		return 0;
	}

	f = fmemopen(buf, strlen(buf), "r");
	if (!f) {
		pr_perror("Can't open an id map buffer");
		return -1;
	}
	ret = parse_id_map_file(f, pb_exts);
	fclose(f);

	return ret;
}

static int read_top_userns_info(struct userns_node *n, struct userns_info *info)
{
	FILE *f;

	if (ioctl(n->fd, NS_GET_OWNER_UID, &info->owner_uid)) {
		pr_perror("Can't get the owner of user namespace %u", n->id);
		return -1;
	}

	f = fopen_proc(n->pid, "setgroups");
	if (!f)
		return -1;
	if (!fgets(info->setgroups, sizeof(info->setgroups), f))
		info->setgroups[0] = '\0';
	fclose(f);

	return 0;
}

static int get_userns_info(struct userns_node *n, unsigned int criu_kid, struct userns_info *info)
{
	UsernsEntry *e = n->e;
	int ret;

	memset(info, 0, sizeof(*info));

	if (!n->parent) {
		if (read_top_userns_info(n, info))
			return -1;
		ret = parse_id_map(n->pid, "uid_map", &e->uid_map);
		if (ret < 0)
			return -1;
		e->n_uid_map = ret;
		ret = parse_id_map(n->pid, "gid_map", &e->gid_map);
		if (ret < 0)
			return -1;
		e->n_gid_map = ret;
	} else {
		if (read_nested_userns_info(n, criu_kid, info))
			return -1;
		ret = parse_id_map_buf(info->uid_map, &e->uid_map);
		if (ret < 0)
			return -1;
		e->n_uid_map = ret;
		ret = parse_id_map_buf(info->gid_map, &e->gid_map);
		if (ret < 0)
			return -1;
		e->n_gid_map = ret;
		e->has_parent_id = true;
		e->parent_id = n->parent->id;
	}

	e->has_owner_uid = true;
	e->owner_uid = info->owner_uid;

	if (!strncmp(info->setgroups, "allow", 5))
		e->setgroups_allowed = true;
	else if (!strncmp(info->setgroups, "deny", 4))
		e->setgroups_allowed = false;
	else {
		pr_err("Unknown setgroups of user namespace %u: %s\n", n->id, info->setgroups);
		return -1;
	}
	e->has_setgroups_allowed = true;

	return 0;
}

static char *id_map_str(char *str, const char *name, UidGidExtent **map, size_t n)
{
	size_t i;

	str = xstrcat(str, " %s", name);
	for (i = 0; str && i < n; i++)
		str = xstrcat(str, "%s %u %u %u", i ? ";" : "", map[i]->first, map[i]->lower_first, map[i]->count);
	if (str && !n)
		str = xstrcat(str, " -");

	return str;
}

static int show_userns_node(struct userns_node *n)
{
	UsernsEntry *e = n->e;
	char *str = NULL;
	size_t i;

	if (n->parent)
		str = xstrcat(str, "parent %u", n->parent->id);
	else
		str = xstrcat(str, "parent -");
	if (str)
		str = xstrcat(str, ", owner %u, setgroups %s,", e->owner_uid, e->setgroups_allowed ? "allow" : "deny");
	if (str)
		str = id_map_str(str, "uid_map", e->uid_map, e->n_uid_map);
	if (str)
		str = xstrcat(str, ",");
	if (str)
		str = id_map_str(str, "gid_map", e->gid_map, e->n_gid_map);
	if (str)
		str = xstrcat(str, ", owns");
	for (i = 0; str && i < e->n_owned_pidns_ids; i++)
		str = xstrcat(str, " pid %u", e->owned_pidns_ids[i]);
	for (i = 0; str && i < e->n_owned_ns; i++)
		str = xstrcat(str, " %s %u", e->owned_ns[i]->type, e->owned_ns[i]->id);
	if (!str)
		return -1;

	pr_info("User namespace %u: %s\n", n->id, str);
	xfree(str);

	return 0;
}

/*
 * With --nested-pidns, collect the tree of user namespaces and write a
 * userns image for every one. The image of the user namespace of the
 * root task, when it is not the one of criu, is written later by
 * dump_user_ns() as before, with the fields of the tree added. Run after
 * collect_pstree_ids().
 */
int collect_user_ns_tree(void)
{
	struct pstree_item *item;
	struct userns_node *top, *n;
	unsigned int criu_kid;
	struct userns_info *info;
	struct ns_id *ns;
	int fd, nested = 0, ret = -1;
	struct stat st;

	fd = open_proc(PROC_SELF, "ns/user");
	if (fd < 0)
		return -1;
	if (fstat(fd, &st)) {
		pr_perror("Can't stat the user namespace of criu");
		close(fd);
		return -1;
	}
	close(fd);
	criu_kid = st.st_ino;

	ns = lookup_ns_by_id(root_item->ids->user_ns_id, &user_ns_desc);
	if (!ns) {
		pr_err("Can't find the user namespace of the root task\n");
		return -1;
	}
	fd = open_tree_ns(ns);
	if (fd < 0) {
		pr_err("Can't open the user namespace of the root task\n");
		return -1;
	}
	top = alloc_userns_node(fd, ns->kid);
	if (!top) {
		close(fd);
		return -1;
	}
	top->id = ns->id;
	top->pid = root_item->pid->real;
	userns_tree = top;

	info = mmap(NULL, sizeof(*info), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (info == MAP_FAILED) {
		pr_perror("Can't map a buffer");
		return -1;
	}

	/* The user namespaces of the tasks */
	for (ns = ns_ids; ns != NULL; ns = ns->next) {
		if (ns->nd != &user_ns_desc || ns->kid == top->kid)
			continue;

		fd = open_tree_ns(ns);
		if (fd < 0) {
			pr_err("Can't open user namespace %u\n", ns->id);
			goto out;
		}
		if (add_userns_node(fd, &n))
			goto out;
		if (!n) {
			pr_info("User namespace %u is above the one of the root task\n", ns->id);
			continue;
		}
		n->id = ns->id;
		n->pid = ns->ns_pid;
	}

	/* The user namespaces of zombies, /proc shows them until they are reaped */
	for_each_pstree_item(item) {
		if (item->pid->state != TASK_DEAD)
			continue;

		fd = open_proc(item->pid->real, "ns/user");
		if (fd < 0)
			goto out;
		if (fstat(fd, &st)) {
			pr_perror("Can't stat the user namespace of zombie %d", item->pid->real);
			close(fd);
			goto out;
		}
		dmpi(item)->zombie_userns_kid = st.st_ino;
		if (add_userns_node(fd, &n))
			goto out;
		if (!n) {
			pr_err("Zombie %d is in a user namespace above the one of the root task\n", item->pid->real);
			goto out;
		}
	}

	/* The owners of the other namespaces */
	for (ns = ns_ids; ns != NULL; ns = ns->next) {
		int ofd;

		if (ns->nd == &user_ns_desc || !ns->kid)
			continue;

		fd = open_tree_ns(ns);
		if (fd == -2) {
			pr_warn("Can't open %s namespace %u to find its owner\n", ns->nd->str, ns->id);
			continue;
		}
		if (fd < 0)
			goto out;
		ofd = ioctl(fd, NS_GET_USERNS);
		close(fd);
		if (ofd < 0) {
			pr_perror("Can't get the owner of %s namespace %u", ns->nd->str, ns->id);
			goto out;
		}
		if (add_userns_node(ofd, &n))
			goto out;
		if (!n) {
			pr_info("The %s namespace %u is owned by a user namespace above the tree\n", ns->nd->str,
				ns->id);
			continue;
		}
		if (add_owned_ns(n, ns))
			goto out;
	}

	/* The ones between, with no task */
	for (n = userns_tree; n != NULL; n = n->next) {
		if (n->id)
			continue;
		n->id = ns_next_id++;
	}

	for_each_pstree_item(item)
		if (item->pid->state == TASK_DEAD)
			dmpi(item)->zombie_userns_id = lookup_userns_node(dmpi(item)->zombie_userns_kid)->id;

	for (n = userns_tree; n != NULL; n = n->next) {
		if (n != top)
			nested++;
		if (get_userns_info(n, criu_kid, info))
			goto out;
		if (show_userns_node(n))
			goto out;
	}

	for (n = userns_tree; n != NULL; n = n->next) {
		struct cr_img *img;

		if (n == top && (root_ns_mask & CLONE_NEWUSER)) {
			UsernsEntry *e = &userns_entry;

			/* dump_user_ns() writes it */
			e->has_owner_uid = true;
			e->owner_uid = n->e->owner_uid;
			e->has_setgroups_allowed = true;
			e->setgroups_allowed = n->e->setgroups_allowed;
			e->n_owned_pidns_ids = n->e->n_owned_pidns_ids;
			e->owned_pidns_ids = n->e->owned_pidns_ids;
			e->n_owned_ns = n->e->n_owned_ns;
			e->owned_ns = n->e->owned_ns;
			continue;
		}

		img = open_image(CR_FD_USERNS, O_DUMP, n->id);
		if (!img)
			goto out;
		ret = pb_write_one(img, n->e, PB_USERNS);
		close_image(img);
		if (ret < 0)
			goto out;
	}

	ret = 0;
	if (nested)
		pr_info("Dumped %d nested user namespaces\n", nested);
out:
	munmap(info, sizeof(*info));
	for (n = userns_tree; n != NULL; n = n->next)
		close_safe(&n->fd);
	return ret;
}

/*
 * Restore of the tree of user namespaces (the images of --nested-pidns).
 *
 * Before it forks the tasks, criu creates every user namespace nested below
 * the one of the root task, parents first. A helper in the parent user
 * namespace creates it with the euid of the owner, and criu writes setgroups,
 * uid_map and gid_map from the parent. The namespaces are kept in fdstore.
 *
 * The images have no gid for the owner, the kernel shows it nowhere. The
 * helper has gid 0 of the parent user namespace if that is mapped there, else
 * a gid the parent maps (see helper_gid()); the kernel refuses to create a
 * user namespace for a creator whose egid has no mapping in the parent. Else
 * it checks only the owner uid (for the capabilities of the parent in the
 * namespace and for the maps of an unprivileged owner).
 *
 * The tasks are all forked in the user namespace of the root task: clone3()
 * with set_tid needs CAP_SYS_ADMIN over the owner of every pid namespace level
 * it sets, and a task in a nested user namespace has no capability over the
 * levels above it. A pid namespace owned by a nested user namespace is
 * created by a helper inside that user namespace with unshare(), the parent
 * of its init enters it with setns() and forks the init with set_tid. A net
 * namespace owned by a nested user namespace is also created inside it. Each
 * task enters its user namespace at the end of its restore in criu, before
 * the restorer runs. The restorer then creates the threads. It can set the
 * tids only at the inner levels owned by the user namespace of the task, at
 * the other ones a helper of criu in that pid namespace sets ns_last_pid
 * before each thread is created (see rst_tid_cursors()).
 */
static bool userns_tree_images;

bool rst_has_nested_userns(void)
{
	return userns_tree_images;
}

static struct ns_id *rst_top_userns(void)
{
	return lookup_ns_by_id(root_item->ids->user_ns_id, &user_ns_desc);
}

static struct ns_id *rst_task_userns(struct pstree_item *item)
{
	struct ns_id *ns;

	if (!userns_tree_images || !item->ids)
		return NULL;

	ns = lookup_ns_by_id(item->ids->user_ns_id, &user_ns_desc);
	if (!ns || !ns->user.parent)
		return NULL;

	return ns;
}

/* The net namespace of the task is owned by a nested user namespace */
bool rst_net_ns_in_userns(struct pstree_item *item)
{
	struct ns_id *ns;

	if (!userns_tree_images || !item->ids || !item->ids->has_net_ns_id)
		return false;

	ns = lookup_ns_by_id(item->ids->net_ns_id, &net_ns_desc);
	return ns && ns->user_ns;
}

/*
 * The task is the init of a pid namespace owned by a nested user namespace,
 * and its parent forks it there with setns() (not as the init of a pid
 * namespace for children, which switch_pid_for_children() handles).
 */
bool rst_init_of_userns_pidns(struct pstree_item *item)
{
	struct ns_id *ns;

	if (!userns_tree_images || !item->ids || !item->parent || rst_own_pid(item) != INIT_PID ||
	    rst_in_pid_for_children(item))
		return false;

	ns = lookup_ns_by_id(item->ids->pid_ns_id, &pid_ns_desc);
	return ns && ns->user_ns && ns->pid.init_pid == vpid(item);
}

/* 1 if it is the image of a nested user namespace, 0 if not */
static int read_nested_userns_img(unsigned int id)
{
	struct cr_img *img;
	UsernsEntry *e;
	struct ns_id *ns;
	int ret;

	img = open_image(CR_FD_USERNS, O_RSTR, id);
	if (!img)
		return -1;
	ret = pb_read_one_eof(img, &e, PB_USERNS);
	close_image(img);
	if (ret <= 0)
		return ret;

	if (!e->has_parent_id) {
		userns_entry__free_unpacked(e, NULL);
		return 0;
	}

	if (!e->has_owner_uid || !e->has_setgroups_allowed) {
		pr_err("No owner or setgroups for user namespace %u in the images\n", id);
		userns_entry__free_unpacked(e, NULL);
		return -1;
	}

	ns = lookup_ns_by_id(id, &user_ns_desc);
	if (!ns) {
		/* No task is in it */
		ns = rst_new_ns_id(id, 0, &user_ns_desc, NS_OTHER);
		if (!ns) {
			userns_entry__free_unpacked(e, NULL);
			return -1;
		}
	}
	ns->user.e = e;

	return 1;
}

static int set_userns_owner(struct ns_id *userns, struct ns_desc *nd, unsigned int id)
{
	struct ns_id *ns;

	ns = lookup_ns_by_id(id, nd);
	if (!ns) {
		pr_err("No %s namespace %u of user namespace %u in the tree\n", nd->str, id, userns->id);
		return -1;
	}
	ns->user_ns = userns;

	return 0;
}

/*
 * Read the images of the user namespaces nested below the one of the root
 * task, link them to their parents and mark the namespaces they own. Called
 * from prepare_pstree(), after the tasks and their namespaces are read.
 */
int read_userns_tree(void)
{
	struct ns_id *top, *ns, *p;
	struct dirent *de;
	int dfd, n = 0, ret;
	size_t i;
	DIR *d;

	if (opts.stream)
		return 0;

	dfd = dup(get_service_fd(IMG_FD_OFF));
	if (dfd < 0) {
		pr_perror("Can't dup the images directory");
		return -1;
	}
	d = fdopendir(dfd);
	if (!d) {
		pr_perror("Can't open the images directory");
		close(dfd);
		return -1;
	}
	/*
	 * The dup()-ed fd shares its offset with IMG_FD_OFF, which may have been
	 * read to its end already (the image check of a template restore).
	 */
	rewinddir(d);

	while ((de = readdir(d))) {
		unsigned int id;
		int len = 0;

		if (sscanf(de->d_name, "userns-%u.img%n", &id, &len) != 1 || de->d_name[len])
			continue;
		ret = read_nested_userns_img(id);
		if (ret < 0) {
			closedir(d);
			return -1;
		}
		n += ret;
	}
	closedir(d);

	if (!n)
		return 0;

	userns_tree_images = true;

	top = rst_top_userns();
	if (!top) {
		pr_err("No user namespace for the root task\n");
		return -1;
	}

	for (ns = ns_ids; ns != NULL; ns = ns->next) {
		if (ns->nd != &user_ns_desc || ns == top)
			continue;

		if (!ns->user.e) {
			pr_err("No image for the nested user namespace %u\n", ns->id);
			return -1;
		}

		p = lookup_ns_by_id(ns->user.e->parent_id, &user_ns_desc);
		if (!p || (p != top && !p->user.e)) {
			pr_err("No parent user namespace %u for %u\n", ns->user.e->parent_id, ns->id);
			return -1;
		}
		ns->user.parent = p;
	}

	for (ns = ns_ids; ns != NULL; ns = ns->next) {
		unsigned int level = 0;

		if (ns->nd != &user_ns_desc || ns == top)
			continue;

		for (p = ns; p != top; p = p->user.parent) {
			/* The kernel nests 32 user namespaces at most */
			if (++level > 32) {
				pr_err("User namespace %u is not below the one of the root task\n", ns->id);
				return -1;
			}
		}
		ns->user.level = level;

		for (i = 0; i < ns->user.e->n_owned_pidns_ids; i++)
			if (set_userns_owner(ns, &pid_ns_desc, ns->user.e->owned_pidns_ids[i]))
				return -1;

		for (i = 0; i < ns->user.e->n_owned_ns; i++) {
			UsernsOwnedNs *o = ns->user.e->owned_ns[i];

			struct ns_desc *nd;

			if (!strcmp(o->type, "net"))
				nd = &net_ns_desc;
			else if (!strcmp(o->type, "uts"))
				nd = &uts_ns_desc;
			else if (!strcmp(o->type, "ipc"))
				nd = &ipc_ns_desc;
			else if (!strcmp(o->type, "mnt"))
				nd = &mnt_ns_desc;
			else {
				pr_err("Can't restore the %s namespace %u owned by the nested user namespace %u\n",
				       o->type, o->id, ns->id);
				return -1;
			}
			if (set_userns_owner(ns, nd, o->id))
				return -1;
		}

		pr_info("Nested user namespace %u: parent %u, level %u, owner %u, setgroups %s\n", ns->id,
			ns->user.parent->id, level, ns->user.e->owner_uid,
			ns->user.e->setgroups_allowed ? "allow" : "deny");
	}

	ns = lookup_ns_by_id(root_item->ids->pid_ns_id, &pid_ns_desc);
	if (ns && ns->user_ns) {
		pr_err("The pid namespace of the root task is owned by a nested user namespace\n");
		return -1;
	}

	return 0;
}

static int write_userns_setgroups(pid_t pid, bool allowed)
{
	int fd;

	/* A new user namespace has the setting of its parent */
	if (allowed)
		return 0;

	fd = open_proc_rw(pid, "setgroups");
	if (fd < 0)
		return -1;
	if (write(fd, "deny", 4) != 4) {
		pr_perror("Can't write setgroups of %d", pid);
		close(fd);
		return -1;
	}
	close(fd);

	return 0;
}

/* Run in the parent user namespace of @ns, @pid is in @ns */
static int write_nested_userns(struct ns_id *ns, pid_t pid, int fd)
{
	UsernsEntry *e = ns->user.e;
	uid_t owner;

	if (write_userns_setgroups(pid, e->setgroups_allowed))
		return -1;
	/* No map was written to it, e.g. a task unshared it and exited */
	if (e->n_uid_map && write_id_map(pid, e->uid_map, e->n_uid_map, "uid_map"))
		return -1;
	if (e->n_gid_map && write_id_map(pid, e->gid_map, e->n_gid_map, "gid_map"))
		return -1;

	if (ioctl(fd, NS_GET_OWNER_UID, &owner)) {
		pr_perror("Can't get the owner of user namespace %u", ns->id);
		return -1;
	}
	if (owner != e->owner_uid) {
		pr_err("User namespace %u has the owner %u, not %u\n", ns->id, owner, e->owner_uid);
		return -1;
	}

	return 0;
}

static int same_ns(int fd, int ofd)
{
	struct stat st, ost;

	if (fstat(fd, &st) || fstat(ofd, &ost)) {
		pr_perror("Can't stat a namespace");
		return -1;
	}

	return st.st_ino == ost.st_ino && st.st_dev == ost.st_dev;
}

/* Is @fd a child of the namespace @parent_fd? */
static int check_ns_parent(int fd, int parent_fd)
{
	int pfd, ret;

	pfd = ioctl(fd, NS_GET_PARENT);
	if (pfd < 0) {
		pr_perror("Can't get the parent of a namespace");
		return -1;
	}
	ret = same_ns(pfd, parent_fd);
	close(pfd);

	return ret;
}

/*
 * A gid mapped in the parent of @ns, for the helper that creates @ns when
 * gid 0 is not mapped there (e.g. Chrome maps only its own uid and gid,
 * "1000 1000 1"): the gid equal to the owner uid if the parent maps it,
 * else the first gid the parent maps. -1 if the parent has no gid map.
 */
static gid_t helper_gid(struct ns_id *ns)
{
	UsernsEntry *pe = ns->user.parent ? ns->user.parent->user.e : NULL;
	size_t i;

	if (!pe || !pe->n_gid_map)
		return (gid_t)-1;
	for (i = 0; i < pe->n_gid_map; i++)
		if (ns->user.e->owner_uid >= pe->gid_map[i]->first &&
		    ns->user.e->owner_uid - pe->gid_map[i]->first < pe->gid_map[i]->count)
			return ns->user.e->owner_uid;
	return pe->gid_map[0]->first;
}

/*
 * Create the user namespace @ns from a helper in its parent, the user
 * namespace of @parent_fd (or the one of criu if it is -1). Returns its fd.
 */
static int create_nested_userns(struct ns_id *ns, int parent_fd)
{
	UsernsEntry *e = ns->user.e;
	int ready[2], go[2], fd = -1, status, ret = -1, own = -1;
	sigset_t blockmask, oldmask;
	pid_t pid;
	char c = 0;

	/* The SIGCHLD handler of criu takes any exit of a child for an error */
	sigemptyset(&blockmask);
	sigaddset(&blockmask, SIGCHLD);
	if (sigprocmask(SIG_BLOCK, &blockmask, &oldmask)) {
		pr_perror("Can't block SIGCHLD");
		return -1;
	}

	if (pipe(ready)) {
		pr_perror("Can't make a pipe");
		goto out_mask;
	}
	if (pipe(go)) {
		pr_perror("Can't make a pipe");
		close(ready[0]);
		close(ready[1]);
		goto out_mask;
	}

	pid = fork();
	if (pid < 0) {
		pr_perror("Can't fork");
		goto out_pipes;
	}

	if (pid == 0) {
		close(ready[0]);
		close(go[1]);

		if (parent_fd >= 0 && setns(parent_fd, CLONE_NEWUSER)) {
			pr_perror("Can't enter the parent of user namespace %u", ns->id);
			_exit(1);
		}
		/* Keep the capabilities while the uids change */
		if (prctl(PR_SET_SECUREBITS, SECBIT_NO_SETUID_FIXUP, 0, 0, 0)) {
			pr_perror("Can't set SECBIT_NO_SETUID_FIXUP");
			_exit(1);
		}
		/* There is no owner gid in the images, see above */
		if (setresgid(0, 0, 0)) {
			gid_t gid = helper_gid(ns);

			if (errno != EINVAL || (gid != (gid_t)-1 && setresgid(gid, gid, gid))) {
				pr_perror("Can't set the gids");
				_exit(1);
			}
		}
		if (setresuid(e->owner_uid, e->owner_uid, e->owner_uid)) {
			pr_perror("Can't set the uids to the owner %u of user namespace %u", e->owner_uid, ns->id);
			_exit(1);
		}
		/* So that the parent can open our /proc files to write the maps */
		if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0)) {
			pr_perror("Can't set PR_SET_DUMPABLE");
			_exit(1);
		}
		if (unshare(CLONE_NEWUSER)) {
			pr_perror("Can't create user namespace %u", ns->id);
			_exit(1);
		}
		if (write(ready[1], &c, 1) != 1 || read(go[0], &c, 1) != 1)
			_exit(1);
		_exit(c == 'g' ? 0 : 1);
	}

	close(ready[1]);
	ready[1] = -1;
	close(go[0]);
	go[0] = -1;

	if (read(ready[0], &c, 1) != 1) {
		pr_err("The helper could not create user namespace %u\n", ns->id);
		goto out_wait;
	}

	fd = open_proc(pid, "ns/user");
	if (fd < 0)
		goto out_wait;

	if (parent_fd < 0) {
		if (write_nested_userns(ns, pid, fd))
			goto out_wait;
	} else {
		pid_t writer;

		writer = fork();
		if (writer < 0) {
			pr_perror("Can't fork");
			goto out_wait;
		}
		if (writer == 0) {
			if (setns(parent_fd, CLONE_NEWUSER)) {
				pr_perror("Can't enter the parent of user namespace %u", ns->id);
				_exit(1);
			}
			_exit(write_nested_userns(ns, pid, fd) ? 1 : 0);
		}
		if (waitpid(writer, &status, 0) != writer || !WIFEXITED(status) || WEXITSTATUS(status)) {
			pr_err("Can't write the maps of user namespace %u\n", ns->id);
			goto out_wait;
		}
	}

	if (parent_fd < 0) {
		own = open_proc(PROC_SELF, "ns/user");
		if (own < 0)
			goto out_wait;
	}
	if (check_ns_parent(fd, parent_fd < 0 ? own : parent_fd) != 1) {
		pr_err("User namespace %u is not a child of its parent\n", ns->id);
		goto out_wait;
	}

	c = 'g';
	if (write(go[1], &c, 1) != 1) {
		pr_perror("Can't wake the helper");
		goto out_wait;
	}
	ret = 0;
out_wait:
	if (go[1] >= 0)
		close(go[1]);
	go[1] = -1;
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status))
		ret = -1;
out_pipes:
	close_safe(&ready[0]);
	close_safe(&ready[1]);
	close_safe(&go[0]);
	close_safe(&go[1]);
out_mask:
	sigprocmask(SIG_SETMASK, &oldmask, NULL);
	close_safe(&own);
	if (ret) {
		close_safe(&fd);
		return -1;
	}

	return fd;
}

static int prepare_pidns_cursors(void);
static int start_pidns_cursord(void);

/*
 * Create the user namespaces nested below the one of the root task, parents
 * first. Called by criu before it forks the root task if the root task is
 * in the user namespace of criu (@before_root), else once the root task is
 * there and its maps are written.
 */
int prepare_userns_tree(bool before_root)
{
	struct ns_id *top, *ns;
	unsigned int level, max_level = 0;
	int top_fd = -1;

	if (!userns_tree_images)
		return 0;

	if (before_root == !!(root_ns_mask & CLONE_NEWUSER))
		return 0;

	top = rst_top_userns();
	if (root_ns_mask & CLONE_NEWUSER) {
		top_fd = open_proc(root_item->pid->real, "ns/user");
		if (top_fd < 0)
			return -1;
	}

	for (ns = ns_ids; ns != NULL; ns = ns->next)
		if (ns->nd == &user_ns_desc && ns != top && ns->user.level > max_level)
			max_level = ns->user.level;

	for (level = 1; level <= max_level; level++) {
		for (ns = ns_ids; ns != NULL; ns = ns->next) {
			int parent_fd, fd;

			if (ns->nd != &user_ns_desc || ns == top || ns->user.level != level)
				continue;

			if (ns->user.parent == top)
				parent_fd = top_fd < 0 ? -1 : dup(top_fd);
			else
				parent_fd = fdstore_get(ns->user.parent->user.nsfd_id);
			if (parent_fd < 0 && (ns->user.parent != top || top_fd >= 0)) {
				pr_err("Can't get the parent of user namespace %u\n", ns->id);
				goto err;
			}

			fd = create_nested_userns(ns, parent_fd);
			close_safe(&parent_fd);
			if (fd < 0)
				goto err;

			ns->user.nsfd_id = fdstore_add(fd);
			close(fd);
			if (ns->user.nsfd_id < 0)
				goto err;

			pr_info("Created user namespace %u (parent %u, owner %u)\n", ns->id, ns->user.parent->id,
				ns->user.e->owner_uid);
		}
	}

	close_safe(&top_fd);

	if (prepare_pidns_cursors())
		return -1;

	return start_pidns_cursord();
err:
	close_safe(&top_fd);
	return -1;
}

#ifndef PIDFD_GET_PID_FOR_CHILDREN_NAMESPACE
#define PIDFS_IOCTL_MAGIC		     0xFF
#define PIDFD_GET_PID_FOR_CHILDREN_NAMESPACE _IO(PIDFS_IOCTL_MAGIC, 6)
#endif

#ifndef __NR_pidfd_open
#define __NR_pidfd_open 434
#endif

struct userns_ns_arg {
	int userns_fd; /* -1: the user namespace of the caller */
	int ns_fd;
	unsigned long cflag;
	const char *name;
};

/*
 * Run with call_in_child_process(): enter the user namespace and create the
 * namespace there. The fd table is shared with the caller.
 */
static int do_create_ns_in_userns(void *_arg)
{
	struct userns_ns_arg *arg = _arg;
	int pidfd;

	if (arg->userns_fd >= 0 && setns(arg->userns_fd, CLONE_NEWUSER)) {
		pr_perror("Can't enter a nested user namespace");
		return 1;
	}

	if (unshare(arg->cflag)) {
		pr_perror("Can't create a namespace in a nested user namespace");
		return 1;
	}

	if (arg->cflag != CLONE_NEWPID) {
		arg->ns_fd = open_proc(PROC_SELF, "ns/%s", arg->name);
		return arg->ns_fd < 0;
	}

	/*
	 * The new pid namespace has no init, /proc has no link for it yet.
	 * The pidfd ioctl gives it.
	 */
	pidfd = syscall(__NR_pidfd_open, getpid(), 0);
	if (pidfd < 0) {
		pr_perror("Can't open a pidfd");
		return 1;
	}
	arg->ns_fd = ioctl(pidfd, PIDFD_GET_PID_FOR_CHILDREN_NAMESPACE, 0);
	if (arg->ns_fd < 0)
		pr_perror("Can't get the pid namespace for children");
	close(pidfd);

	return arg->ns_fd < 0;
}

/*
 * Create a namespace owned by the nested user namespace of @ns, or by the
 * user namespace of the caller if it has none, returns its fd
 */
static int create_ns_in_userns(struct ns_id *ns, unsigned long cflag)
{
	struct userns_ns_arg arg = { .ns_fd = -1, .cflag = cflag, .name = ns->nd->str };
	unsigned int owner_id = ns->user_ns ? ns->user_ns->id : 0;
	int owner, ret, ufd;

	if (ns->user_ns)
		arg.userns_fd = fdstore_get(ns->user_ns->user.nsfd_id);
	else
		arg.userns_fd = -1;
	ufd = ns->user_ns ? arg.userns_fd : open_proc(PROC_SELF, "ns/user");
	if (ufd < 0)
		return -1;

	ret = call_in_child_process(do_create_ns_in_userns, &arg);
	if (ret || arg.ns_fd < 0) {
		pr_err("Can't create %s namespace %u in user namespace %u\n", ns->nd->str, ns->id, owner_id);
		close(ufd);
		close_safe(&arg.ns_fd);
		return -1;
	}

	owner = ioctl(arg.ns_fd, NS_GET_USERNS);
	if (owner < 0) {
		pr_perror("Can't get the owner of %s namespace %u", ns->nd->str, ns->id);
		ret = -1;
	} else {
		ret = same_ns(owner, ufd) == 1 ? 0 : -1;
		close(owner);
		if (ret)
			pr_err("The %s namespace %u is not owned by user namespace %u\n", ns->nd->str, ns->id,
			       owner_id);
	}
	close(ufd);
	if (ret) {
		close(arg.ns_fd);
		return -1;
	}

	return arg.ns_fd;
}

/*
 * Make the pid namespace @ns, owned by a nested user namespace and nested in
 * the pid namespace of the caller, the pid namespace for children of the
 * caller. Its init is the next task the caller forks. The caller holds the
 * last_pid lock, a helper with a free pid is forked here.
 */
int enter_pid_ns_in_userns(struct ns_id *ns)
{
	int fd, own, ret;

	fd = create_ns_in_userns(ns, CLONE_NEWPID);
	if (fd < 0)
		return -1;

	own = open_proc(PROC_SELF, "ns/pid");
	if (own < 0) {
		close(fd);
		return -1;
	}
	ret = check_ns_parent(fd, own);
	close(own);
	/*
	 * The init forked next has pid 1 like the caller may have: it must not
	 * get the cached /proc/self of the caller.
	 */
	close_pid_proc();
	if (ret != 1) {
		pr_err("Pid namespace %u is not nested in the one of %d\n", ns->id, getpid());
		close(fd);
		return -1;
	}

	ret = setns(fd, CLONE_NEWPID);
	if (ret)
		pr_perror("Can't enter pid namespace %u", ns->id);
	close(fd);

	pr_info("Created pid namespace %u in user namespace %u\n", ns->id, ns->user_ns->id);
	return ret;
}

/* A mount namespace owned by a nested user namespace, copied from the one of the caller */
int create_mnt_ns_in_userns(struct ns_id *ns)
{
	int fd;

	fd = create_ns_in_userns(ns, CLONE_NEWNS);
	if (fd >= 0)
		pr_info("Created mount namespace %u in user namespace %u\n", ns->id, ns->user_ns->id);

	return fd;
}

/* A net namespace owned by a nested user namespace, returns its fd */
int create_net_ns_in_userns(struct ns_id *ns)
{
	int fd;

	fd = create_ns_in_userns(ns, CLONE_NEWNET);
	if (fd >= 0)
		pr_info("Created net namespace %u in user namespace %u\n", ns->id, ns->user_ns->id);

	return fd;
}

/*
 * The uts and ipc namespaces of tasks other than the ones of the root task,
 * on restore of --nested-pidns images. criu creates them in their owner,
 * fills them from their images and pins them in fdstore, with the ones of
 * the root task. Every task enters its own with setns() before it forks
 * its children and before it enters its user namespace.
 */
static bool rst_nested_uts_ipc(struct ns_id *ns)
{
	if (!root_item->ids)
		return false;
	if (ns->nd == &uts_ns_desc)
		return root_item->ids->has_uts_ns_id && ns->id != root_item->ids->uts_ns_id;
	if (ns->nd == &ipc_ns_desc)
		return root_item->ids->has_ipc_ns_id && ns->id != root_item->ids->ipc_ns_id;
	return false;
}

bool rst_nested_uts_ipc_ns(void)
{
	struct ns_id *ns;

	for (ns = ns_ids; ns != NULL; ns = ns->next)
		if (rst_nested_uts_ipc(ns))
			return true;

	return false;
}

/* The uid (or gid) @id of @ns as seen from the user namespace of the root task */
static int top_userns_id(struct ns_id *ns, unsigned int id, bool uid, unsigned int *ret)
{
	for (; ns->user.parent; ns = ns->user.parent) {
		UsernsEntry *e = ns->user.e;
		UidGidExtent **map = uid ? e->uid_map : e->gid_map;
		size_t i, n = uid ? e->n_uid_map : e->n_gid_map;

		for (i = 0; i < n; i++) {
			if (id >= map[i]->first && id - map[i]->first < map[i]->count) {
				id = map[i]->lower_first + (id - map[i]->first);
				break;
			}
		}
		if (i == n)
			return -1;
	}

	*ret = id;
	return 0;
}

/* The uid (or gid) @id seen from the user namespace of the root task, as seen from @ns */
int userns_id_from_top(struct ns_id *ns, unsigned int id, bool uid, unsigned int *ret)
{
	UidGidExtent **map;
	size_t i, n;

	if (!ns->user.parent) {
		*ret = id;
		return 0;
	}

	if (userns_id_from_top(ns->user.parent, id, uid, &id))
		return -1;

	map = uid ? ns->user.e->uid_map : ns->user.e->gid_map;
	n = uid ? ns->user.e->n_uid_map : ns->user.e->n_gid_map;
	for (i = 0; i < n; i++) {
		if (id >= map[i]->lower_first && id - map[i]->lower_first < map[i]->count) {
			*ret = map[i]->first + (id - map[i]->lower_first);
			return 0;
		}
	}

	return -1;
}

struct fill_ns_arg {
	struct ns_id *ns;
	int fd;
};

/* Run with call_in_child_process(): restore the namespace from its image */
static int fill_uts_ipc_ns(void *_arg)
{
	struct fill_ns_arg *arg = _arg;
	struct ns_id *ns = arg->ns;

	if (setns(arg->fd, ns->nd->cflag)) {
		pr_perror("Can't enter %s namespace %u", ns->nd->str, ns->id);
		return 1;
	}

	/*
	 * Only root of the owner of an ipc namespace (by its euid) can write
	 * most of its sysctls. Keep the capabilities. The uts sysctls want
	 * the euid 0 of criu.
	 */
	if (ns->nd == &ipc_ns_desc && ns->user_ns) {
		unsigned int uid, gid;

		if (top_userns_id(ns->user_ns, 0, true, &uid) || top_userns_id(ns->user_ns, 0, false, &gid)) {
			pr_err("Root of user namespace %u is not mapped\n", ns->user_ns->id);
			return 1;
		}
		if (prctl(PR_SET_SECUREBITS, SECBIT_NO_SETUID_FIXUP, 0, 0, 0) || setresgid(-1, gid, -1) ||
		    setresuid(-1, uid, -1)) {
			pr_perror("Can't take the ids of root of user namespace %u", ns->user_ns->id);
			return 1;
		}
	}

	if (ns->nd == &uts_ns_desc)
		return prepare_utsns(ns->id) ? 1 : 0;

	return prepare_ipc_ns(ns->id) ? 1 : 0;
}

/* Called by the root task, after it has restored its own namespaces */
int prepare_nested_uts_ipc_ns(void)
{
	struct ns_id *ns;

	if (!rst_nested_uts_ipc_ns())
		return 0;

	for (ns = ns_ids; ns != NULL; ns = ns->next) {
		struct fill_ns_arg arg = { .ns = ns };
		int fd;

		if (ns->nd != &uts_ns_desc && ns->nd != &ipc_ns_desc)
			continue;

		if (!rst_nested_uts_ipc(ns)) {
			/* The one of the root task, for the tasks to go back to it */
			fd = open_proc(PROC_SELF, "ns/%s", ns->nd->str);
		} else {
			fd = create_ns_in_userns(ns, ns->nd->cflag);
			if (fd >= 0) {
				arg.fd = fd;
				if (call_in_child_process(fill_uts_ipc_ns, &arg)) {
					pr_err("Can't restore %s namespace %u\n", ns->nd->str, ns->id);
					close(fd);
					return -1;
				}
				pr_info("Created %s namespace %u in user namespace %u\n", ns->nd->str, ns->id,
					ns->user_ns ? ns->user_ns->id : 0);
			}
		}
		if (fd < 0)
			return -1;

		ns->uts_ipc.nsfd_id = fdstore_add(fd);
		close(fd);
		if (ns->uts_ipc.nsfd_id < 0)
			return -1;
	}

	return 0;
}

static int enter_uts_ipc_ns(struct ns_desc *nd, unsigned int id)
{
	struct ns_id *ns;
	int fd, ret;

	ns = lookup_ns_by_id(id, nd);
	if (!ns) {
		pr_err("No %s namespace %u\n", nd->str, id);
		return -1;
	}

	fd = fdstore_get(ns->uts_ipc.nsfd_id);
	if (fd < 0)
		return -1;
	ret = setns(fd, nd->cflag);
	if (ret)
		pr_perror("Can't enter %s namespace %u", nd->str, id);
	close(fd);

	return ret;
}

/* A task enters its uts and ipc namespaces */
int restore_task_uts_ipc_ns(struct pstree_item *item)
{
	if (!item->ids || !rst_nested_uts_ipc_ns())
		return 0;

	if (item->ids->has_uts_ns_id && enter_uts_ipc_ns(&uts_ns_desc, item->ids->uts_ns_id))
		return -1;
	if (item->ids->has_ipc_ns_id && enter_uts_ipc_ns(&ipc_ns_desc, item->ids->ipc_ns_id))
		return -1;

	return 0;
}

/* @gid of @ns as seen from the user namespace of the root task */
static int top_userns_gid(struct ns_id *ns, gid_t gid, gid_t *ret)
{
	return top_userns_id(ns, gid, false, ret);
}

/*
 * Set the groups of a task before it enters its nested user namespace, where
 * the restorer can't: in a user namespace with setgroups denied (or below
 * one), and for a task without groups (the restorer does not set an empty
 * list). They are set as seen from the user namespace of the root task: as
 * dumped from there (top_groups), else translated, if all of them are
 * mapped there. In groups, the image has the overflow gid for a group that
 * is not mapped in the user namespace of the task, it is taken as is. The
 * restorer then sees the groups it wants and does not set them.
 */
static int restore_userns_groups(struct ns_id *userns, CredsEntry *ce)
{
	struct ns_id *ns;
	gid_t *groups;
	size_t i;
	int ret;

	if (!ce)
		return 0;

	if (ce->n_top_groups) {
		ret = setgroups(ce->n_top_groups, ce->top_groups);
		if (ret)
			pr_perror("Can't set the groups before entering user namespace %u", userns->id);
		return ret;
	}

	for (ns = userns; ns->user.parent; ns = ns->user.parent)
		if (!ns->user.e->setgroups_allowed)
			break;
	if (!ns->user.parent && ce->n_groups)
		return 0;

	groups = xmalloc(sizeof(*groups) * (ce->n_groups ?: 1));
	if (!groups)
		return -1;

	for (i = 0; i < ce->n_groups; i++) {
		if (top_userns_gid(userns, ce->groups[i], &groups[i])) {
			pr_warn("Group %u of user namespace %u is not mapped, the groups are not set\n", ce->groups[i],
				userns->id);
			xfree(groups);
			return 0;
		}
	}

	ret = setgroups(ce->n_groups, groups);
	if (ret)
		pr_perror("Can't set the groups before entering user namespace %u", userns->id);
	xfree(groups);

	return ret;
}

/* Called by a task in a nested user namespace before it enters it */
int restore_task_userns_groups(struct pstree_item *item, CredsEntry *ce)
{
	struct ns_id *ns;

	ns = rst_task_userns(item);
	if (!ns)
		return 0;

	return restore_userns_groups(ns, ce);
}

static bool same_groups(CredsEntry *ce)
{
	gid_t groups[NGROUPS_MAX];
	int n, i;

	n = getgroups(NGROUPS_MAX, groups);
	if (n != ce->n_groups)
		return false;
	for (i = 0; i < n; i++)
		if (groups[i] != ce->groups[i])
			return false;

	return true;
}

/*
 * A zombie dumped with --nested-pidns gets its credentials back and enters
 * its user namespace before it exits. The ids are as seen from the user
 * namespace of the root task, where the zombie is forked: they are set
 * first, keeping the capabilities, then the zombie enters its user
 * namespace, which gives it every capability there, then the capability
 * sets are set.
 */
int restore_zombie_creds(TaskCoreEntry *tc)
{
	struct __user_cap_data_struct data[_LINUX_CAPABILITY_U32S_3];
	struct __user_cap_header_struct hdr = {
		.version = _LINUX_CAPABILITY_VERSION_3,
	};
	CredsEntry *ce = tc->zombie_creds;
	struct ns_id *ns = NULL;
	int i;

	if (!ce)
		return 0;

	if (ce->n_cap_inh != CR_CAP_SIZE || ce->n_cap_prm != CR_CAP_SIZE || ce->n_cap_eff != CR_CAP_SIZE ||
	    ce->n_cap_bnd != CR_CAP_SIZE) {
		pr_err("Bad capabilities of a zombie in the images\n");
		return -1;
	}

	if (tc->has_zombie_user_ns_id) {
		ns = lookup_ns_by_id(tc->zombie_user_ns_id, &user_ns_desc);
		if (!ns) {
			pr_err("No user namespace %u for the zombie\n", tc->zombie_user_ns_id);
			return -1;
		}
	}

	if (!same_groups(ce) && setgroups(ce->n_groups, ce->groups)) {
		pr_perror("Can't set the groups of the zombie");
		return -1;
	}

	/* Keep the capabilities while the uids change */
	if (prctl(PR_SET_SECUREBITS, SECBIT_NO_SETUID_FIXUP, 0, 0, 0)) {
		pr_perror("Can't set SECBIT_NO_SETUID_FIXUP");
		return -1;
	}
	if (setresgid(ce->gid, ce->egid, ce->sgid) || setfsgid(ce->fsgid) < 0 ||
	    setresuid(ce->uid, ce->euid, ce->suid) || setfsuid(ce->fsuid) < 0) {
		pr_perror("Can't set the ids of the zombie");
		return -1;
	}

	if (ns && ns->user.parent) {
		int fd, ret;

		fd = fdstore_get(ns->user.nsfd_id);
		if (fd < 0)
			return -1;
		ret = setns(fd, CLONE_NEWUSER);
		close(fd);
		if (ret) {
			pr_perror("Can't enter user namespace %u", ns->id);
			return -1;
		}
	}

	for (i = 0; i < CR_CAP_SIZE * 32; i++) {
		if (ce->cap_bnd[i / 32] & (1U << (i % 32)))
			continue;
		if (prctl(PR_CAPBSET_DROP, i, 0, 0, 0) && errno != EINVAL) {
			pr_perror("Can't drop capability %d from the bounding set", i);
			return -1;
		}
	}

	if (prctl(PR_SET_SECUREBITS, ce->secbits, 0, 0, 0)) {
		pr_perror("Can't set the securebits of the zombie");
		return -1;
	}

	for (i = 0; i < CR_CAP_SIZE; i++) {
		data[i].effective = ce->cap_eff[i];
		data[i].permitted = ce->cap_prm[i];
		data[i].inheritable = ce->cap_inh[i];
	}
	if (capset(&hdr, data)) {
		pr_perror("Can't set the capabilities of the zombie");
		return -1;
	}

	return 0;
}

/* Called at the end of the restore of a task in criu, before the restorer */
int restore_task_userns(struct pstree_item *item)
{
	struct ns_id *ns;
	int fd, ret;

	ns = rst_task_userns(item);
	if (!ns)
		return 0;

	fd = fdstore_get(ns->user.nsfd_id);
	if (fd < 0)
		return -1;

	ret = setns(fd, CLONE_NEWUSER);
	if (ret)
		pr_perror("Can't enter user namespace %u", ns->id);
	else
		pr_info("Entered user namespace %u\n", ns->id);
	close(fd);

	return ret;
}

/* @desc is @ns or nested below it */
static bool userns_below(struct ns_id *desc, struct ns_id *ns)
{
	for (; desc != NULL; desc = desc->user.parent)
		if (desc == ns)
			return true;

	return false;
}

/*
 * A task in a nested user namespace can set its tids with clone3() only at
 * the pid namespace levels owned by its user namespace or one below it, and
 * set_tid holds the innermost levels. Returns how many levels from the
 * innermost one it can set, or -1 if it can set them all. For the other
 * levels (set_tid index i), @slots[i] is the ns_last_pid helper slot, or -1
 * if there is no helper yet.
 */
int rst_tid_cursors(struct pstree_item *item, int *slots)
{
	struct ns_id *userns, *ns;
	int i, nr, inner = 0;

	userns = rst_task_userns(item);
	if (!userns)
		return -1;

	nr = rst_pidns_level(item) + 1;
	ns = lookup_ns_by_id(item->ids->pid_ns_id, &pid_ns_desc);
	for (i = 0; i < nr; i++) {
		BUG_ON(!ns);
		if (inner == i && userns_below(ns->user_ns, userns))
			inner++;
		else
			slots[i] = ns->pid.cursor - 1;
		ns = ns->pid.parent;
	}

	return inner;
}

static bool rst_id_used(pid_t id)
{
	struct pstree_item *item;
	int l, t;

	for_each_pstree_item(item) {
		if (item->pgid == id || item->sid == id)
			return true;
		for (l = 0; l <= rst_pidns_level(item); l++) {
			if (rst_pid_at(item, l) == id)
				return true;
			for (t = 0; t < item->nr_threads; t++)
				if (rst_tid_at(item, t, l) == id)
					return true;
		}
	}

	return false;
}

/* The kernel never gives the pids below it to tasks other than the first ones */
#define CURSOR_MIN_PID 300

static pid_t pidns_cursord_pid;

/* Give a ns_last_pid helper to every pid namespace where a restorer needs one */
static int prepare_pidns_cursors(void)
{
	int slots[MAX_PID_NS_LEVELS], i, nr, inner, fd;
	struct pstree_item *item;
	pid_t pid_max = 0, cand;
	char buf[32];
	ssize_t len;

	for_each_pstree_item(item) {
		struct ns_id *ns;

		if (item->pid->state == TASK_DEAD || item->nr_threads < 2)
			continue;

		inner = rst_tid_cursors(item, slots);
		if (inner < 0)
			continue;

		nr = rst_pidns_level(item) + 1;
		ns = lookup_ns_by_id(item->ids->pid_ns_id, &pid_ns_desc);
		for (i = 0; i < nr; i++, ns = ns->pid.parent) {
			struct pidns_cursor *c;

			if (i < inner || ns->pid.cursor)
				continue;

			if (task_entries->nr_pidns_cursors == MAX_PIDNS_CURSORS) {
				pr_err("Too many pid namespaces need a ns_last_pid helper\n");
				return -1;
			}

			if (!pid_max) {
				fd = open_proc(PROC_GEN, "sys/kernel/pid_max");
				if (fd < 0)
					return -1;
				len = read(fd, buf, sizeof(buf) - 1);
				close(fd);
				if (len <= 0) {
					pr_perror("Can't read pid_max");
					return -1;
				}
				buf[len] = 0;
				pid_max = atoi(buf);
				cand = pid_max - 1;
			}

			/* A pid that no task of the images has at any level */
			while (cand > CURSOR_MIN_PID && rst_id_used(cand))
				cand--;
			if (cand <= CURSOR_MIN_PID) {
				pr_err("No free pid for a ns_last_pid helper\n");
				return -1;
			}

			c = &task_entries->pidns_cursors[task_entries->nr_pidns_cursors];
			memset(c, 0, sizeof(*c));
			c->helper_pid = cand--;
			c->nr_levels = ns->pid.level + 1;
			ns->pid.cursor = ++task_entries->nr_pidns_cursors;
			pr_info("Pid namespace %u gets a ns_last_pid helper (slot %d, pid %d)\n", ns->id,
				ns->pid.cursor - 1, c->helper_pid);
		}
	}

	return 0;
}


struct pidns_cursord_req {
	int slot; /* -1 to stop */
};

static int pidns_cursor_helper(void *arg)
{
	struct pidns_cursor *c = arg;
	uint32_t seen = 0;
	char buf[32];
	int fd;

	if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0)) {
		pr_perror("Can't set the parent death signal");
		goto err;
	}
	if (getpid() != c->helper_pid) {
		pr_err("The ns_last_pid helper has pid %d, not %d\n", getpid(), c->helper_pid);
		goto err;
	}
	fd = open_proc_rw(PROC_GEN, "sys/kernel/ns_last_pid");
	if (fd < 0)
		goto err;

	futex_set_and_wake(&c->ready, 1);

	while (1) {
		ssize_t len;

		futex_wait_while_eq(&c->req, seen);
		seen = futex_get(&c->req);

		c->ret = -1;
		if (c->op == PIDNS_CURSOR_SET) {
			len = snprintf(buf, sizeof(buf), "%d", c->value);
			if (lseek(fd, 0, SEEK_SET) == 0 && write(fd, buf, len) == len)
				c->ret = 0;
		} else if (c->op == PIDNS_CURSOR_CHECK) {
			len = lseek(fd, 0, SEEK_SET) == 0 ? read(fd, buf, sizeof(buf) - 1) : -1;
			if (len > 0) {
				buf[len] = 0;
				c->ret = atoi(buf) == c->value ? 0 : -1;
			}
		}
		futex_set_and_wake(&c->ack, seen);
	}
err:
	futex_set_and_wake(&c->ready, 2);
	return 1;
}

/*
 * A daemon of criu that forks the ns_last_pid helpers, each one in its pid
 * namespace with clone3(), as asked by the init of the namespace. It runs
 * until stop_pidns_cursord().
 */
static int pidns_cursord(int sk)
{
	pid_t helpers[MAX_PIDNS_CURSORS];
	bool started[MAX_PIDNS_CURSORS] = {};
	int own, n = 0, ret = 0, i;

	signal(SIGCHLD, SIG_DFL);
	if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0)) {
		pr_perror("Can't set the parent death signal");
		return 1;
	}

	own = open("/proc/self/ns/pid", O_RDONLY);
	if (own < 0) {
		pr_perror("Can't open the pid namespace");
		return 1;
	}

	while (1) {
		struct pidns_cursord_req req;
		pid_t set_tid[MAX_PID_NS_LEVELS];
		struct pidns_cursor *c;
		pid_t pid;
		int fd = -1;

		if (recv_fds(sk, &fd, 1, &req, sizeof(req))) {
			pr_err("pidns: can't receive a request\n");
			ret = 1;
			break;
		}
		if (req.slot < 0) {
			close_safe(&fd);
			break;
		}
		if (req.slot >= task_entries->nr_pidns_cursors) {
			close_safe(&fd);
			ret = 1;
			break;
		}
		/* criu and the init of the namespace may both ask for it */
		if (started[req.slot]) {
			close_safe(&fd);
			continue;
		}
		started[req.slot] = true;
		c = &task_entries->pidns_cursors[req.slot];

		if (setns(fd, CLONE_NEWPID)) {
			pr_perror("pidns: can't enter a pid namespace");
			close(fd);
			futex_set_and_wake(&c->ready, 2);
			continue;
		}
		close(fd);

		for (i = 0; i < c->nr_levels; i++)
			set_tid[i] = c->helper_pid;
		pid = clone3_with_pids_noasan(pidns_cursor_helper, c, 0, SIGCHLD, set_tid, c->nr_levels);
		if (pid < 0) {
			pr_perror("pidns: can't fork the ns_last_pid helper %d", c->helper_pid);
			futex_set_and_wake(&c->ready, 2);
		} else {
			helpers[n++] = pid;
			pr_info("pidns: ns_last_pid helper %d (slot %d)\n", pid, req.slot);
		}

		if (setns(own, CLONE_NEWPID)) {
			pr_perror("pidns: can't go back to the own pid namespace");
			ret = 1;
			break;
		}
	}

	for (i = 0; i < n; i++)
		kill(helpers[i], SIGKILL);
	for (i = 0; i < n; i++)
		waitpid(helpers[i], NULL, 0);
	close(own);

	return ret;
}

static int send_pidns_cursord(int slot, int fd)
{
	struct pidns_cursord_req req = { .slot = slot };
	int sk, ret;

	sk = fdstore_get(task_entries->pidns_cursord_sk_id);
	if (sk < 0)
		return -1;
	ret = send_fds(sk, NULL, 0, &fd, 1, &req, sizeof(req));
	close(sk);
	if (ret)
		pr_err("Can't send a request to the pid namespace daemon\n");

	return ret ? -1 : 0;
}

/* Ask for the ns_last_pid helper of the pid namespace of @pid, if it needs one */
static int request_pidns_cursor_of(struct ns_id *ns, pid_t pid)
{
	int fd, ret;

	if (!ns || !ns->pid.cursor)
		return 0;

	fd = open_proc(pid, "ns/pid");
	if (fd < 0)
		return -1;
	ret = send_pidns_cursord(ns->pid.cursor - 1, fd);
	close(fd);

	return ret;
}

/* Called by a task at the start of its restore: an init asks for the helper of its namespace */
int request_pidns_cursor(struct pstree_item *item)
{
	/* criu may start the daemon after it forks the root task, see start_pidns_cursord() */
	if (!task_entries->pidns_cursord_started || !item->ids || rst_own_pid(item) != INIT_PID)
		return 0;

	return request_pidns_cursor_of(lookup_ns_by_id(item->ids->pid_ns_id, &pid_ns_desc), PROC_SELF);
}

static int start_pidns_cursord(void)
{
	struct ns_id *ns;
	int sk;

	if (!task_entries->nr_pidns_cursors)
		return 0;

	sk = start_unix_cred_daemon(&pidns_cursord_pid, pidns_cursord, false);
	if (sk < 0) {
		pr_err("Can't start the pid namespace daemon\n");
		return -1;
	}
	task_entries->pidns_cursord_sk_id = fdstore_add(sk);
	close(sk);
	if (task_entries->pidns_cursord_sk_id < 0)
		return -1;
	task_entries->pidns_cursord_started = true;

	/*
	 * The pid namespace of the root task: criu is in it if the root task
	 * is not its init. Else the root task asks for it once it runs, or it
	 * runs already (with a user namespace of its own, the daemon is
	 * started after the fork).
	 */
	ns = lookup_ns_by_id(root_item->ids->pid_ns_id, &pid_ns_desc);
	if (!ns || !ns->pid.cursor)
		return 0;
	if (rst_own_pid(root_item) != INIT_PID) {
		if (ns->ext_key || (root_ns_mask & CLONE_NEWPID)) {
			pr_err("Can't have a ns_last_pid helper in the pid namespace of the root task\n");
			return -1;
		}
		return request_pidns_cursor_of(ns, PROC_SELF);
	}
	if (root_item->pid->real > 0)
		return request_pidns_cursor_of(ns, root_item->pid->real);

	return 0;
}

/* Called by criu once all threads are created */
int stop_pidns_cursord(void)
{
	sigset_t blockmask, oldmask;
	int status, ret = 0, fd;

	if (!pidns_cursord_pid)
		return 0;

	sigemptyset(&blockmask);
	sigaddset(&blockmask, SIGCHLD);
	sigprocmask(SIG_BLOCK, &blockmask, &oldmask);

	fd = open("/dev/null", O_RDONLY);
	if (fd < 0 || send_pidns_cursord(-1, fd)) {
		pr_err("Can't stop the pid namespace daemon\n");
		kill(pidns_cursord_pid, SIGKILL);
	}
	close_safe(&fd);

	if (waitpid(pidns_cursord_pid, &status, 0) != pidns_cursord_pid || !WIFEXITED(status) ||
	    WEXITSTATUS(status)) {
		pr_err("The pid namespace daemon failed: %d\n", status);
		ret = -1;
	}
	pidns_cursord_pid = 0;

	sigprocmask(SIG_SETMASK, &oldmask, NULL);

	return ret;
}
