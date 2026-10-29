#include <sys/mman.h>
#include <unistd.h>
#include <stdlib.h>
#include <sched.h>

#include "types.h"
#include "cr_options.h"
#include "pstree.h"
#include "rst-malloc.h"
#include "common/lock.h"
#include "namespaces.h"
#include "files.h"
#include "tty.h"
#include "mount.h"
#include "dump.h"
#include "util.h"
#include "kerndat.h"
#include "net.h"
#include "uts_ns.h"
#include "ipc_ns.h"

#include "protobuf.h"
#include "images/pstree.pb-c.h"
#include "crtools.h"

struct pstree_item *root_item;
static struct rb_root pid_root_rb;

void core_entry_free(CoreEntry *core)
{
	if (core->tc) {
		if (core->tc->timers)
			xfree(core->tc->timers->posix);
		xfree(core->tc->sigactions);
	}
	if (core->thread_core) {
		xfree(core->thread_core->creds->groups);
		xfree(core->thread_core->comm);
		xfree(core->thread_core->rseq_entry);
	}
	arch_free_thread_info(core);
	xfree(core);
}

#ifndef RLIM_NLIMITS
#define RLIM_NLIMITS 16
#endif

CoreEntry *core_entry_alloc(int th, int tsk)
{
	size_t sz;
	CoreEntry *core = NULL;
	void *m;

	sz = sizeof(CoreEntry);
	if (tsk) {
		sz += sizeof(TaskCoreEntry) + TASK_COMM_LEN;
		if (th) {
			sz += sizeof(TaskRlimitsEntry);
			sz += RLIM_NLIMITS * sizeof(RlimitEntry *);
			sz += RLIM_NLIMITS * sizeof(RlimitEntry);
			sz += sizeof(TaskTimersEntry);
			sz += 3 * sizeof(ItimerEntry); /* 3 for real, virt and prof */
		}
	}
	if (th) {
		CredsEntry *ce = NULL;

		sz += sizeof(ThreadCoreEntry) + sizeof(ThreadSasEntry) + sizeof(CredsEntry);

		sz += CR_CAP_SIZE * sizeof(ce->cap_inh[0]);
		sz += CR_CAP_SIZE * sizeof(ce->cap_prm[0]);
		sz += CR_CAP_SIZE * sizeof(ce->cap_eff[0]);
		sz += CR_CAP_SIZE * sizeof(ce->cap_bnd[0]);
		sz += CR_CAP_SIZE * sizeof(ce->cap_amb[0]);
		/*
		 * @groups are dynamic and allocated
		 * on demand.
		 */
	}

	m = xmalloc(sz);
	if (m) {
		core = xptr_pull(&m, CoreEntry);
		core_entry__init(core);
		core->mtype = CORE_ENTRY__MARCH;

		if (tsk) {
			core->tc = xptr_pull(&m, TaskCoreEntry);
			task_core_entry__init(core->tc);
			core->tc->comm = xptr_pull_s(&m, TASK_COMM_LEN);
			memzero(core->tc->comm, TASK_COMM_LEN);

			if (th) {
				TaskRlimitsEntry *rls;
				TaskTimersEntry *tte;
				int i;

				rls = core->tc->rlimits = xptr_pull(&m, TaskRlimitsEntry);
				task_rlimits_entry__init(rls);

				rls->n_rlimits = RLIM_NLIMITS;
				rls->rlimits = xptr_pull_s(&m, sizeof(RlimitEntry *) * RLIM_NLIMITS);

				for (i = 0; i < RLIM_NLIMITS; i++) {
					rls->rlimits[i] = xptr_pull(&m, RlimitEntry);
					rlimit_entry__init(rls->rlimits[i]);
				}

				tte = core->tc->timers = xptr_pull(&m, TaskTimersEntry);
				task_timers_entry__init(tte);
				tte->real = xptr_pull(&m, ItimerEntry);
				itimer_entry__init(tte->real);
				tte->virt = xptr_pull(&m, ItimerEntry);
				itimer_entry__init(tte->virt);
				tte->prof = xptr_pull(&m, ItimerEntry);
				itimer_entry__init(tte->prof);
			}
		}

		if (th) {
			CredsEntry *ce;

			core->thread_core = xptr_pull(&m, ThreadCoreEntry);
			thread_core_entry__init(core->thread_core);
			core->thread_core->sas = xptr_pull(&m, ThreadSasEntry);
			thread_sas_entry__init(core->thread_core->sas);
			ce = core->thread_core->creds = xptr_pull(&m, CredsEntry);
			creds_entry__init(ce);

			ce->n_cap_inh = CR_CAP_SIZE;
			ce->n_cap_prm = CR_CAP_SIZE;
			ce->n_cap_eff = CR_CAP_SIZE;
			ce->n_cap_bnd = CR_CAP_SIZE;
			ce->n_cap_amb = CR_CAP_SIZE;
			ce->cap_inh = xptr_pull_s(&m, CR_CAP_SIZE * sizeof(ce->cap_inh[0]));
			ce->cap_prm = xptr_pull_s(&m, CR_CAP_SIZE * sizeof(ce->cap_prm[0]));
			ce->cap_eff = xptr_pull_s(&m, CR_CAP_SIZE * sizeof(ce->cap_eff[0]));
			ce->cap_bnd = xptr_pull_s(&m, CR_CAP_SIZE * sizeof(ce->cap_bnd[0]));
			ce->cap_amb = xptr_pull_s(&m, CR_CAP_SIZE * sizeof(ce->cap_amb[0]));

			if (arch_alloc_thread_info(core)) {
				xfree(core);
				core = NULL;
			}
		}
	}

	return core;
}

int pstree_alloc_cores(struct pstree_item *item)
{
	unsigned int i;

	item->core = xzalloc(sizeof(*item->core) * item->nr_threads);
	if (!item->core)
		return -1;

	for (i = 0; i < item->nr_threads; i++) {
		if (item->threads[i].real == item->pid->real)
			item->core[i] = core_entry_alloc(1, 1);
		else
			item->core[i] = core_entry_alloc(1, 0);

		if (!item->core[i])
			goto err;
	}

	return 0;
err:
	pstree_free_cores(item);
	return -1;
}

void pstree_free_cores(struct pstree_item *item)
{
	unsigned int i;

	if (item->core) {
		for (i = 0; i < item->nr_threads; i++)
			if (item->core[i])
				core_entry_free(item->core[i]);
		xfree(item->core);
		item->core = NULL;
	}
}

static void free_dmp_info(struct pstree_item *item)
{
	struct dmp_info *dinfo = dmpi(item);
	int i;

	if (dinfo->thread_lsms) {
		for (i = 0; dinfo->thread_lsms[i]; i++) {
			xfree(dinfo->thread_lsms[i]->profile);
			xfree(dinfo->thread_lsms[i]->sockcreate);
			xfree(dinfo->thread_lsms[i]);
		}
		xfree(dinfo->thread_lsms);
	}

	xfree(dinfo->thread_ctls);
	xfree(dinfo->thread_sp);
	xfree(dinfo->ns_pid);
	xfree(dinfo->ns_pgid);
	xfree(dinfo->ns_sid);
	xfree(dinfo->thread_ns_pid);
}

void free_pstree(struct pstree_item *root_item)
{
	struct pstree_item *item = root_item, *parent;

	while (item) {
		if (has_children(item)) {
			item = list_first_entry(&item->children, struct pstree_item, sibling);
			continue;
		}

		parent = item->parent;
		list_del(&item->sibling);
		pstree_free_cores(item);
		free_dmp_info(item);
		xfree(item->ids);
		xfree(item->threads);
		xfree(item);
		item = parent;
	}
}

struct pstree_item *__alloc_pstree_item(bool rst)
{
	struct pstree_item *item;
	int sz;

	if (!rst) {
		sz = sizeof(*item) + sizeof(struct dmp_info) + sizeof(struct pid);
		item = xzalloc(sz);
		if (!item)
			return NULL;
		item->pid = (void *)item + sizeof(*item) + sizeof(struct dmp_info);
	} else {
		sz = sizeof(*item) + sizeof(struct rst_info) + sizeof(struct pid);
		item = shmalloc(sz);
		if (!item)
			return NULL;

		memset(item, 0, sz);
		vm_area_list_init(&rsti(item)->vmas);
		INIT_LIST_HEAD(&rsti(item)->vma_io);
		item->pid = (void *)item + sizeof(*item) + sizeof(struct rst_info);
	}

	INIT_LIST_HEAD(&item->children);
	INIT_LIST_HEAD(&item->sibling);

	item->pid->ns[0].virt = -1;
	item->pid->real = -1;
	item->pid->state = TASK_UNDEF;
	item->pid->stop_signo = -1;
	item->born_sid = -1;
	item->pid->item = item;
	futex_init(&item->task_st);

	return item;
}

int init_pstree_helper(struct pstree_item *ret)
{
	BUG_ON(!ret->parent);
	ret->pid->state = TASK_HELPER;
	rsti(ret)->clone_flags = 0;
	INIT_LIST_HEAD(&rsti(ret)->fds);
	task_entries->nr_helpers++;
	return 0;
}

static bool nested_pidns_images;

bool rst_has_nested_pidns(void)
{
	return nested_pidns_images;
}

/* How many pid namespace levels @item is below the pid namespace of the root task */
int rst_pidns_level(struct pstree_item *item)
{
	struct rst_info *ri = rsti(item);

	return ri->nr_ns_levels ? ri->nr_ns_levels - 1 : 0;
}

/*
 * The pid of @item in the pid namespace at @level, as seen by the tasks of
 * that namespace. Level 0 is the pid namespace of the root task.
 */
pid_t rst_pid_at(struct pstree_item *item, int level)
{
	struct rst_info *ri = rsti(item);

	if (!ri->nr_ns_levels) {
		BUG_ON(level);
		return vpid(item);
	}

	BUG_ON(level >= ri->nr_ns_levels);
	return ri->ns_pid[level];
}

/* The same for the thread @thread of @item */
pid_t rst_tid_at(struct pstree_item *item, int thread, int level)
{
	struct rst_info *ri = rsti(item);

	if (!ri->nr_ns_levels) {
		BUG_ON(level);
		return item->threads[thread].ns[0].virt;
	}

	BUG_ON(level >= ri->nr_ns_levels);
	if (!ri->thread_ns_pid) {
		/* Only single threaded tasks come without thread levels */
		BUG_ON(thread);
		return ri->ns_pid[level];
	}

	return ri->thread_ns_pid[thread * ri->nr_ns_levels + level];
}

/* The ids of @item in its own pid namespace: what getpid(), getpgrp() and getsid() return */
pid_t rst_own_pid(struct pstree_item *item)
{
	return rst_pid_at(item, rst_pidns_level(item));
}

pid_t rst_own_pgid(struct pstree_item *item)
{
	struct rst_info *ri = rsti(item);

	return ri->nr_ns_levels ? ri->ns_pgid[ri->nr_ns_levels - 1] : item->pgid;
}

pid_t rst_own_sid(struct pstree_item *item)
{
	struct rst_info *ri = rsti(item);

	return ri->nr_ns_levels ? ri->ns_sid[ri->nr_ns_levels - 1] : item->sid;
}

/*
 * Fill @set_tid for clone3() with the tid of the thread @thread of @item at
 * every level, innermost first, and return how many there are.
 */
int rst_set_tid(struct pstree_item *item, int thread, pid_t *set_tid)
{
	int i, nr = rst_pidns_level(item) + 1;

	for (i = 0; i < nr; i++)
		set_tid[i] = thread < 0 ? rst_pid_at(item, nr - 1 - i) : rst_tid_at(item, thread, nr - 1 - i);

	return nr;
}

bool has_children(struct pstree_item *item)
{
	return !list_empty(&item->children);
}

/* Deep first search on children */
struct pstree_item *pstree_item_next(struct pstree_item *item)
{
	if (has_children(item))
		return list_first_entry(&item->children, struct pstree_item, sibling);

	while (item->parent) {
		if (item->sibling.next != &item->parent->children)
			return list_entry(item->sibling.next, struct pstree_item, sibling);
		item = item->parent;
	}

	return NULL;
}

/* Preorder traversal of pstree item */
int preorder_pstree_traversal(struct pstree_item *item, int (*f)(struct pstree_item *))
{
	struct pstree_item *cursor;

	if (f(item) < 0)
		return -1;

	list_for_each_entry(cursor, &item->children, sibling) {
		if (preorder_pstree_traversal(cursor, f) < 0)
			return -1;
	}

	return 0;
}

/*
 * Fill the ns_* fields of @e with the ids of @item at every pid namespace
 * level from the one of the @root task down. The ids are in one buffer that
 * the caller frees with free_pstree_ns_ids().
 */
static int fill_pstree_ns_ids(struct pstree_item *root, struct pstree_item *item, PstreeEntry *e)
{
	struct dmp_info *di = dmpi(item);
	int root_levels = dmpi(root)->nr_ns_levels;
	int off, nr, i, j;
	uint32_t *ids;

	e->n_ns_pid = e->n_ns_pgid = e->n_ns_sid = e->n_ns_threads = 0;
	e->ns_pid = e->ns_pgid = e->ns_sid = NULL;
	e->ns_threads = NULL;

	if (!root_levels || !di->nr_ns_levels)
		return 0;

	if (di->nr_ns_levels < root_levels) {
		pr_err("Task %d has %d pid namespace levels, the root task has %d\n",
		       item->pid->real, di->nr_ns_levels, root_levels);
		return -1;
	}

	off = root_levels - 1;
	nr = di->nr_ns_levels - off;

	if (di->ns_pid[off] != vpid(item)) {
		pr_warn("Task %d has pid %d in the pid namespace of the root task, not %d, not dumping its levels\n",
			item->pid->real, di->ns_pid[off], vpid(item));
		return 0;
	}

	ids = xmalloc((3 + item->nr_threads) * nr * sizeof(*ids));
	if (!ids)
		return -1;

	if (di->thread_ns_pid) {
		e->ns_threads = xmalloc(item->nr_threads * (sizeof(PstreeNsIds *) + sizeof(PstreeNsIds)));
		if (!e->ns_threads) {
			xfree(ids);
			return -1;
		}
	}

	e->ns_pid = ids;
	e->n_ns_pid = nr;
	for (i = 0; i < nr; i++)
		e->ns_pid[i] = di->ns_pid[off + i];
	ids += nr;

	if (di->ns_pgid) {
		e->ns_pgid = ids;
		e->n_ns_pgid = nr;
		for (i = 0; i < nr; i++)
			e->ns_pgid[i] = di->ns_pgid[off + i];
	}
	ids += nr;

	if (di->ns_sid) {
		e->ns_sid = ids;
		e->n_ns_sid = nr;
		for (i = 0; i < nr; i++)
			e->ns_sid[i] = di->ns_sid[off + i];
	}
	ids += nr;

	if (e->ns_threads) {
		PstreeNsIds *t = (void *)(e->ns_threads + item->nr_threads);

		e->n_ns_threads = item->nr_threads;
		for (i = 0; i < item->nr_threads; i++) {
			pid_t *tids = di->thread_ns_pid + i * di->nr_ns_levels;

			pstree_ns_ids__init(&t[i]);
			t[i].n_id = nr;
			t[i].id = ids;
			for (j = 0; j < nr; j++)
				t[i].id[j] = tids[off + j];
			ids += nr;
			e->ns_threads[i] = &t[i];
		}
	}

	pr_info("\tPid %d: %d pid namespace level(s) below the one of the root task\n", vpid(item), nr - 1);
	return 0;
}

/*
 * With --nested-pidns, the pid, pgid, sid and tids of a task in the images
 * are its ids in the pid namespace of the root task. The parasite reports
 * the ids in the task's own pid namespace, which are the same only for the
 * tasks in the pid namespace of the root task. Take the ids that seize read
 * at every level.
 */
int dump_set_root_pidns_ids(struct pstree_item *item)
{
	struct dmp_info *di = dmpi(item);
	int off = dmpi(root_item)->nr_ns_levels - 1;
	int last = di->nr_ns_levels - 1;

	if (!opts.nested_pidns || off < 0)
		return 0;

	if (last < off || !di->ns_pgid || !di->ns_sid) {
		pr_err("No pid namespace levels for %d\n", item->pid->real);
		return -1;
	}

	if (item->pid->state != TASK_DEAD &&
	    (di->ns_pid[last] != vpid(item) || di->ns_pgid[last] != item->pgid || di->ns_sid[last] != item->sid)) {
		pr_err("Task %d: pid %d, pgid %d, sid %d, but its last pid namespace level has %d, %d, %d\n",
		       item->pid->real, vpid(item), item->pgid, item->sid, di->ns_pid[last], di->ns_pgid[last],
		       di->ns_sid[last]);
		return -1;
	}

	item->pid->ns[0].virt = di->ns_pid[off];
	item->threads[0].ns[0].virt = di->ns_pid[off];
	item->pgid = di->ns_pgid[off];
	item->sid = di->ns_sid[off];

	if (last != off)
		pr_info("Task %d: pid %d, pgid %d, sid %d in the pid namespace of the root task\n", item->pid->real,
			vpid(item), item->pgid, item->sid);
	return 0;
}

/* The same as above for the thread @i of a task */
int dump_set_root_pidns_tid(struct pstree_item *item, int i)
{
	struct dmp_info *di = dmpi(item);
	int off = dmpi(root_item)->nr_ns_levels - 1;
	int last = di->nr_ns_levels - 1;
	pid_t *tids;

	if (!opts.nested_pidns || off < 0)
		return 0;

	if (last < off || !di->thread_ns_pid) {
		pr_err("No pid namespace levels for thread %d\n", item->threads[i].real);
		return -1;
	}

	tids = di->thread_ns_pid + i * di->nr_ns_levels;
	if (tids[last] != item->threads[i].ns[0].virt) {
		pr_err("Thread %d: tid %d, but its last pid namespace level has %d\n", item->threads[i].real,
		       item->threads[i].ns[0].virt, tids[last]);
		return -1;
	}

	item->threads[i].ns[0].virt = tids[off];
	return 0;
}

static void free_pstree_ns_ids(PstreeEntry *e)
{
	xfree(e->ns_pid);
	xfree(e->ns_threads);
	e->ns_pid = NULL;
	e->ns_threads = NULL;
}

int dump_pstree(struct pstree_item *root_item)
{
	struct pstree_item *item = root_item;
	PstreeEntry e = PSTREE_ENTRY__INIT;
	int ret = -1, i;
	struct cr_img *img;

	pr_info("\n");
	pr_info("Dumping pstree (pid: %d)\n", root_item->pid->real);
	pr_info("----------------------------------------\n");

	/*
	 * Make sure we're dumping session leader, if not an
	 * appropriate option must be passed.
	 *
	 * Also note that if we're not a session leader we
	 * can't get the situation where the leader sits somewhere
	 * deeper in process tree, thus top-level checking for
	 * leader is enough.
	 */
	if (vpid(root_item) != root_item->sid) {
		if (!opts.shell_job) {
			pr_err("The root process %d is not a session leader. "
			       "Consider using --" OPT_SHELL_JOB " option\n",
			       vpid(item));
			return -1;
		}
	}

	img = open_image(CR_FD_PSTREE, O_DUMP);
	if (!img)
		return -1;

	for_each_pstree_item(item) {
		pr_info("Process: %d(%d)\n", vpid(item), item->pid->real);

		e.pid = vpid(item);
		e.ppid = item->parent ? vpid(item->parent) : 0;
		e.pgid = item->pgid;
		e.sid = item->sid;
		e.n_threads = item->nr_threads;

		e.threads = xmalloc(sizeof(e.threads[0]) * e.n_threads);
		if (!e.threads)
			goto err;

		for (i = 0; i < item->nr_threads; i++)
			e.threads[i] = item->threads[i].ns[0].virt;

		ret = fill_pstree_ns_ids(root_item, item, &e);
		if (ret) {
			xfree(e.threads);
			goto err;
		}

		ret = pb_write_one(img, &e, PB_PSTREE);
		xfree(e.threads);
		free_pstree_ns_ids(&e);

		if (ret)
			goto err;
	}
	ret = 0;

err:
	pr_info("----------------------------------------\n");
	close_image(img);
	return ret;
}

static int prepare_pstree_for_shell_job(pid_t pid)
{
	pid_t current_sid = getsid(pid);
	pid_t current_gid = getpgid(pid);

	struct pstree_item *pi;
	struct pid *tmp;

	pid_t old_sid;
	pid_t old_gid;

	if (!opts.shell_job)
		return 0;

	/* root_item is a session leader */
	if (root_item->sid == vpid(root_item))
		return 0;

	/*
	 * Migration of a root task group leader is a bit tricky.
	 * When a task yields SIGSTOP, the kernel notifies the parent
	 * with SIGCHLD. This means when task is running in a
	 * shell, the shell obtains SIGCHLD and sends a task to
	 * the background.
	 *
	 * The situation gets changed once we restore the
	 * program -- our tool become an additional stub between
	 * the restored program and the shell. So to be able to
	 * notify the shell with SIGCHLD from our restored
	 * program -- we make the root task to inherit the
	 * process group from us.
	 *
	 * Not that clever solution but at least it works.
	 */

	old_sid = root_item->sid;
	if (old_sid != current_sid) {
		pr_info("Migrating process tree (SID %d->%d)\n", old_sid, current_sid);

		tmp = pstree_pid_by_virt(current_sid);
		if (tmp) {
			pr_err("Current sid %d intersects with pid (%d) in images\n", current_sid, tmp->state);
			return -1;
		}

		for_each_pstree_item(pi) {
			if (pi->sid == current_sid) {
				pr_err("Current sid %d intersects with sid of (%d) in images\n", current_sid, vpid(pi));
				return -1;
			}
			if (pi->sid == old_sid)
				pi->sid = current_sid;

			if (pi->pgid == current_sid) {
				pr_err("Current sid %d intersects with pgid of (%d) in images\n", current_sid,
				       vpid(pi));
				return -1;
			}
			if (pi->pgid == old_sid)
				pi->pgid = current_sid;
		}
	}

	/* root_item is a group leader */
	if (root_item->pgid == vpid(root_item))
		goto add_fake_session_leader;

	old_gid = root_item->pgid;
	if (old_gid != current_gid) {
		pr_info("Migrating process tree (GID %d->%d)\n", old_gid, current_gid);

		tmp = pstree_pid_by_virt(current_gid);
		if (tmp) {
			pr_err("Current gid %d intersects with pid (%d) in images\n", current_gid, tmp->state);
			return -1;
		}

		for_each_pstree_item(pi) {
			if (current_gid != current_sid && pi->pgid == current_gid) {
				pr_err("Current gid %d intersects with pgid of (%d) in images\n", current_gid,
				       vpid(pi));
				return -1;
			}
			if (pi->pgid == old_gid)
				pi->pgid = current_gid;
		}
	}

	if (old_gid != current_gid && !lookup_create_item(current_gid))
		return -1;
add_fake_session_leader:
	if (old_sid != current_sid && !lookup_create_item(current_sid))
		return -1;
	return 0;
}

/*
 * Try to find a pid node in the tree and insert a new one,
 * it is not there yet. If pid_node isn't set, pstree_item
 * is inserted.
 */
static struct pid *lookup_create_pid(pid_t pid, struct pid *pid_node)
{
	struct rb_node *node = pid_root_rb.rb_node;
	struct rb_node **new = &pid_root_rb.rb_node;
	struct rb_node *parent = NULL;

	while (node) {
		struct pid *this = rb_entry(node, struct pid, ns[0].node);

		parent = *new;
		if (pid < this->ns[0].virt)
			node = node->rb_left, new = &((*new)->rb_left);
		else if (pid > this->ns[0].virt)
			node = node->rb_right, new = &((*new)->rb_right);
		else
			return this;
	}

	if (!pid_node) {
		struct pstree_item *item;

		item = __alloc_pstree_item(true);
		if (item == NULL)
			return NULL;

		item->pid->ns[0].virt = pid;
		pid_node = item->pid;
	}
	rb_link_and_balance(&pid_root_rb, &pid_node->ns[0].node, parent, new);
	return pid_node;
}

void pstree_insert_pid(struct pid *pid_node)
{
	struct pid *n;

	n = lookup_create_pid(pid_node->ns[0].virt, pid_node);

	BUG_ON(n != pid_node);
}

struct pstree_item *lookup_create_item(pid_t pid)
{
	struct pid *node;

	node = lookup_create_pid(pid, NULL);
	if (!node)
		return NULL;
	BUG_ON(node->state == TASK_THREAD);

	return node->item;
}

struct pid *pstree_pid_by_virt(pid_t pid)
{
	struct rb_node *node = pid_root_rb.rb_node;

	while (node) {
		struct pid *this = rb_entry(node, struct pid, ns[0].node);

		if (pid < this->ns[0].virt)
			node = node->rb_left;
		else if (pid > this->ns[0].virt)
			node = node->rb_right;
		else
			return this;
	}
	return NULL;
}

static int read_pstree_ids(struct pstree_item *pi)
{
	int ret;
	struct cr_img *img;

	img = open_image(CR_FD_IDS, O_RSTR, vpid(pi));
	if (!img)
		return -1;

	ret = pb_read_one_eof(img, &pi->ids, PB_IDS);
	close_image(img);

	if (ret <= 0)
		return ret;

	if (pi->ids->has_mnt_ns_id) {
		if (rst_add_ns_id(pi->ids->mnt_ns_id, pi, &mnt_ns_desc))
			return -1;
	}
	if (pi->ids->has_net_ns_id) {
		if (rst_add_ns_id(pi->ids->net_ns_id, pi, &net_ns_desc))
			return -1;
	}
	if (pi->ids->has_pid_ns_id) {
		if (rst_add_ns_id(pi->ids->pid_ns_id, pi, &pid_ns_desc))
			return -1;
	}
	if (pi->ids->has_user_ns_id) {
		if (rst_add_ns_id(pi->ids->user_ns_id, pi, &user_ns_desc))
			return -1;
	}
	/* For nested uts and ipc namespaces, see prepare_nested_uts_ipc_ns() */
	if (pi->ids->has_uts_ns_id) {
		if (rst_add_ns_id(pi->ids->uts_ns_id, pi, &uts_ns_desc))
			return -1;
	}
	if (pi->ids->has_ipc_ns_id) {
		if (rst_add_ns_id(pi->ids->ipc_ns_id, pi, &ipc_ns_desc))
			return -1;
	}
	if (pi->ids->has_pid_for_children_ns_id) {
		if (rst_add_pid_for_children_ns_id(pi->ids->pid_for_children_ns_id, pi))
			return -1;
		nested_pidns_images = true;
	}

	return 0;
}

/*
 * Keep the ids of a task at every pid namespace level, if it is in a pid
 * namespace nested below the one of the root task.
 */
static int read_pstree_ns_ids(struct pstree_item *pi, PstreeEntry *e)
{
	struct rst_info *ri = rsti(pi);
	int nr = e->n_ns_pid, i, j;
	pid_t *ids;

	if (nr <= 1) {
		if (nr == 1 && e->ns_pid[0] != e->pid) {
			pr_err("Task %d has pid %d in its pid namespace levels\n", e->pid, e->ns_pid[0]);
			return -1;
		}
		return 0;
	}

	if (nr > MAX_PID_NS_LEVELS || e->ns_pid[0] != e->pid || e->n_ns_pgid != nr || e->n_ns_sid != nr ||
	    e->ns_pgid[0] != e->pgid || e->ns_sid[0] != e->sid ||
	    (e->n_ns_threads != e->n_threads && (e->n_ns_threads || e->n_threads > 1))) {
		pr_err("Bad pid namespace levels for %d\n", e->pid);
		return -1;
	}

	ids = xmalloc((3 + e->n_ns_threads) * nr * sizeof(*ids));
	if (!ids)
		return -1;

	ri->nr_ns_levels = nr;
	ri->ns_pid = ids;
	ri->ns_pgid = ids + nr;
	ri->ns_sid = ids + 2 * nr;
	for (i = 0; i < nr; i++) {
		ri->ns_pid[i] = e->ns_pid[i];
		ri->ns_pgid[i] = e->ns_pgid[i];
		ri->ns_sid[i] = e->ns_sid[i];
	}

	if (e->n_ns_threads) {
		ri->thread_ns_pid = ids + 3 * nr;
		for (i = 0; i < e->n_ns_threads; i++) {
			PstreeNsIds *t = e->ns_threads[i];

			if (t->n_id != nr || t->id[0] != e->threads[i]) {
				pr_err("Bad pid namespace levels for thread %d of %d\n", e->threads[i], e->pid);
				return -1;
			}
			for (j = 0; j < nr; j++)
				ri->thread_ns_pid[i * nr + j] = t->id[j];
		}
	}

	nested_pidns_images = true;
	pr_info("Task %d: %d pid namespace level(s) below the one of the root task, pid %d there\n", e->pid, nr - 1,
		ri->ns_pid[nr - 1]);
	return 0;
}

/*
 * Returns <0 on error, 0 on eof and >0 on successful read
 */
static int read_one_pstree_item(struct cr_img *img, pid_t *pid_max)
{
	struct pstree_item *pi;
	PstreeEntry *e;
	int ret, i;

	ret = pb_read_one_eof(img, &e, PB_PSTREE);
	if (ret <= 0)
		return ret;

	ret = -1;
	pi = lookup_create_item(e->pid);
	if (pi == NULL)
		goto err;
	BUG_ON(pi->pid->state != TASK_UNDEF);

	/*
	 * All pids should be added in the tree to be able to find
	 * free pid-s for helpers. pstree_item for these pid-s will
	 * be initialized when we meet PstreeEntry with this pid or
	 * we will create helpers for them.
	 */
	if (lookup_create_item(e->pgid) == NULL)
		goto err;
	if (lookup_create_item(e->sid) == NULL)
		goto err;

	pi->pid->ns[0].virt = e->pid;
	if (e->pid > *pid_max)
		*pid_max = e->pid;
	pi->pgid = e->pgid;
	if (e->pgid > *pid_max)
		*pid_max = e->pgid;
	pi->sid = e->sid;
	if (e->sid > *pid_max)
		*pid_max = e->sid;
	pi->pid->state = TASK_ALIVE;

	if (e->ppid == 0) {
		if (root_item) {
			pr_err("Parent missed on non-root task "
			       "with pid %d, image corruption!\n",
			       e->pid);
			goto err;
		}
		root_item = pi;
		pi->parent = NULL;
	} else {
		struct pid *pid;
		struct pstree_item *parent;

		pid = pstree_pid_by_virt(e->ppid);
		if (!pid || pid->state == TASK_UNDEF || pid->state == TASK_THREAD) {
			pr_err("Can't find a parent for %d\n", vpid(pi));
			goto err;
		}

		parent = pid->item;
		pi->parent = parent;
		list_add(&pi->sibling, &parent->children);
	}

	pi->nr_threads = e->n_threads;
	pi->threads = xmalloc(e->n_threads * sizeof(struct pid));
	if (!pi->threads)
		goto err;

	for (i = 0; i < e->n_threads; i++) {
		struct pid *node;
		pi->threads[i].real = -1;
		pi->threads[i].ns[0].virt = e->threads[i];
		pi->threads[i].state = TASK_THREAD;
		pi->threads[i].item = NULL;
		if (i == 0)
			continue; /* A thread leader is in a tree already */
		node = lookup_create_pid(pi->threads[i].ns[0].virt, &pi->threads[i]);

		BUG_ON(node == NULL);
		if (node != &pi->threads[i]) {
			pr_err("Unexpected task %d in a tree %d\n", e->threads[i], i);
			goto err;
		}
	}

	if (read_pstree_ns_ids(pi, e))
		goto err;

	task_entries->nr_threads += e->n_threads;
	task_entries->nr_tasks++;

	/* note: we don't fail if we have empty ids */
	if (read_pstree_ids(pi) < 0)
		goto err;

	ret = 1;
err:
	pstree_entry__free_unpacked(e, NULL);
	return ret;
}

static int read_pstree_image(pid_t *pid_max)
{
	struct cr_img *img;
	int ret;

	pr_info("Reading image tree\n");

	img = open_image(CR_FD_PSTREE, O_RSTR);
	if (!img)
		return -1;

	do {
		ret = read_one_pstree_item(img, pid_max);
	} while (ret > 0);

	close_image(img);
	return ret;
}

#define RESERVED_PIDS 300
static int get_free_pid(void)
{
	static struct pid *prev, *next;

	if (prev == NULL)
		prev = rb_entry(rb_first(&pid_root_rb), struct pid, ns[0].node);

	while (1) {
		struct rb_node *node;
		pid_t pid;

		pid = prev->ns[0].virt + 1;
		pid = pid < RESERVED_PIDS ? RESERVED_PIDS + 1 : pid;

		node = rb_next(&prev->ns[0].node);
		if (node == NULL)
			return pid;
		next = rb_entry(node, struct pid, ns[0].node);
		if (next->ns[0].virt > pid)
			return pid;
		prev = next;
	}

	return -1;
}

/*
 * A helper for the dead leader of the process group of @item, which is in a
 * nested pid namespace. The helper is a child of @item, in its pid namespace,
 * with the pgid as pid at every level.
 */
static int init_nested_pgid_helper(struct pstree_item *helper, struct pstree_item *item)
{
	struct rst_info *ri = rsti(item), *hi = rsti(helper);
	int i, nr = ri->nr_ns_levels;
	pid_t *ids;

	for (i = 0; i < nr; i++) {
		if (!ri->ns_pgid[i]) {
			pr_err("Can't restore pgid %d of %d: its leader is not in its pid namespace\n", item->pgid,
			       vpid(item));
			return -1;
		}
	}

	ids = xmalloc(3 * nr * sizeof(*ids));
	if (!ids)
		return -1;

	hi->nr_ns_levels = nr;
	hi->ns_pid = ids;
	hi->ns_pgid = ids + nr;
	hi->ns_sid = ids + 2 * nr;
	for (i = 0; i < nr; i++) {
		hi->ns_pid[i] = ri->ns_pgid[i];
		hi->ns_pgid[i] = ri->ns_pgid[i];
		hi->ns_sid[i] = ri->ns_sid[i];
	}
	hi->thread_ns_pid = NULL;
	return 0;
}

static int prepare_pstree_ids(pid_t pid)
{
	struct pstree_item *item, *child, *helper, *tmp;
	LIST_HEAD(helpers);

	pid_t current_pgid = getpgid(pid);

	/*
	 * Some task can be reparented to init. A helper task should be added
	 * for restoring sid of such tasks. The helper tasks will be exited
	 * immediately after forking children and all children will be
	 * reparented to init.
	 */
	list_for_each_entry(item, &root_item->children, sibling) {
		struct pstree_item *leader;

		/*
		 * If a child belongs to the root task's session or it's
		 * a session leader himself -- this is a simple case, we
		 * just proceed in a normal way.
		 */
		if (item->sid == root_item->sid || item->sid == vpid(item))
			continue;

		leader = pstree_item_by_virt(item->sid);
		BUG_ON(leader == NULL);
		if (leader->pid->state != TASK_UNDEF) {
			pid_t helper_pid;

			if (rsti(leader)->nr_ns_levels) {
				pr_err("Can't restore sid %d of %d: its leader is in a nested pid namespace\n", item->sid,
				       vpid(item));
				return -1;
			}

			helper_pid = get_free_pid();
			if (helper_pid < 0)
				break;
			helper = lookup_create_item(helper_pid);
			if (helper == NULL)
				return -1;

			pr_info("Session leader %d\n", item->sid);

			helper->sid = item->sid;
			helper->pgid = leader->pgid;
			helper->ids = leader->ids;
			helper->parent = leader;
			list_add(&helper->sibling, &leader->children);

			pr_info("Attach %d to the task %d\n", vpid(helper), vpid(leader));
		} else {
			helper = leader;
			helper->sid = item->sid;
			helper->pgid = item->sid;
			helper->parent = root_item;
			helper->ids = root_item->ids;
			list_add_tail(&helper->sibling, &helpers);
		}
		if (init_pstree_helper(helper)) {
			pr_err("Can't init helper\n");
			return -1;
		}

		pr_info("Add a helper %d for restoring SID %d\n", vpid(helper), helper->sid);

		child = list_entry(item->sibling.prev, struct pstree_item, sibling);
		item = child;

		/*
		 * Stack on helper task all children with target sid.
		 */
		list_for_each_entry_safe_continue(child, tmp, &root_item->children, sibling) {
			if (child->sid != helper->sid)
				continue;
			if (child->sid == vpid(child))
				continue;

			pr_info("Attach %d to the temporary task %d\n", vpid(child), vpid(helper));

			child->parent = helper;
			list_move(&child->sibling, &helper->children);
		}
	}

	/* Try to connect helpers to session leaders */
	for_each_pstree_item(item) {
		if (!item->parent) /* skip the root task */
			continue;

		if (item->pid->state == TASK_HELPER)
			continue;

		if (item->sid != vpid(item)) {
			struct pstree_item *parent;

			if (item->parent->sid == item->sid)
				continue;

			/* the task could fork a child before and after setsid() */
			parent = item->parent;
			while (parent && vpid(parent) != item->sid) {
				if (parent->born_sid != -1 && parent->born_sid != item->sid) {
					pr_err("Can't figure out which sid (%d or %d)"
					       "the process %d was born with\n",
					       parent->born_sid, item->sid, vpid(parent));
					return -1;
				}
				parent->born_sid = item->sid;
				pr_info("%d was born with sid %d\n", vpid(parent), item->sid);
				parent = parent->parent;
			}

			if (parent == NULL) {
				pr_err("Can't find a session leader for %d\n", item->sid);
				return -1;
			}

			continue;
		}
	}

	/* All other helpers are session leaders for own sessions */
	list_splice(&helpers, &root_item->children);

	/* Add a process group leader if it is absent  */
	for_each_pstree_item(item) {
		struct pid *pgid;

		if (!item->pgid || vpid(item) == item->pgid)
			continue;

		pgid = pstree_pid_by_virt(item->pgid);
		if (pgid->state != TASK_UNDEF) {
			BUG_ON(pgid->state == TASK_THREAD);
			rsti(item)->pgrp_leader = pgid->item;
			continue;
		}

		/*
		 * If the PGID is eq to current one -- this
		 * means we're inheriting group from the current
		 * task so we need to escape creating a helper here.
		 */
		if (current_pgid == item->pgid)
			continue;

		helper = pgid->item;

		helper->sid = item->sid;
		helper->pgid = item->pgid;
		helper->pid->ns[0].virt = item->pgid;
		helper->parent = item;
		helper->ids = item->ids;
		if (rsti(item)->nr_ns_levels && init_nested_pgid_helper(helper, item))
			return -1;
		if (init_pstree_helper(helper)) {
			pr_err("Can't init helper\n");
			return -1;
		}
		list_add(&helper->sibling, &item->children);
		rsti(item)->pgrp_leader = helper;

		pr_info("Add a helper %d for restoring PGID %d\n", vpid(helper), helper->pgid);
	}

	return 0;
}

static unsigned long get_clone_mask(TaskKobjIdsEntry *i, TaskKobjIdsEntry *p)
{
	unsigned long mask = 0;

	if (i->files_id == p->files_id)
		mask |= CLONE_FILES;
	if (i->pid_ns_id != p->pid_ns_id)
		mask |= CLONE_NEWPID;
	if (i->net_ns_id != p->net_ns_id)
		mask |= CLONE_NEWNET;
	if (i->ipc_ns_id != p->ipc_ns_id)
		mask |= CLONE_NEWIPC;
	if (i->uts_ns_id != p->uts_ns_id)
		mask |= CLONE_NEWUTS;
	if (i->time_ns_id != p->time_ns_id)
		mask |= CLONE_NEWTIME;
	if (i->mnt_ns_id != p->mnt_ns_id)
		mask |= CLONE_NEWNS;
	if (i->user_ns_id != p->user_ns_id)
		mask |= CLONE_NEWUSER;

	return mask;
}

/*
 * A task is in the pid namespace of its parent, or it is the init of a pid
 * namespace nested in the one of its parent (@newpid), which the images
 * describe.
 */
static int check_nested_pidns_task(struct pstree_item *item, unsigned long newpid)
{
	struct pstree_item *parent = item->parent;
	int level = rst_pidns_level(item);
	struct ns_id *ns;

	if (!newpid) {
		if (level != rst_pidns_level(parent)) {
			pr_err("Task %d is %d pid namespace levels below the root task, its parent %d is %d\n",
			       vpid(item), level, vpid(parent), rst_pidns_level(parent));
			return -1;
		}
		return 0;
	}

	if (!level) /* The root task is the init of its pid namespace */
		return 0;

	ns = lookup_ns_by_id(item->ids->pid_ns_id, &pid_ns_desc);
	if (!ns || !ns->pid.init_pid) {
		pr_err("No nested pid namespace in the images for %d\n", vpid(item));
		return -1;
	}

	if (ns->pid.init_pid != vpid(item) || rst_own_pid(item) != INIT_PID) {
		pr_err("Task %d (pid %d in its pid namespace) is not the init %d of pid namespace %u\n", vpid(item),
		       rst_own_pid(item), ns->pid.init_pid, ns->id);
		return -1;
	}

	if (!ns->pid.parent || ns->pid.parent->id != parent->ids->pid_ns_id || ns->pid.level != level ||
	    rst_pidns_level(parent) + 1 != level) {
		pr_err("Pid namespace %u of %d is not nested in the one of its parent %d\n", ns->id, vpid(item),
		       vpid(parent));
		return -1;
	}

	if (!kdat.has_clone3_set_tid) {
		pr_err("Nested pid namespaces need clone3() with set_tid\n");
		return -1;
	}

	pr_info("Task %d will create pid namespace %u, %d level(s) below the one of the root task\n", vpid(item),
		ns->id, level);
	return 0;
}

/* @item is created in the pid namespace for children of its parent */
bool rst_in_pid_for_children(struct pstree_item *item)
{
	struct pstree_item *parent = item->parent;

	return item->ids && parent && parent->ids && parent->ids->has_pid_for_children_ns_id &&
	       parent->ids->pid_for_children_ns_id == item->ids->pid_ns_id;
}

/*
 * A task in the pid namespace for children of its parent, which the parent
 * enters before it forks the task: the init of a namespace that the parent
 * unshared, or a task of a namespace nested below the one of the parent.
 */
static int check_pid_for_children_task(struct pstree_item *item)
{
	struct pstree_item *parent = item->parent;
	int level = rst_pidns_level(item);
	struct ns_id *ns;

	ns = lookup_ns_by_id(item->ids->pid_ns_id, &pid_ns_desc);
	if (!ns || !ns->pid.init_pid || ns->pid.level != level || level <= rst_pidns_level(parent)) {
		pr_err("Task %d is not in a pid namespace nested in the one of its parent %d\n", vpid(item),
		       vpid(parent));
		return -1;
	}

	if (ns->pid.init_pid == vpid(item) &&
	    (rst_own_pid(item) != INIT_PID || ns->pid.parent->id != parent->ids->pid_ns_id)) {
		pr_err("Task %d is not the init of pid namespace %u of its parent %d\n", vpid(item), ns->id,
		       vpid(parent));
		return -1;
	}

	if (!kdat.has_clone3_set_tid) {
		pr_err("Nested pid namespaces need clone3() with set_tid\n");
		return -1;
	}

	pr_info("Task %d will be created in pid namespace %u for children of %d\n", vpid(item), ns->id,
		vpid(parent));
	return 0;
}

/*
 * The pid namespace for children of a task is nested in its own one. If it
 * has no init, it is a child of the own one, which the task unshares.
 */
static int check_pid_for_children(struct pstree_item *item)
{
	struct ns_id *ns, *p;

	if (!item->ids->has_pid_for_children_ns_id)
		return 0;

	ns = lookup_ns_by_id(item->ids->pid_for_children_ns_id, &pid_ns_desc);
	if (!ns || !ns->pid.parent) {
		pr_err("No nested pid namespace in the images for the children of %d\n", vpid(item));
		return -1;
	}

	for (p = ns; p && p->id != item->ids->pid_ns_id; p = p->pid.parent)
		;
	if (!p || (!ns->pid.init_pid && (ns->pid.parent->id != item->ids->pid_ns_id ||
					  ns->pid.level != rst_pidns_level(item) + 1))) {
		pr_err("The pid namespace %u for children of %d is not nested in its own\n", ns->id, vpid(item));
		return -1;
	}

	pr_info("Task %d creates its children in pid namespace %u%s\n", vpid(item), ns->id,
		ns->pid.init_pid ? "" : ", which has no init");
	return 0;
}

/*
 * If @item creates the init of its pid namespace for children, it forks the
 * init first, before the other children in that namespace. Run on @item
 * before for_each_pstree_item() goes to its children.
 */
static void pid_for_children_init_first(struct pstree_item *item)
{
	struct pstree_item *child;
	struct ns_id *ns;

	if (!item->ids->has_pid_for_children_ns_id)
		return;

	ns = lookup_ns_by_id(item->ids->pid_for_children_ns_id, &pid_ns_desc);
	list_for_each_entry(child, &item->children, sibling) {
		if (vpid(child) == ns->pid.init_pid && rst_in_pid_for_children(child)) {
			list_move(&child->sibling, &item->children);
			break;
		}
	}
}

static int prepare_pstree_kobj_ids(void)
{
	struct pstree_item *item;

	if (rst_has_nested_pidns() && read_nested_pid_ns_img())
		return -1;

	if (read_userns_tree())
		return -1;

	/* Find a process with minimal pid for shared fd tables */
	for_each_pstree_item(item) {
		struct pstree_item *parent = item->parent;
		TaskKobjIdsEntry *ids;
		unsigned long cflags;

		if (!item->ids) {
			if (item == root_item) {
				pr_err("No IDS for root task.\n");
				pr_err("Images corrupted or too old criu was used for dump.\n");
				return -1;
			}

			/* A zombie, it is in the pid namespace of its parent */
			if (check_nested_pidns_task(item, 0))
				return -1;
			continue;
		}

		if (parent)
			ids = parent->ids;
		else
			ids = root_ids;

		/*
		 * Add some sanity check on image data.
		 */
		if (unlikely(!ids)) {
			pr_err("No kIDs provided, image corruption\n");
			return -1;
		}

		cflags = get_clone_mask(item->ids, ids);

		if (cflags & CLONE_FILES) {
			int ret;

			/*
			 * There might be a case when kIDs for
			 * root task are the same as in root_ids,
			 * thus it's image corruption and we should
			 * exit out.
			 */
			if (unlikely(!item->parent)) {
				pr_err("Image corruption on kIDs data\n");
				return -1;
			}

			ret = shared_fdt_prepare(item);
			if (ret)
				return ret;
		}

		rsti(item)->clone_flags = cflags;
		if (parent)
			/*
			 * Mount namespaces are setns()-ed at
			 * restore_task_mnt_ns() explicitly,
			 * no need in creating it with its own
			 * temporary namespace.
			 *
			 * Root task is exceptional -- it will
			 * be born in a fresh new mount namespace
			 * which will be populated with all other
			 * namespaces' entries.
			 */
			rsti(item)->clone_flags &= ~CLONE_NEWNS;

		/**
		 * Only child reaper can clone with CLONE_NEWPID
		 */
		if (rst_own_pid(item) != INIT_PID)
			rsti(item)->clone_flags &= ~CLONE_NEWPID;

		/* Nested uts and ipc namespaces are setns()-ed at restore_task_uts_ipc_ns() */
		if (parent && ns_per_id)
			rsti(item)->clone_flags &= ~(CLONE_NEWUTS | CLONE_NEWIPC);

		if (parent && rst_has_nested_userns()) {
			/* The task enters its user namespace at the end of its restore */
			rsti(item)->clone_flags &= ~CLONE_NEWUSER;
			/* The parent enters the pid namespace before the fork */
			if (rst_init_of_userns_pidns(item))
				rsti(item)->clone_flags &= ~CLONE_NEWPID;
		}

		cflags &= CLONE_ALLNS;

		if (rst_in_pid_for_children(item)) {
			/* The parent enters the pid namespace before the fork */
			if (check_pid_for_children_task(item))
				return -1;
			rsti(item)->clone_flags &= ~CLONE_NEWPID;
			cflags &= ~CLONE_NEWPID;
		} else if (parent && check_nested_pidns_task(item, cflags & CLONE_NEWPID))
			return -1;

		if (check_pid_for_children(item))
			return -1;
		pid_for_children_init_first(item);

		if (item == root_item) {
			pr_info("Will restore in %lx namespaces\n", cflags);
			root_ns_mask = cflags;
		} else if (cflags & ~((root_ns_mask & CLONE_SUBNS) | (rst_pidns_level(item) ? CLONE_NEWPID : 0) |
				      (rst_has_nested_userns() ? CLONE_NEWUSER : 0) |
				      (ns_per_id ? CLONE_NEWUTS | CLONE_NEWIPC : 0) |
				      (rst_copied_mnt_ns_img(item->ids->mnt_ns_id) ? CLONE_NEWNS : 0) |
				      (rst_net_ns_in_userns(item) ? CLONE_NEWNET : 0))) {
			/*
			 * Namespaces from CLONE_SUBNS can be nested, but in
			 * this case nobody can't share external namespaces of
			 * these types.
			 *
			 * Workaround for all other namespaces --
			 * all tasks should be in one namespace. And
			 * this namespace is either inherited from the
			 * criu or is created for the init task (only)
			 */
			pr_err("Can't restore sub-task in NS (cflags %lx)\n", cflags);
			return -1;
		}
	}

	pr_debug("NS mask to use %lx\n", root_ns_mask);
	return 0;
}

static int prepare_pstree_rseqs(void)
{
	struct pstree_item *item;

	for_each_pstree_item(item) {
		struct rst_rseq *rseqs;
		size_t sz = sizeof(*rseqs) * item->nr_threads;

		if (!task_alive(item))
			continue;

		rseqs = shmalloc(sz);
		if (!rseqs) {
			pr_err("prepare_pstree_rseqs shmalloc(%lu) failed\n", (unsigned long)sz);
			return -1;
		}

		memset(rseqs, 0, sz);

		rsti(item)->rseqe = rseqs;
	}

	return 0;
}

int prepare_pstree(void)
{
	int ret;
	pid_t pid_max = 0, kpid_max = 0, pid;
	int fd;
	char buf[21];

	fd = open_proc(PROC_GEN, PID_MAX_PATH);
	if (fd >= 0) {
		ret = read(fd, buf, sizeof(buf) - 1);
		close(fd);
		if (ret > 0) {
			buf[ret] = 0;
			kpid_max = strtoul(buf, NULL, 10);
			pr_debug("kernel pid_max=%d\n", kpid_max);
		}
	}

	ret = read_pstree_image(&pid_max);
	pr_debug("pstree pid_max=%d\n", pid_max);

	if (!ret && kpid_max && pid_max > kpid_max) {
		/* Try to set kernel pid_max */
		fd = open_proc_rw(PROC_GEN, PID_MAX_PATH);
		if (fd == -1)
			ret = -1;
		else {
			int len;

			len = snprintf(buf, sizeof(buf), "%u", pid_max + 1);
			if (len >= sizeof(buf)) {
				pr_err("pid_max value %u is too long\n", pid_max + 1);
				ret = -1;
			} else if (write(fd, buf, len) < 0) {
				pr_perror("Can't set kernel pid_max=%s", buf);
				ret = -1;
			} else
				pr_info("kernel pid_max pushed to %s\n", buf);
			close(fd);
		}
	}

	pid = getpid();

	if (!ret)
		/*
		 * Shell job may inherit sid/pgid from the current
		 * shell, not from image. Set things up for this.
		 */
		ret = prepare_pstree_for_shell_job(pid);
	if (!ret)
		/*
		 * Walk the collected tree and prepare for restoring
		 * of shared objects at clone time
		 */
		ret = prepare_pstree_kobj_ids();
	if (!ret)
		/*
		 * Session/Group leaders might be dead. Need to fix
		 * pstree with properly injected helper tasks.
		 */
		ret = prepare_pstree_ids(pid);
	if (!ret)
		/*
		 * We need to alloc shared buffers for RseqEntry'es
		 * arrays (one RseqEntry per pstree item thread).
		 *
		 * We need shared memory because we perform
		 * open_core() on the late stage inside
		 * restore_one_alive_task(), so that's the only
		 * way to transfer that data to the main CRIU process.
		 */
		ret = prepare_pstree_rseqs();

	return ret;
}

int prepare_dummy_pstree(void)
{
	pid_t dummy = 0;

	if (check_img_inventory(/* restore = */ false) == -1)
		return -1;

	if (prepare_task_entries() == -1)
		return -1;

	if (read_pstree_image(&dummy) == -1)
		return -1;

	return 0;
}

bool restore_before_setsid(struct pstree_item *child)
{
	int csid = child->born_sid == -1 ? child->sid : child->born_sid;

	if (child->parent->born_sid == csid)
		return true;

	return false;
}

struct pstree_item *pstree_item_by_virt(pid_t virt)
{
	struct pid *pid;

	pid = pstree_pid_by_virt(virt);
	if (pid == NULL)
		return NULL;
	BUG_ON(pid->state == TASK_THREAD);

	return pid->item;
}

struct pstree_item *pstree_item_by_real(pid_t real)
{
	struct pstree_item *item;

	for_each_pstree_item(item) {
		if (item->pid->real == real)
			return item;
	}
	return NULL;
}

int pid_to_virt(pid_t real)
{
	struct pstree_item *item;

	item = pstree_item_by_real(real);
	if (item)
		return vpid(item);
	return 0;
}
