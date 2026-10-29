#ifndef __CR_RST_INFO_H__
#define __CR_RST_INFO_H__

#include "asm/restore.h"
#include "common/lock.h"
#include "common/list.h"
#include "vma.h"
#include "kerndat.h"
#include "compression.h"
#include "images/mm.pb-c.h"
#include "images/core.pb-c.h"

/*
 * A helper of criu in a pid namespace that writes its ns_last_pid for the
 * restorer of a task in a nested user namespace, which can't set its tids
 * at that level with clone3(). See rst_tid_cursors().
 */
#define MAX_PIDNS_CURSORS 16

#define PIDNS_CURSOR_SET   1 /* ns_last_pid = value */
#define PIDNS_CURSOR_CHECK 2 /* is ns_last_pid value? */

struct pidns_cursor {
	futex_t ready; /* 1 once the helper runs, 2 if it could not start */
	futex_t req;   /* bumped by the restorer for each request */
	futex_t ack;   /* set to req by the helper once done */
	int op;
	int value;
	int ret;
	pid_t helper_pid; /* the pid of the helper at every level */
	int nr_levels;	  /* the levels from the one of the root task down */
};

struct task_entries {
	int nr_threads, nr_tasks, nr_helpers;
	futex_t nr_in_progress;
	futex_t start;
	atomic_t cr_err;
	mutex_t userns_sync_lock;
	mutex_t cgroupd_sync_lock;
	mutex_t last_pid_mutex;
	struct decompression_shared_budget decompression_budget;
	int asyncd_sk_id;
	int nr_pidns_cursors;
	struct pidns_cursor pidns_cursors[MAX_PIDNS_CURSORS];
	bool pidns_cursord_started;
	int pidns_cursord_sk_id;
};

struct fdt {
	int nr;	   /* How many tasks share this fd table */
	pid_t pid; /* Who should restore this fd table */
	/*
	 * The fd table is ready for restoing, if fdt_lock is equal to nr
	 * The fdt table was restored, if fdt_lock is equal to nr + 1
	 */
	futex_t fdt_lock;
};

struct rst_rseq {
	uint64_t rseq_abi_pointer;
	uint64_t rseq_cs_pointer;
};

#ifndef ARCH_RST_INFO
struct rst_arch_info {
};
#endif

struct rst_info {
	struct list_head fds;

	void *premmapped_addr;
	unsigned long premmapped_len;
	unsigned long clone_flags;

	void *munmap_restorer;

	int service_fd_id;
	struct fdt *fdt;

	struct vm_area_list vmas;
	MmEntry *mm;
	struct list_head vma_io;
	unsigned int pages_img_id;

	u32 cg_set;

	union {
		struct pstree_item *pgrp_leader;
		futex_t pgrp_set;
	};

	struct file_desc *cwd;
	struct file_desc *root;
	bool has_umask;
	u32 umask;

	/*
	 * We set this flag when process has seccomp filters
	 * so that we know to suspend them before we unmap the
	 * restorer blob.
	 */
	bool has_seccomp;
	/*
	 * To be compatible with old images where filters
	 * are bound to group leader and we need to use tsync flag.
	 */
	bool has_old_seccomp_filter;

	struct rst_rseq *rseqe;

	/*
	 * RLIMIT_FSIZE from the image. The restorer does not set it (it
	 * writes the restore log until its last instruction); criu sets it
	 * once the task is stopped on its final rt_sigreturn.
	 */
	bool has_fsize_rlim;
	u64 fsize_rlim_cur;
	u64 fsize_rlim_max;

	/*
	 * The ids of a task in a nested pid namespace at every pid namespace
	 * level, from the one of the root task down, as in the pstree image:
	 * nr_ns_levels ids in ns_pid, ns_pgid and ns_sid, and nr_threads *
	 * nr_ns_levels ids in thread_ns_pid. nr_ns_levels is 0 for the tasks
	 * in the pid namespace of the root task, which have one level only.
	 */
	int nr_ns_levels;
	pid_t *ns_pid;
	pid_t *ns_pgid;
	pid_t *ns_sid;
	pid_t *thread_ns_pid;

	futex_t shstk_enable;
	futex_t shstk_unlock;

	struct rst_arch_info arch_info;
};

extern struct task_entries *task_entries;

static inline void lock_last_pid(void)
{
	mutex_lock(&task_entries->last_pid_mutex);
}

static inline void unlock_last_pid(void)
{
	mutex_unlock(&task_entries->last_pid_mutex);
}

#endif /* __CR_RST_INFO_H__ */
