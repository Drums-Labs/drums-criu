/*
 * Memory template server: see include/pageshare.h.
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>

#include "types.h"
#include "cr_options.h"
#include "common/list.h"
#include "image.h"
#include "imgset.h"
#include "kerndat.h"
#include "log.h"
#include "pagemap.h"
#include "protobuf.h"
#include "servicefd.h"
#include "util.h"
#include "vma.h"
#include "xmalloc.h"
#include "pstree.h"
#include "pageshare.h"

#include "images/mm.pb-c.h"
#include "images/pstree.pb-c.h"

#undef LOG_PREFIX
#define LOG_PREFIX "pageshare: "

#define TMPL_MAX_REQ (64 * 1024)

bool tmpl_child;

static struct tmpl_task *tmpl_tasks;
static unsigned int tmpl_nr_tasks;
static char tmpl_imgdir[PATH_MAX];
static int tmpl_conn = -1;

struct tmpl_file {
	char name[NAME_MAX + 1];
	dev_t dev;
	ino_t ino;
	off_t size;
	struct timespec mtime;
};
static struct tmpl_file *tmpl_files;
static unsigned int tmpl_nr_files;

bool tmpl_vma_eligible(VmaEntry *e)
{
	if (!vma_entry_is(e, VMA_AREA_REGULAR) || !vma_entry_is(e, VMA_ANON_PRIVATE))
		return false;
	if (e->end > kdat.task_size)
		return false;
	if (e->flags & (MAP_HUGETLB | MAP_GROWSDOWN | MAP_SHARED))
		return false;
	if (e->status & (VMA_AREA_AIORING | VMA_AREA_SHSTK | VMA_AREA_GUARD | VMA_EXT_PLUGIN | VMA_AREA_SYSVIPC |
			 VMA_AREA_VDSO | VMA_AREA_VVAR | VMA_AREA_VSYSCALL | VMA_AREA_UPROBES | VMA_AREA_MEMFD |
			 VMA_UNSUPP))
		return false;
	return true;
}

/*
 * A private VMA that is not templated but that a normal restore must premap
 * (mem.c vma_force_premap: a MAP_GROWSDOWN VMA right above another VMA, whose
 * guard page can not be restored in place; a shadow stack).  The template
 * keeps a reserved, unfilled slot for it in the task's region, in VMA order,
 * so the restore can premap it with premap_private_vma() inside the one
 * premap area the restorer keeps.
 */
bool tmpl_vma_slot(VmaEntry *e, VmaEntry *prev)
{
	if (tmpl_vma_eligible(e) || !vma_entry_is(e, VMA_AREA_REGULAR) || e->end > kdat.task_size)
		return false;
	if (e->flags & MAP_HUGETLB || e->status & VMA_EXT_PLUGIN)
		return false;
	if (e->status & VMA_AREA_SHSTK)
		return true;
	return (e->flags & MAP_GROWSDOWN) && vma_entry_is(e, VMA_ANON_PRIVATE) && prev && prev->end == e->start;
}

/* premap_private_vma() maps one page more below a growsdown VMA when the kernel hides its guard gap */
unsigned long tmpl_slot_len(VmaEntry *e)
{
	unsigned long l = e->end - e->start;

	if (kdat.stack_guard_gap_hidden && (e->flags & MAP_GROWSDOWN))
		l += PAGE_SIZE;
	return l;
}

struct tmpl_task *tmpl_find(unsigned int id)
{
	unsigned int i;

	for (i = 0; i < tmpl_nr_tasks; i++)
		if (tmpl_tasks[i].id == id)
			return &tmpl_tasks[i];
	return NULL;
}

/*
 * Every template region is MADV_DONTFORK except while forking a task whose
 * subtree needs it, so each fork copies the page tables of its subtree's
 * templates only, and each restorer unmaps only those.  A task's own region
 * is always DOFORK again before its restorer runs (tmpl_after_fork), so no
 * restored VMA keeps VM_DONTCOPY.  ENOMEM (a region this task never
 * inherited) is expected and ignored.
 */
static bool in_subtree(struct pstree_item *root, unsigned int id)
{
	struct pstree_item *c;

	if ((unsigned int)vpid(root) == id)
		return true;
	list_for_each_entry(c, &root->children, sibling)
		if (in_subtree(c, id))
			return true;
	return false;
}

/*
 * Each process keeps the mark state of every region (dontfork, gone) and calls madvise() only for a change: a forking
 * task used to madvise all regions twice per fork (about 140 calls walking thousands of template VMAs), and that was
 * a large part of the ~5 ms each fork of a desktop restore took.
 */
static void tmpl_mark(struct tmpl_task *t, bool fork)
{
	if (!t->len || t->gone || t->dontfork == !fork)
		return;
	if (madvise((void *)t->base, t->len, fork ? MADV_DOFORK : MADV_DONTFORK)) {
		if (errno == ENOMEM)
			t->gone = true;
		else
			pr_perror("madvise %s on the template of %u", fork ? "DOFORK" : "DONTFORK", t->id);
		return;
	}
	t->dontfork = !fork;
}

/*
 * In a task forked from a parent that marked the regions: what was MADV_DONTFORK there was not copied here.
 */
void tmpl_task_start(struct pstree_item *self)
{
	unsigned int i;

	for (i = 0; i < tmpl_nr_tasks; i++)
		if (tmpl_tasks[i].dontfork)
			tmpl_tasks[i].gone = true;
	tmpl_after_fork(self);
}

/*
 * In the parent, right after it forked @child: the child's subtree holds its regions now, and the parent never maps
 * them again, so it unmaps them.  Every later fork of this parent then copies (and skips) fewer VMAs.
 */
void tmpl_forked(struct pstree_item *child)
{
	unsigned int i;

	for (i = 0; i < tmpl_nr_tasks; i++) {
		struct tmpl_task *t = &tmpl_tasks[i];

		if (!t->len || t->gone || !in_subtree(child, t->id))
			continue;
		if (current && (unsigned int)vpid(current) == t->id)
			continue;
		if (munmap((void *)t->base, t->len))
			pr_perror("munmap the template of %u after forking %d", t->id, vpid(child));
		else
			t->gone = true;
	}
}

void tmpl_before_fork(struct pstree_item *child)
{
	unsigned int i;

	for (i = 0; i < tmpl_nr_tasks; i++)
		tmpl_mark(&tmpl_tasks[i], in_subtree(child, tmpl_tasks[i].id));
}

void tmpl_after_fork(struct pstree_item *self)
{
	unsigned int i;

	for (i = 0; i < tmpl_nr_tasks; i++)
		tmpl_mark(&tmpl_tasks[i], self && (unsigned int)vpid(self) == tmpl_tasks[i].id);
}

static VmaEntry *find_vma(MmEntry *mm, size_t *cur, unsigned long va)
{
	while (*cur < mm->n_vmas && va >= mm->vmas[*cur]->end)
		(*cur)++;
	if (*cur >= mm->n_vmas || va < mm->vmas[*cur]->start)
		return NULL;
	return mm->vmas[*cur];
}

/*
 * Parallel fill.  The pages of one task are copied from its pages image into the template with plain pread()s spread
 * over a few threads: a desktop checkpoint holds about 1 GB in tens of thousands of short runs, and one thread
 * reading them took 0.3-0.4 s of every fork's critical path.  The plan (destination, file offset, length) is made by
 * the ordinary page reader on this thread; the threads only call pread(), so no CRIU state is shared with them.
 * Entries the plan can not express (pages in a parent image, compressed blocks, a streamed or remote image, auto
 * dedup) are read by the page reader as before.  CRIU_TMPL_FILL_THREADS=1 turns it off.
 */
struct tmpl_job {
	void *dst;
	size_t len;
	off_t off;
	int fd;
};

struct tmpl_jobs {
	struct tmpl_job *v;
	size_t nr, cap, next;
	size_t bytes;
	pthread_mutex_t lock;
	int err;
};

static int tmpl_fill_threads(void)
{
	char *e = getenv("CRIU_TMPL_FILL_THREADS");
	int n = e ? atoi(e) : 8;

	if (n < 1)
		n = 1;
	if (n > 64)
		n = 64;
	return n;
}

static int tmpl_job_add(struct tmpl_jobs *j, void *dst, size_t len, off_t off, int fd)
{
	if (j->nr && j->v[j->nr - 1].fd == fd && (char *)j->v[j->nr - 1].dst + j->v[j->nr - 1].len == dst &&
	    j->v[j->nr - 1].off + (off_t)j->v[j->nr - 1].len == off) {
		j->v[j->nr - 1].len += len;
		j->bytes += len;
		return 0;
	}
	if (j->nr == j->cap) {
		size_t cap = j->cap ? j->cap * 2 : 256;
		struct tmpl_job *v = xrealloc(j->v, cap * sizeof(*v));

		if (!v)
			return -1;
		j->v = v;
		j->cap = cap;
	}
	j->v[j->nr++] = (struct tmpl_job){ .dst = dst, .len = len, .off = off, .fd = fd };
	j->bytes += len;
	return 0;
}

static int tmpl_job_run(struct tmpl_job *jb)
{
	size_t done = 0;

	while (done < jb->len) {
		ssize_t r = pread(jb->fd, (char *)jb->dst + done, jb->len - done, jb->off + done);

		if (r < 1)
			return r < 0 ? -errno : -EIO;
		done += r;
	}
	return 0;
}

static void *tmpl_fill_worker(void *arg)
{
	struct tmpl_jobs *j = arg;

	while (1) {
		size_t i;
		int r;

		pthread_mutex_lock(&j->lock);
		i = j->next++;
		pthread_mutex_unlock(&j->lock);
		if (i >= j->nr)
			break;
		r = tmpl_job_run(&j->v[i]);
		if (r) {
			pthread_mutex_lock(&j->lock);
			if (!j->err)
				j->err = r;
			pthread_mutex_unlock(&j->lock);
		}
	}
	return NULL;
}

/* Run every job; 0 or -errno of the first failure. */
static int tmpl_jobs_run(struct tmpl_jobs *j, int nthreads)
{
	pthread_t th[64];
	int i, started = 0;

	if (!j->nr)
		return 0;
	if (nthreads > 1 && j->bytes >= (8UL << 20)) {
		if ((size_t)nthreads > j->nr)
			nthreads = j->nr;
		pthread_mutex_init(&j->lock, NULL);
		for (i = 0; i < nthreads - 1; i++) {
			if (pthread_create(&th[i], NULL, tmpl_fill_worker, j))
				break;
			started++;
		}
		tmpl_fill_worker(j);
		for (i = 0; i < started; i++)
			pthread_join(th[i], NULL);
		pthread_mutex_destroy(&j->lock);
		return j->err;
	}
	for (j->next = 0; j->next < j->nr; j->next++) {
		int r = tmpl_job_run(&j->v[j->next]);

		if (r)
			return r;
	}
	return 0;
}

/*
 * Pages an incremental image keeps in its parent (criu dump --prev-images-dir, as a capture on top of the images the
 * tree was restored from or last captured into): find each run in the parent chain, as read_parent_page() does, and
 * plan a pread of it at its offset in the parent's pages image.  The parent readers only move forward, which holds
 * because the entries of every task are visited in address order.  Returns 0, or -1 when a page is in no parent (the
 * image is then not a complete snapshot: the template refuses it, as a restore would).
 */
static int tmpl_plan_parent(struct tmpl_jobs *j, struct page_read *pr, unsigned long va, unsigned long nr, char *dst,
			    unsigned int id)
{
	struct page_read *ppr = pr->parent;

	if (!ppr) {
		pr_err("task %u: pages at %#lx are in a parent image, but there is no parent\n", id, va);
		return -1;
	}
	while (nr) {
		unsigned long p_nr;

		if (ppr->seek_pagemap(ppr, va) <= 0) {
			pr_err("task %u: page %#lx is missing in the parent pagemap\n", id, va);
			return -1;
		}
		p_nr = ppr->pe->nr_pages - (va - ppr->pe->vaddr) / PAGE_SIZE;
		if (p_nr > nr)
			p_nr = nr;
		if (pagemap_in_parent(ppr->pe)) {
			if (tmpl_plan_parent(j, ppr, va, p_nr, dst, id))
				return -1;
			ppr->skip_pages(ppr, p_nr * PAGE_SIZE);
		} else if (pagemap_present(ppr->pe) && !ppr->pe->blocks && img_raw_fd(ppr->pi) >= 0) {
			if (tmpl_job_add(j, dst, p_nr * PAGE_SIZE, ppr->pi_off, img_raw_fd(ppr->pi)))
				return -1;
			ppr->skip_pages(ppr, p_nr * PAGE_SIZE);
		} else if (pagemap_present(ppr->pe)) {
			if (ppr->read_pages(ppr, va, p_nr, dst, 0) < 0)
				return -1;
		} else {
			/* a hole or zero run in the parent: the template keeps it as never-touched memory (zero) */
			ppr->skip_pages(ppr, p_nr * PAGE_SIZE);
		}
		nr -= p_nr;
		va += p_nr * PAGE_SIZE;
		dst += p_nr * PAGE_SIZE;
	}
	return 0;
}

/* Build one task's template: the eligible VMAs, contiguous and in VMA order, filled from the pages image. */
static int tmpl_build_task(unsigned int id, unsigned long *filled, unsigned int *nvmas)
{
	struct tmpl_task *t;
	struct cr_img *img;
	struct page_read pr;
	MmEntry *mm = NULL;
	unsigned long len = 0, at, *addr_of = NULL;
	size_t i, cur;
	unsigned int k, nslots = 0;
	void *base;
	int ret;
	struct tmpl_jobs jobs;
	int nthreads = tmpl_fill_threads();
	bool plan;

	img = open_image(CR_FD_MM, O_RSTR, id);
	if (!img)
		return -1;
	ret = pb_read_one_eof(img, &mm, PB_MM);
	close_image(img);
	if (ret < 0)
		return -1;
	if (ret == 0) {
		pr_info("task %u has no mm image (zombie or helper), no template\n", id);
		return 0;
	}
	if (mm->n_vmas == 0) {
		pr_err("task %u: old image without VMAs in mm.img is not supported\n", id);
		goto err;
	}

	addr_of = xzalloc(mm->n_vmas * sizeof(*addr_of));
	if (!addr_of)
		goto err;

	/*
	 * One unmapped page after every template VMA: adjacent VMAs that the dump
	 * recorded separately must not merge in the template (they would then
	 * share an anon_vma and merge again at their final addresses, which a
	 * normal restore does not do).
	 */
	for (i = 0; i < mm->n_vmas; i++) {
		if (tmpl_vma_eligible(mm->vmas[i]))
			len += mm->vmas[i]->end - mm->vmas[i]->start + PAGE_SIZE;
		else if (tmpl_vma_slot(mm->vmas[i], i ? mm->vmas[i - 1] : NULL))
			len += tmpl_slot_len(mm->vmas[i]) + PAGE_SIZE;
	}

	tmpl_tasks = xrealloc(tmpl_tasks, (tmpl_nr_tasks + 1) * sizeof(*tmpl_tasks));
	if (!tmpl_tasks)
		goto err;
	t = &tmpl_tasks[tmpl_nr_tasks];
	memset(t, 0, sizeof(*t));
	t->id = id;

	if (len == 0) {
		tmpl_nr_tasks++;
		goto out;
	}

	base = mmap(NULL, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
	if (base == MAP_FAILED) {
		pr_perror("task %u: can't reserve %lu bytes", id, len);
		goto err;
	}
	t->base = (unsigned long)base;
	t->len = len;
	t->v = xzalloc(mm->n_vmas * sizeof(*t->v));
	if (!t->v)
		goto err;

	at = t->base;
	for (i = 0, k = 0; i < mm->n_vmas; i++) {
		VmaEntry *e = mm->vmas[i];
		unsigned long l = e->end - e->start;
		int prot = e->prot;
		void *p;

		if (!tmpl_vma_eligible(e)) {
			if (!tmpl_vma_slot(e, i ? mm->vmas[i - 1] : NULL))
				continue;
			/* reserved only (PROT_NONE from the region mmap); filled by the restore itself */
			t->v[k].start = e->start;
			t->v[k].end = e->end;
			t->v[k].addr = at;
			t->v[k].slot = true;
			k++;
			nslots++;
			at += tmpl_slot_len(e) + PAGE_SIZE;
			continue;
		}
		/* The same protection a premapped VMA gets in premap_private_vma() */
		if (!(e->prot == PROT_NONE && (e->status & VMA_AREA_NOT_ACCOUNTABLE)))
			prot |= PROT_WRITE;
		p = mmap((void *)at, l, prot, e->flags | MAP_FIXED, -1, 0);
		if (p != (void *)at) {
			pr_perror("task %u: can't map template VMA %#lx-%#lx", id, (unsigned long)e->start,
				  (unsigned long)e->end);
			goto err;
		}
		t->v[k].start = e->start;
		t->v[k].end = e->end;
		t->v[k].addr = at;
		addr_of[i] = at;
		k++;
		at += l + PAGE_SIZE;
	}
	t->nr = k;
	*nvmas += k - nslots;
	if (nslots)
		pr_info("task %u: %u premap slots reserved in the template\n", id, nslots);
	tmpl_nr_tasks++;

	ret = open_page_read(id, &pr, PR_TASK);
	if (ret <= 0) {
		pr_err("task %u: can't open the page read\n", id);
		goto err;
	}

	cur = 0;
	memset(&jobs, 0, sizeof(jobs));
	plan = nthreads > 1 && !pr.streamed && !opts.auto_dedup;
	while ((ret = pr.advance(&pr)) > 0) {
		unsigned long va = (unsigned long)decode_pointer(pr.pe->vaddr);
		unsigned long nr = pr.pe->nr_pages, j = 0;

		while (j < nr) {
			VmaEntry *e = find_vma(mm, &cur, va);
			unsigned long n;

			if (!e) {
				pr_err("task %u: page %#lx outside every VMA\n", id, va);
				ret = -1;
				break;
			}
			n = min(nr - j, (e->end - va) / PAGE_SIZE);
			if (addr_of[cur]) {
				void *dst = (void *)(addr_of[cur] + (va - e->start));

				if (pagemap_in_parent(pr.pe)) {
					if (tmpl_plan_parent(&jobs, &pr, va, n, dst, id)) {
						ret = -1;
						break;
					}
					pr.skip_pages(&pr, n * PAGE_SIZE);
				} else if (plan && pagemap_present(pr.pe) && !pr.pe->blocks && img_raw_fd(pr.pi) >= 0) {
					if (tmpl_job_add(&jobs, dst, n * PAGE_SIZE, pr.pi_off, img_raw_fd(pr.pi))) {
						ret = -1;
						break;
					}
					pr.skip_pages(&pr, n * PAGE_SIZE);
				} else if (pr.read_pages(&pr, va, n, dst, 0) < 0) {
					ret = -1;
					break;
				}
				*filled += n;
			} else {
				pr.skip_pages(&pr, n * PAGE_SIZE);
			}
			va += n * PAGE_SIZE;
			j += n;
		}
		if (ret < 0)
			break;
	}
	if (pr.sync(&pr))
		ret = -1;
	if (ret >= 0 && jobs.nr) {
		int r = tmpl_jobs_run(&jobs, nthreads);

		if (r) {
			errno = -r;
			pr_perror("task %u: can't fill the template from the pages image", id);
			ret = -1;
		}
	}
	xfree(jobs.v);
	pr.close(&pr);
	if (ret < 0)
		goto err;
out:
	xfree(addr_of);
	mm_entry__free_unpacked(mm, NULL);
	return 0;
err:
	xfree(addr_of);
	if (mm)
		mm_entry__free_unpacked(mm, NULL);
	return -1;
}

static int tmpl_record_files(struct tmpl_file **out, unsigned int *nr)
{
	int dfd = dup(get_service_fd(IMG_FD_OFF));
	struct dirent *de;
	DIR *d;

	*out = NULL;
	*nr = 0;
	if (dfd < 0)
		return -1;
	d = fdopendir(dfd);
	if (!d) {
		close(dfd);
		return -1;
	}
	rewinddir(d);
	while ((de = readdir(d))) {
		size_t l = strlen(de->d_name);
		struct stat st;
		struct tmpl_file *f;

		if (l < 5 || strcmp(de->d_name + l - 4, ".img"))
			continue;
		if (fstatat(dirfd(d), de->d_name, &st, AT_SYMLINK_NOFOLLOW) || !S_ISREG(st.st_mode))
			continue;
		*out = xrealloc(*out, (*nr + 1) * sizeof(**out));
		if (!*out) {
			closedir(d);
			return -1;
		}
		f = &(*out)[(*nr)++];
		memset(f, 0, sizeof(*f));
		memcpy(f->name, de->d_name, min_t(size_t, l, NAME_MAX));
		f->dev = st.st_dev;
		f->ino = st.st_ino;
		f->size = st.st_size;
		f->mtime = st.st_mtim;
	}
	closedir(d);
	return 0;
}

static int tmpl_build(void)
{
	struct timespec t0, t1;
	struct cr_img *img;
	unsigned int *ids = NULL, nids = 0, i, nvmas = 0;
	unsigned long filled = 0, mapped = 0;
	int ret;

	clock_gettime(CLOCK_MONOTONIC, &t0);

	img = open_image(CR_FD_PSTREE, O_RSTR);
	if (!img)
		return -1;
	while (1) {
		PstreeEntry *e;

		ret = pb_read_one_eof(img, &e, PB_PSTREE);
		if (ret <= 0)
			break;
		ids = xrealloc(ids, (nids + 1) * sizeof(*ids));
		if (!ids) {
			ret = -1;
			break;
		}
		ids[nids++] = e->pid;
		pstree_entry__free_unpacked(e, NULL);
	}
	close_image(img);
	if (ret < 0)
		return -1;

	for (i = 0; i < nids; i++)
		if (tmpl_build_task(ids[i], &filled, &nvmas))
			return -1;
	for (i = 0; i < tmpl_nr_tasks; i++)
		mapped += tmpl_tasks[i].len;

	if (tmpl_record_files(&tmpl_files, &tmpl_nr_files))
		return -1;

	clock_gettime(CLOCK_MONOTONIC, &t1);
	pr_msg("pageshare: template ready: %u tasks, %u template VMAs, %lu bytes mapped, %lu pages (%lu bytes) filled, %u image files pinned, %.3f s\n",
	       tmpl_nr_tasks, nvmas, mapped, filled, filled * PAGE_SIZE, tmpl_nr_files,
	       (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9);
	xfree(ids);
	return 0;
}

static int join_peer_cgroup(pid_t peer)
{
	char path[PATH_MAX + 32], line[PATH_MAX], pidbuf[32];
	FILE *f;
	int fd, ok = 0;

	snprintf(path, sizeof(path), "/proc/%d/cgroup", peer);
	f = fopen(path, "r");
	if (!f) {
		pr_perror("Can't read %s", path);
		return -1;
	}
	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, "0::", 3))
			continue;
		line[strcspn(line, "\n")] = 0;
		snprintf(path, sizeof(path), "/sys/fs/cgroup%s/cgroup.procs", line + 3);
		ok = 1;
		break;
	}
	fclose(f);
	if (!ok) {
		pr_err("No cgroup v2 line for the client %d\n", peer);
		return -1;
	}
	fd = open(path, O_WRONLY);
	if (fd < 0) {
		pr_perror("Can't open %s", path);
		return -1;
	}
	snprintf(pidbuf, sizeof(pidbuf), "%d", getpid());
	if (write(fd, pidbuf, strlen(pidbuf)) < 0) {
		pr_perror("Can't join %s", path);
		close(fd);
		return -1;
	}
	close(fd);
	pr_info("joined %s\n", path);
	return 0;
}

static int join_peer_mntns(pid_t peer)
{
	char path[64];
	int fd;

	snprintf(path, sizeof(path), "/proc/%d/ns/mnt", peer);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		pr_perror("Can't open %s", path);
		return -1;
	}
	if (setns(fd, CLONE_NEWNS)) {
		pr_perror("Can't join the client's mount namespace");
		close(fd);
		return -1;
	}
	close(fd);
	return 0;
}

/*
 * The server runs with a low oom_score_adj (the caller protects it from the
 * OOM killer: one server serves every restore of its checkpoint). Its forked
 * child must not pass that protection on to the restored tasks: criu writes
 * a task's oom_score_adj only when the image holds a non-zero value, so every
 * other task would inherit the server's. The child takes the client's value,
 * as a criu run by the client itself would have.
 */
static int take_peer_oom_score_adj(pid_t peer)
{
	char path[64], buf[16];
	ssize_t n;
	int fd;

	snprintf(path, sizeof(path), "/proc/%d/oom_score_adj", peer);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		pr_perror("Can't open %s", path);
		return -1;
	}
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0) {
		pr_perror("Can't read %s", path);
		return -1;
	}
	buf[n] = 0;
	fd = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);
	if (fd < 0) {
		pr_perror("Can't open /proc/self/oom_score_adj");
		return -1;
	}
	if (write(fd, buf, strlen(buf)) < 0) {
		pr_perror("Can't set oom_score_adj %s", buf);
		close(fd);
		return -1;
	}
	close(fd);
	buf[strcspn(buf, "\n")] = 0;
	pr_info("took the client's oom_score_adj %s\n", buf);
	return 0;
}

/* In the forked child: take the client's cgroup, oom_score_adj, mount namespace and stdio, and turn its request into argv. */
static int tmpl_child_setup(int c, char *buf, size_t len, int *fds, int nfds, pid_t peer, int *pargc, char ***pargv)
{
	char **argv;
	int argc = 0, i;
	size_t off;

	tmpl_child = true;
	tmpl_conn = c;
	signal(SIGCHLD, SIG_DFL);
	tmpl_after_fork(NULL); /* criu's own helpers inherit no template */

	if (join_peer_cgroup(peer) || take_peer_oom_score_adj(peer) || join_peer_mntns(peer))
		return -1;

	for (i = 0; i < nfds && i < 3; i++) {
		if (dup2(fds[i], i) < 0) {
			pr_perror("Can't take the client's fd %d", i);
			return -1;
		}
		close(fds[i]);
	}

	for (off = 0; off < len; off += strlen(buf + off) + 1)
		argc++;
	argv = xzalloc((argc + 1) * sizeof(char *));
	if (!argv)
		return -1;
	for (off = 0, i = 0; off < len; off += strlen(buf + off) + 1)
		argv[i++] = buf + off;
	for (i = 0; i < argc; i++)
		if (!strncmp(argv[i], "--template-server", 17)) {
			pr_err("A template request can't carry %s\n", argv[i]);
			return -1;
		}
	if (argc < 2 || strcmp(argv[1], "restore")) {
		pr_err("A template request must be a 'restore' command line\n");
		return -1;
	}
	*pargc = argc;
	*pargv = argv;
	return 0;
}

int tmpl_serve(int *pargc, char ***pargv)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	int sk;

	if (!realpath(opts.imgs_dir, tmpl_imgdir)) {
		pr_perror("Can't resolve the images dir %s", opts.imgs_dir);
		return -1;
	}
	if (tmpl_build())
		return -1;

	if (strlen(opts.template_server) >= sizeof(addr.sun_path)) {
		pr_err("Socket path too long\n");
		return -1;
	}
	strcpy(addr.sun_path, opts.template_server);
	unlink(addr.sun_path);
	sk = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
	if (sk < 0 || bind(sk, (struct sockaddr *)&addr, sizeof(addr)) || chmod(addr.sun_path, 0600) ||
	    listen(sk, 64)) {
		pr_perror("Can't listen on %s", addr.sun_path);
		return -1;
	}
	if (opts.pidfile) {
		FILE *f = fopen(opts.pidfile, "w");

		if (f) {
			fprintf(f, "%d", getpid());
			fclose(f);
		}
	}
	signal(SIGCHLD, SIG_IGN); /* children are reaped by the kernel */
	pr_msg("pageshare: serving %s on %s (pid %d)\n", tmpl_imgdir, addr.sun_path, getpid());

	while (1) {
		char *buf = xmalloc(TMPL_MAX_REQ);
		char cbuf[CMSG_SPACE(3 * sizeof(int))];
		struct iovec iov = { .iov_base = buf, .iov_len = TMPL_MAX_REQ - 1 };
		struct msghdr mh = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = cbuf, .msg_controllen = sizeof(cbuf) };
		struct ucred cr;
		socklen_t crl = sizeof(cr);
		struct cmsghdr *ch;
		int fds[3] = { -1, -1, -1 }, nfds = 0, c, i;
		ssize_t n;
		pid_t pid;

		if (!buf)
			return -1;
		c = accept4(sk, NULL, NULL, SOCK_CLOEXEC);
		if (c < 0) {
			xfree(buf);
			if (errno == EINTR)
				continue;
			pr_perror("accept");
			return -1;
		}
		n = recvmsg(c, &mh, MSG_CMSG_CLOEXEC);
		if (n <= 0 || getsockopt(c, SOL_SOCKET, SO_PEERCRED, &cr, &crl)) {
			pr_perror("Bad request");
			close(c);
			xfree(buf);
			continue;
		}
		buf[n] = 0;
		for (ch = CMSG_FIRSTHDR(&mh); ch; ch = CMSG_NXTHDR(&mh, ch))
			if (ch->cmsg_level == SOL_SOCKET && ch->cmsg_type == SCM_RIGHTS) {
				nfds = (ch->cmsg_len - CMSG_LEN(0)) / sizeof(int);
				if (nfds > 3)
					nfds = 3;
				memcpy(fds, CMSG_DATA(ch), nfds * sizeof(int));
			}

		pid = fork();
		if (pid == 0) {
			close(sk);
			if (tmpl_child_setup(c, buf, n, fds, nfds, cr.pid, pargc, pargv)) {
				tmpl_child_report(-1);
				exit(1);
			}
			return 0;
		}
		if (pid < 0)
			pr_perror("fork");
		else
			pr_info("request from pid %d -> child %d\n", cr.pid, pid);
		for (i = 0; i < nfds; i++)
			close(fds[i]);
		close(c);
		xfree(buf);
	}
}

int tmpl_child_check(void)
{
	struct tmpl_file *now;
	unsigned int nr, i;

	/*
	 * The request may name another directory (a slot's hard-linked copy), but
	 * every image file in it must be the very inode the template was built
	 * from, unchanged: a copied or rewritten checkpoint is refused.
	 */
	if (tmpl_record_files(&now, &nr))
		return -1;
	if (nr != tmpl_nr_files) {
		pr_err("The images dir has %u image files, the template was built from %u\n", nr, tmpl_nr_files);
		return -1;
	}
	for (i = 0; i < nr; i++) {
		unsigned int j;

		for (j = 0; j < tmpl_nr_files; j++)
			if (!strcmp(now[i].name, tmpl_files[j].name))
				break;
		if (j == tmpl_nr_files || now[i].dev != tmpl_files[j].dev || now[i].ino != tmpl_files[j].ino ||
		    now[i].size != tmpl_files[j].size || now[i].mtime.tv_sec != tmpl_files[j].mtime.tv_sec ||
		    now[i].mtime.tv_nsec != tmpl_files[j].mtime.tv_nsec) {
			pr_err("Image file %s changed since the template was built\n", now[i].name);
			return -1;
		}
	}
	xfree(now);
	pr_info("request %s matches the template %s (%u image files, same inodes)\n", opts.imgs_dir, tmpl_imgdir, nr);
	return 0;
}

void tmpl_child_report(int ret)
{
	int rc = ret;

	if (tmpl_conn < 0)
		return;
	if (send(tmpl_conn, &rc, sizeof(rc), MSG_NOSIGNAL) != sizeof(rc))
		pr_perror("Can't report the result to the client");
	close(tmpl_conn);
	tmpl_conn = -1;
}
