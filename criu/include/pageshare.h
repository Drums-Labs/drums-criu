#ifndef __CR_PAGESHARE_H__
#define __CR_PAGESHARE_H__

#include <stdbool.h>

#include "images/vma.pb-c.h"

/*
 * Memory template server ("criu restore --template-server SOCK").
 *
 * The server reads one checkpoint once, builds every task's private
 * anonymous memory in its own address space, laid out exactly like the
 * premap area a normal restore would build, and then forks one child per
 * restore request.  Each child is a normal criu restore that inherits the
 * template copy-on-write, so every task restored by it starts with its
 * private anonymous pages shared with the template (and with every other
 * restore made by the same server) instead of reading a private copy.
 * The VMAs stay private anonymous mappings: /proc/pid/maps, fork, mremap
 * and MADV_DONTNEED (zero-fill) keep their usual meaning.
 */

struct tmpl_vma {
	unsigned long start;
	unsigned long end;
	unsigned long addr; /* where the content sits in the template */
	bool slot;	    /* reserved, not filled: the restore premaps this VMA here (vma_force_premap) */
};

struct tmpl_task {
	unsigned int id;
	unsigned long base;
	unsigned long len;
	unsigned int nr;
	struct tmpl_vma *v;
	bool dontfork; /* the region is MADV_DONTFORK in this process now */
	bool gone;     /* this process does not map the region (not inherited, or dropped) */
};

extern bool tmpl_child;

extern bool tmpl_vma_eligible(VmaEntry *e);
extern bool tmpl_vma_slot(VmaEntry *e, VmaEntry *prev);
extern unsigned long tmpl_slot_len(VmaEntry *e);
extern struct tmpl_task *tmpl_find(unsigned int id);

struct pstree_item;
/* Around each fork of a restored task: the child inherits only the template regions of its own subtree. */
extern void tmpl_before_fork(struct pstree_item *child);
extern void tmpl_after_fork(struct pstree_item *self);
extern void tmpl_task_start(struct pstree_item *self);
extern void tmpl_forked(struct pstree_item *child);

/* Returns 0 only in a forked child, with the request's argv; never returns in the server unless it fails. */
extern int tmpl_serve(int *argc, char ***argv);
extern int tmpl_child_check(void);
extern void tmpl_child_report(int ret);

#endif
