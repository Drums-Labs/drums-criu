#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc = "Memory protection keys: the keys an mm has allocated, the key of each VMA and PKRU survive C/R";
const char *test_author = "Sahil Jagtap <sahil.jagtap45@gmail.com>";

/*
 * Chrome keeps memory under a protection key (PartitionAlloc's thread
 * isolation) and calls sys_pkey_mprotect() with that key again whenever it maps
 * more. After a restore that dropped the keys, that call fails with EINVAL and
 * Chrome crashes on the failed check (SIGILL). The test checks what such an
 * app relies on: each VMA keeps its key, every key the mm allocated is still
 * allocated (one is allocated but on no VMA, so only the mm's allocation map
 * knows about it), and PKRU keeps its rights.
 */

/* the raw system calls (older C libraries have no wrappers) */
static long sys_pkey_alloc(unsigned long flags, unsigned long rights)
{
	return syscall(__NR_pkey_alloc, flags, rights);
}

static long sys_pkey_mprotect(void *addr, size_t len, int prot, int k)
{
	return syscall(__NR_pkey_mprotect, addr, len, prot, k);
}

static unsigned int rdpkru(void)
{
	unsigned int eax, edx, ecx = 0;

	asm volatile(".byte 0x0f,0x01,0xee\n\t" : "=a"(eax), "=d"(edx) : "c"(ecx));
	return eax;
}

static void wrpkru(unsigned int pkru)
{
	asm volatile(".byte 0x0f,0x01,0xef\n\t" : : "a"(pkru), "c"(0), "d"(0));
}

/* the ProtectionKey of the VMA that starts at addr, -1 if none */
static int vma_pkey(void *addr)
{
	char line[512];
	unsigned long start, end;
	int in = 0, k = -1;
	FILE *f = fopen("/proc/self/smaps", "r");

	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		if (sscanf(line, "%lx-%lx ", &start, &end) == 2 && strchr(line, '-') < strchr(line, ' ')) {
			in = (start == (unsigned long)addr);
			continue;
		}
		if (in && sscanf(line, "ProtectionKey: %d", &k) == 1)
			break;
	}
	fclose(f);
	return k;
}

static sigjmp_buf jb;
static volatile int fault_code;

static void segv(int sig, siginfo_t *si, void *uc)
{
	fault_code = si->si_code;
	siglongjmp(jb, 1);
}

#ifndef SEGV_PKUERR
#define SEGV_PKUERR 4
#endif

/*
 * 1 if a write to p faults with SEGV_PKUERR, 0 if it succeeds, -1 on another
 * fault. A signal handler runs with the kernel's default PKRU, and leaving it
 * with siglongjmp() skips the sigreturn that would put the thread's PKRU
 * back, so it is put back here.
 */
static int write_faults(volatile char *p)
{
	unsigned int pkru = rdpkru();

	fault_code = 0;
	if (sigsetjmp(jb, 1) == 0) {
		*p = 'w';
		return 0;
	}
	wrpkru(pkru);
	return fault_code == SEGV_PKUERR ? 1 : -1;
}

#define PKRU_WD(k) (1u << (2 * (k) + 1))

int main(int argc, char **argv)
{
	long page = sysconf(_SC_PAGESIZE);
	struct sigaction sa = { .sa_sigaction = segv, .sa_flags = SA_SIGINFO };
	long k1, unused, k3, k;
	char *a, *b, *c;
	unsigned int pkru;

	test_init(argc, argv);

	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGSEGV, &sa, NULL)) {
		pr_perror("sigaction");
		return 1;
	}

	/* three keys; the second one stays on no VMA, so only the mm's allocation map knows it is taken */
	k1 = sys_pkey_alloc(0, 0);
	unused = sys_pkey_alloc(0, 0);
	k3 = sys_pkey_alloc(0, 0);
	if (k1 < 0 || unused < 0 || k3 < 0) {
		pr_perror("pkey_alloc");
		return 1;
	}

	a = mmap(NULL, 3 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	b = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (a == MAP_FAILED || b == MAP_FAILED) {
		pr_perror("mmap");
		return 1;
	}
	memset(a, 'a', 3 * page);
	memset(b, 'b', 2 * page);
	/* the middle page of a under k1 (three VMAs), all of b under k3 */
	if (sys_pkey_mprotect(a + page, page, PROT_READ | PROT_WRITE, k1) || sys_pkey_mprotect(b, 2 * page, PROT_READ | PROT_WRITE, k3)) {
		pr_perror("pkey_mprotect");
		return 1;
	}
	/* writes to k3 are disabled in this thread */
	wrpkru(rdpkru() | PKRU_WD(k3));
	pkru = rdpkru();
	if (write_faults(b) != 1) {
		fail("a write to a page under a write-disabled key did not fault with SEGV_PKUERR before C/R");
		return 1;
	}
	test_msg("keys %ld %ld(unused) %ld, pkru %#x\n", k1, unused, k3, pkru);

	test_daemon();
	test_waitsig();

	if (vma_pkey(a + page) != k1 || vma_pkey(a) != 0 || vma_pkey(b) != k3) {
		fail("VMA keys after C/R: %d %d %d, expected 0 %ld %ld", vma_pkey(a), vma_pkey(a + page), vma_pkey(b), k1, k3);
		return 1;
	}
	if (rdpkru() != pkru) {
		fail("PKRU %#x after C/R, %#x before", rdpkru(), pkru);
		return 1;
	}
	if (write_faults(b) != 1) {
		fail("a write to a page under a write-disabled key did not fault with SEGV_PKUERR after C/R");
		return 1;
	}
	if (write_faults(a + page) != 0) {
		fail("a write to a page under a writable key faulted after C/R");
		return 1;
	}
	if (a[0] != 'a' || a[2 * page] != 'a' || b[page] != 'b') {
		fail("data changed");
		return 1;
	}
	/* what Chrome does: map more memory under its key; the allocated-but-unused key works too */
	c = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (c == MAP_FAILED || sys_pkey_mprotect(c, page, PROT_READ | PROT_WRITE, k1) ||
	    sys_pkey_mprotect(c, page, PROT_READ | PROT_WRITE, unused)) {
		fail("pkey_mprotect with an allocated key failed after C/R");
		return 1;
	}
	/* the allocation map came back: the next key handed out is a new one */
	k = sys_pkey_alloc(0, 0);
	if (k < 0 || k == k1 || k == k3 || k == unused) {
		fail("pkey_alloc after C/R returned %ld (allocated: %ld %ld %ld)", k, k1, unused, k3);
		return 1;
	}

	pass();
	return 0;
}
