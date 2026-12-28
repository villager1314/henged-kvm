// SPDX-License-Identifier: GPL-2.0-only
/* Bounded, benign coverage of two private VMs and host return from KVM_RUN. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/kvm.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define PAGE 4096
#define CODE 0x400000UL
#define DATA 0x500000UL
#define DEVICE 0x10000000UL
#define CORE(member) (KVM_REG_ARM64 | KVM_REG_ARM_CORE | KVM_REG_SIZE_U64 | KVM_REG_ARM_CORE_REG(member))

struct guest {
	int vm, cpu;
	uint32_t *code;
	uint64_t *data;
	struct kvm_run *run;
};

static void *pages(unsigned int count)
{
	void *p = mmap(NULL, count * PAGE, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	assert(p != MAP_FAILED);
	return p;
}

static uint64_t reg(int fd, uint64_t id, uint64_t value, int write)
{
	struct kvm_one_reg r = { .id = id, .addr = (uintptr_t)&value };

	assert(!ioctl(fd, write ? KVM_SET_ONE_REG : KVM_GET_ONE_REG, &r));
	return value;
}

#define PUT(g, member, val) ((void)reg((g)->cpu, CORE(member), val, 1))
#define GET(g, member) reg((g)->cpu, CORE(member), 0, 0)

static void slot(struct guest *g, unsigned int n, uint64_t ipa, void *backing, unsigned int flags)
{
	struct kvm_userspace_memory_region r = {
		.slot = n, .guest_phys_addr = ipa, .userspace_addr = (uintptr_t)backing,
		.memory_size = backing ? PAGE : 0, .flags = flags,
	};

	assert(!ioctl(g->vm, KVM_SET_USER_MEMORY_REGION, &r));
}

static int run(struct guest *g)
{
	int ret;

	do {
		ret = ioctl(g->cpu, KVM_RUN, 0);
	} while (ret < 0 && errno == EAGAIN);
	return ret;
}

static void mmio(struct guest *g, uint64_t addr, int write, uint64_t value)
{
	assert(!run(g));
	assert(g->run->exit_reason == KVM_EXIT_MMIO && g->run->mmio.phys_addr == addr &&
	       g->run->mmio.is_write == write && g->run->mmio.len == sizeof(value));
	if (write) {
		uint64_t actual;

		memcpy(&actual, g->run->mmio.data, sizeof(actual));
		assert(actual == value);
	} else {
		memcpy(g->run->mmio.data, &value, sizeof(value));
	}
}

static void complete(struct guest *g)
{
	g->run->immediate_exit = 1;
	assert(run(g) < 0 && errno == EINTR);
	g->run->immediate_exit = 0;
}

static struct guest create(int dev, unsigned int tag)
{
	struct guest g = { .vm = ioctl(dev, KVM_CREATE_VM, 0), .code = pages(1), .data = pages(2) };
	struct kvm_vcpu_init init;
	const uint32_t program[] = {
		0xf9400003,                    /* LDR X3,[X0] */
		0x91000063 | (tag << 10),       /* per-VM ADD X3,X3,#tag */
		0xf9000003,                    /* STR X3,[X0] */
		0xf9000023,                    /* STR X3,[X1]: exit */
		0x17fffffc,                    /* B back to first LDR */
	};

	assert(g.vm >= 0 && !ioctl(g.vm, KVM_ARM_PREFERRED_TARGET, &init));
	memcpy(g.code, program, sizeof(program));
	g.code[16] = 0xc89ffc03;             /* STLR X3,[X0]: signal test rendezvous */
	g.code[17] = 0x14000000;             /* B . */
	g.data[0] = tag * 1000;
	g.data[PAGE / sizeof(*g.data)] = 0x42420000 + tag; /* not registered */
	slot(&g, 0, CODE, g.code, KVM_MEM_READONLY);
	slot(&g, 1, DATA, g.data, 0);
	g.cpu = ioctl(g.vm, KVM_CREATE_VCPU, 0);
	assert(g.cpu >= 0 && !ioctl(g.cpu, KVM_ARM_VCPU_INIT, &init));
	g.run = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, g.cpu, 0);
	assert(g.run != MAP_FAILED);
	PUT(&g, regs.pc, CODE);
	PUT(&g, regs.regs[0], DATA);
	PUT(&g, regs.regs[1], DEVICE);
	return g;
}

static void check_owner(struct guest *g)
{
	pid_t child;
	int status;

	assert(mprotect(g->run, PAGE, PROT_READ | PROT_EXEC) == -1 && errno == EACCES);
	child = fork();
	assert(child >= 0);
	if (!child) {
		uint64_t value = 0;
		struct kvm_one_reg r = { .id = CORE(regs.pc), .addr = (uintptr_t)&value };

		assert(ioctl(g->vm, KVM_CREATE_VCPU, 1) == -1 && errno == EIO);
		assert(ioctl(g->cpu, KVM_GET_ONE_REG, &r) == -1 && errno == EIO);
		assert(mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, g->cpu, 0) == MAP_FAILED &&
		       errno == EIO);
		_exit(0);
	}
	assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
	puts("PASS inherited VM/vCPU FDs rejected in a different mm; owner run mapping stayed non-executable");
}

static void close_guest(struct guest *g)
{
	assert(!munmap(g->run, PAGE));
	close(g->cpu);
	close(g->vm);
	assert(!munmap(g->code, PAGE) && !munmap(g->data, 2 * PAGE));
}

static volatile sig_atomic_t got_signal;

static void handler(int signo)
{
	got_signal = signo;
}

static void *run_until_signal(void *arg)
{
	struct guest *g = arg;
	uint64_t before = 0x1155aa33;

	assert(run(g) < 0 && errno == EINTR);
	assert(got_signal == SIGUSR1);
	assert(GET(g, regs.pc) == CODE + 17 * 4);
	assert(GET(g, regs.pstate) == 0x3c5);
	assert(GET(g, regs.regs[3]) == before);
	return NULL;
}

static void signal_return(struct guest *g)
{
	struct sigaction sa = { .sa_handler = handler };
	pthread_t receiver;
	_Atomic uint64_t *ready = (_Atomic uint64_t *)g->data;
	uint64_t value = 0x1155aa33;

	assert(!sigemptyset(&sa.sa_mask) && !sigaction(SIGUSR1, &sa, NULL));
	atomic_store(ready, 0);
	PUT(g, regs.pc, CODE + 16 * 4);
	PUT(g, regs.pstate, 0x3c5);         /* guest EL1h, all guest DAIF bits masked */
	PUT(g, regs.regs[3], value);
	assert(!pthread_create(&receiver, NULL, run_until_signal, g));
	while (atomic_load_explicit(ready, memory_order_acquire) != value)
		sched_yield();
	assert(!pthread_kill(receiver, SIGUSR1));
	assert(!pthread_join(receiver, NULL));
	puts("PASS host pthread signal interrupted masked guest branch; host handler and guest PC/PSTATE/GPR verified");
}

int main(void)
{
	int dev;

	setbuf(stdout, NULL);
	alarm(15);
	assert(sysconf(_SC_PAGESIZE) == PAGE);
	dev = open("/dev/kvm", O_RDWR | O_CLOEXEC);
	assert(dev >= 0);
	struct guest a = create(dev, 1), b = create(dev, 7);
	uint64_t *replacement = pages(1);
	check_owner(&a);
	for (unsigned int n = 1; n <= 64; n++) {
		mmio(&a, DEVICE, 1, 1000 + n);
		complete(&a);
		mmio(&b, DEVICE, 1, 7000 + 7 * n);
		complete(&b);
		assert(a.data[0] == 1000 + n && b.data[0] == 7000 + 7 * n);
	}
	/* Read from an unregistered IPA adjacent to A's slot. The VMM,
	 * not the unregistered page next to its backing, supplies the value. */
	PUT(&a, regs.regs[0], DATA + PAGE);
	mmio(&a, DATA + PAGE, 0, 0x6600);
	mmio(&a, DATA + PAGE, 1, 0x6601);
	mmio(&a, DEVICE, 1, 0x6601);
	complete(&a);
	assert(a.data[PAGE / sizeof(*a.data)] == 0x42420001);
	assert(b.data[PAGE / sizeof(*b.data)] == 0x42420007);
	puts("PASS two VM-private code and data backings at the same IPAs; unregistered guard read/write exits stay in VMM");

	/* A data access to the running code page sees the original bytes,
	 * even when the module executes a separate scan/rewrite copy. */
	uint64_t original;
	memcpy(&original, a.code, sizeof(original));
	PUT(&a, regs.regs[0], CODE);
	mmio(&a, CODE, 1, original + 1);
	mmio(&a, DEVICE, 1, original + 1);
	complete(&a);
	assert(!memcmp(&original, a.code, sizeof(original)));
	PUT(&a, regs.regs[0], DATA);
	puts("PASS running RO code: data read saw original words, rejected store left them unchanged");

	/* Revoke only A and replace it with a different read-only backing. */
	slot(&a, 1, DATA, NULL, 0);
	replacement[0] = 0x7700;
	slot(&a, 1, DATA, replacement, KVM_MEM_READONLY);
	mmio(&a, DATA, 1, 0x7701);
	mmio(&a, DEVICE, 1, 0x7701);
	complete(&a);
	mmio(&b, DEVICE, 1, 7000 + 7 * 65);
	complete(&b);
	assert(a.data[0] == 1064 && replacement[0] == 0x7700 && b.data[0] == 7000 + 7 * 65);
	assert(a.code[1] == (0x91000063 | (1 << 10)) && b.code[1] == (0x91000063 | (7 << 10)));
	puts("PASS per-VM revoke/rebind to RO: old backing and original code unchanged, peer VM remains writable");
	signal_return(&b);
	close_guest(&a);
	close_guest(&b);
	assert(!munmap(replacement, PAGE));
	close(dev);
	return 0;
}
