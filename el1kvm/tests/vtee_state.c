// SPDX-License-Identifier: GPL-2.0-only
/* Sparse-Henge device test: interleave four endpoints at real KVM_RUN exits.
 * This checks observable state, not residency or hardware isolation. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/mman.h>
#include "native_stats.h"

#ifdef NDEBUG
#error Assertions required
#endif
#define PAGE 4096
#define BASE 0x400000UL
#define DEVICE 0x10000000UL
#define CORE(m) (KVM_REG_ARM64 | KVM_REG_ARM_CORE | KVM_REG_SIZE_U64 | KVM_REG_ARM_CORE_REG(m))
#define X(n) CORE(regs.regs[n])
#define PC CORE(regs.pc)
#define TLS ARM64_SYS_REG(3, 0, 13, 0, 4)
#define KCTL ARM64_SYS_REG(3, 0, 14, 1, 0)
#define CVAL KVM_REG_ARM_TIMER_CVAL
#define CTL KVM_REG_ARM_TIMER_CTL
#define ROUNDS 32
extern const char state_start[], state_read[], state_high[], state_low[], state_end[];
extern const char irq_start[], irq_unmask[], irq_next[], irq_vector[], image_end[];
extern const char user_read[], sync_vector[], sync_done[];
extern const char event_both[], event_eret[], event_sevl[], event_wfe[], event_trap[], event_gate[];
#define GPA(label) (BASE + (uintptr_t)(label) - (uintptr_t)state_start)

struct endpoint {
	int fd;
	struct kvm_run *run;
	uint64_t tag;
};

static void put(int fd, uint64_t id, uint64_t value)
{
	struct kvm_one_reg reg = { .id = id, .addr = (uintptr_t)&value };
	assert(!ioctl(fd, KVM_SET_ONE_REG, &reg));
}

static uint64_t get(int fd, uint64_t id)
{
	uint64_t value;
	struct kvm_one_reg reg = { .id = id, .addr = (uintptr_t)&value };
	assert(!ioctl(fd, KVM_GET_ONE_REG, &reg));
	return value;
}

static void power(int fd, uint32_t state)
{
	struct kvm_mp_state mp = { .mp_state = state };
	assert(!ioctl(fd, KVM_SET_MP_STATE, &mp));
	mp.mp_state = ~state;
	assert(!ioctl(fd, KVM_GET_MP_STATE, &mp) && mp.mp_state == state);
}

static void mmio(struct endpoint *e, int write)
{
	struct kvm_run *r = e->run;
	int ret;
	do {
		ret = ioctl(e->fd, KVM_RUN, 0);
		assert(!r->s.regs.device_irq_level);
	} while (ret < 0 && (errno == EAGAIN || errno == EINTR));
	assert(!ret && r->exit_reason == KVM_EXIT_MMIO && r->mmio.is_write == write);
	assert(r->mmio.phys_addr == DEVICE && r->mmio.len == 8);
}

static void complete(struct endpoint *e, uint64_t pc)
{
	struct kvm_run *r = e->run;
	r->immediate_exit = 1;
	assert(ioctl(e->fd, KVM_RUN, 0) == -1 && errno == EINTR);
	r->immediate_exit = 0;
	assert(r->exit_reason == KVM_EXIT_INTR && !r->s.regs.device_irq_level);
	assert(get(e->fd, PC) == pc);
}

static void edge(struct endpoint *e, uint64_t level, uint64_t pc)
{
	/* An unrelated host interruption may precede the expected line change. */
	for (;;) {
		int ret = ioctl(e->fd, KVM_RUN, 0);
		assert(ret == -1 && (errno == EINTR || errno == EAGAIN));
		if (e->run->s.regs.device_irq_level == level) {
			assert(errno == EINTR && e->run->exit_reason == KVM_EXIT_INTR);
			assert(get(e->fd, PC) == pc);
			return;
		}
	}
}

static void issue(struct endpoint *e, uint64_t tag)
{
	int fd = e->fd;
	e->tag = tag;
	assert(!get(fd, PC) && !get(fd, TLS) && !get(fd, KCTL) && !get(fd, CVAL));
	put(fd, PC, BASE);
	put(fd, TLS, tag + 1);
	put(fd, KCTL, 0x101);
	put(fd, CVAL, tag + 2);
	put(fd, X(0), tag + 3);
	put(fd, X(1), 0x100000202ULL); /* Only the low ten bits are implemented. */
	put(fd, X(2), tag + 4);
	put(fd, X(6), ~tag);
	put(fd, X(10), DEVICE);
	put(fd, X(12), 1); /* enabled, unmasked */
	put(fd, X(13), 3); /* still enabled, masked */
	mmio(e, 0);
	assert(get(fd, X(3)) == tag + 1 && get(fd, X(4)) == 0x101 && get(fd, X(5)) == tag + 2);
	assert(get(fd, X(11)) == tag + 3);
}

static void commit(struct endpoint *e)
{
	int fd = e->fd;
	uint64_t tag = e->tag, reply = tag + 5;
	/* Pre-completion values are observations of this module, not a KVM
	 * migration guarantee. Only inspect exportable state after completion. */
	assert(get(fd, PC) == GPA(state_read) && get(fd, X(6)) == ~tag);
	memcpy(e->run->mmio.data, &reply, 8);
	complete(e, GPA(state_read) + 4);
	assert(get(fd, X(6)) == reply && get(fd, TLS) == tag + 3);
	assert(get(fd, KCTL) == 0x202 && get(fd, CVAL) == tag + 4);
	power(fd, KVM_MP_STATE_STOPPED);
	put(fd, TLS, tag + 6);
	put(fd, KCTL, 0x100000303ULL);
	put(fd, CVAL, tag + 7);
	memset(e->run->mmio.data, 0, 8);
	complete(e, GPA(state_read) + 4); /* no duplicate completion */
	assert(get(fd, X(6)) == reply);
}

static void resume(struct endpoint *e)
{
	int fd = e->fd;
	uint64_t tag = e->tag;
	power(fd, KVM_MP_STATE_RUNNABLE);
	edge(e, KVM_ARM_DEV_EL1_VTIMER, GPA(state_high));
	assert(get(fd, X(7)) == tag + 6 && get(fd, X(8)) == 0x303 && get(fd, X(9)) == tag + 7);
	assert(get(fd, TLS) == tag + 5 && !get(fd, CVAL) && get(fd, CTL) == 5);
	assert(get(fd, CORE(regs.pstate)) & 0x80); /* DAIF.I does not mask the timer output. */
}

static void finish(struct endpoint *e)
{
	uint64_t reply;
	edge(e, 0, GPA(state_low));
	assert(get(e->fd, CTL) == 7); /* ISTATUS remains high even though output fell. */
	mmio(e, 1);
	memcpy(&reply, e->run->mmio.data, 8);
	assert(reply == e->tag + 5);
	complete(e, GPA(state_end));
}

static uint64_t metric(struct native_stats *s, const char *name)
{
	int i = stats_index(s, name);
	assert(i >= 0);
	return s->data[i];
}

/* The INIT-only row is a differential observation, not a portable assertion.
 * Re-drive after INIT and a rejected INIT are independent controls. */
static int irq_cases(int vm, struct endpoint *e, int id, struct kvm_vcpu_init *init)
{
	struct kvm_irq_level line = { .irq = (unsigned int)id << KVM_ARM_IRQ_VCPU_SHIFT };
	struct native_stats s;
	int fd = e->fd, retained = -1;
	const char *const names[] = { "none", "init", "redrive", "rejected" };

	stats_open(&s, fd);
	for (int mode = 0; mode < 4; mode++) {
		for (int keep = 0; keep < 2; keep++) {
			uint64_t value, before, pc;
			int injected;
			assert(!ioctl(fd, KVM_ARM_VCPU_INIT, init));
			put(fd, TLS, 0x1234);
			line.level = 1;
			assert(!ioctl(vm, KVM_IRQ_LINE, &line));
			if (mode == 1 || mode == 2) {
				assert(!ioctl(fd, KVM_ARM_VCPU_INIT, init));
				if (mode == 2)
					assert(!ioctl(vm, KVM_IRQ_LINE, &line));
			} else if (mode == 3) {
				struct kvm_vcpu_init bad = *init;
				bad.target = ~0U;
				assert(ioctl(fd, KVM_ARM_VCPU_INIT, &bad) == -1 && errno == EINVAL);
			}
			assert(get(fd, TLS) == ((mode == 1 || mode == 2) ? 0 : 0x1234));
			put(fd, ARM64_SYS_REG(3, 0, 12, 0, 0), BASE);
			put(fd, PC, GPA(irq_start));
			put(fd, X(1), 0x1111);
			put(fd, X(2), 0x2222);
			put(fd, X(10), DEVICE);
			stats_snapshot(&s);
			before = metric(&s, "irq_injections");
			mmio(e, 1);
			memcpy(&value, e->run->mmio.data, 8);
			assert(value == 0x3c0);
			complete(e, GPA(irq_unmask));
			stats_snapshot(&s);
			assert(metric(&s, "irq_injections") == before);
			line.level = 0;
			if (!keep)
				assert(!ioctl(vm, KVM_IRQ_LINE, &line));
			mmio(e, 1);
			memcpy(&value, e->run->mmio.data, 8);
			assert(value == 0x2222 || value == 0x1111);
			injected = value == 0x2222;
			if (mode == 1 && keep)
				retained = injected;
			else
				assert(injected == keep);
			pc = injected ? GPA(irq_vector) : GPA(irq_next);
			assert(get(fd, PC) == pc);
			if (injected) {
				assert(get(fd, CORE(elr_el1)) == GPA(irq_next));
				assert(!(get(fd, CORE(spsr[KVM_SPSR_EL1])) & 0x80));
			}
			if (keep)
				assert(!ioctl(vm, KVM_IRQ_LINE, &line));
			complete(e, pc + 4);
			stats_snapshot(&s);
			assert(metric(&s, "irq_injections") == before + injected);
			assert(!metric(&s, "emulation_failures"));
			printf("irq vm_fd=%d cpu=%d mode=%s held=%d observed_pc=%#lx injections=%lu\n",
			       vm, id, names[mode], keep, pc, metric(&s, "irq_injections") - before);
		}
	}
	close(s.fd);
	assert(retained >= 0);
	return retained;
}

/* In this model nTWE=0 exposes the first WFE without a local event.
 * Do not infer a portable hardware WFE trap guarantee from this probe. */
static void return_event(struct endpoint *e, struct endpoint *peer, struct kvm_vcpu_init *init, int id)
{
	const uint64_t entry[] = { GPA(event_wfe), GPA(event_sevl), GPA(event_both),
		GPA(event_gate), GPA(event_eret), GPA(event_wfe) };
	unsigned int first_trap[6];
	struct native_stats s;
	uint64_t fast;

	assert(GPA(event_trap) == BASE + 0xc00);
	stats_open(&s, e->fd);
	stats_snapshot(&s);
	fast = metric(&s, "el1_fast_mrs");
	for (unsigned int i = 0; i < 6; i++) {
		struct endpoint *which = i == 5 ? peer : e;
		int fd = which->fd;
		uint64_t elr;
		/* Reset the peer before (never after) the final guest ERET. */
		if (i == 4)
			assert(!ioctl(peer->fd, KVM_ARM_VCPU_INIT, init));
		if (i != 5)
			assert(!ioctl(fd, KVM_ARM_VCPU_INIT, init));
		put(fd, ARM64_SYS_REG(3, 0, 12, 0, 0), BASE + 0x800);
		put(fd, ARM64_SYS_REG(3, 0, 1, 0, 0), 0); /* nTWE=0, MMU off */
		put(fd, KCTL, 0); /* no counter event stream */
		put(fd, X(10), DEVICE);
		put(fd, CORE(elr_el1), GPA(event_wfe));
		put(fd, CORE(spsr[KVM_SPSR_EL1]), 0); /* EL0t */
		put(fd, CORE(regs.pstate), i == 2 || i == 4 ? 0x3c5 : 0);
		put(fd, PC, entry[i]);
		if (i == 3)
			put(fd, ARM64_SYS_REG(3, 3, 13, 0, 2), 0x1234);
		mmio(which, 1);
		complete(which, GPA(event_trap) + 4);
		if (i == 3) {
			stats_snapshot(&s);
			assert(get(fd, X(3)) == 0x1234 && metric(&s, "el1_fast_mrs") == fast + 1);
		}
		assert(get(fd, ARM64_SYS_REG(3, 0, 5, 2, 0)) == 0x06000001);
		assert(!get(fd, CORE(spsr[KVM_SPSR_EL1])));
		elr = get(fd, CORE(elr_el1));
		assert(elr == GPA(event_wfe) || elr == GPA(event_wfe) + 4);
		first_trap[i] = elr == GPA(event_wfe) ? 1 : 2;
	}
	close(s.fd);
	assert(first_trap[0] == 1 && first_trap[1] == 2 && first_trap[2] == 2);
	assert(first_trap[3] == 1 && first_trap[5] == 1);
	printf("OBSERVE endpoint=%d WFE trap index direct=%u SEVL=%u ERET=%u SEVL+ERET=%u gate=%u peer=%u\n",
	       id, first_trap[0], first_trap[1], first_trap[4], first_trap[2], first_trap[3], first_trap[5]);
}

/* No ioctl changes the access decision between the first MRS and final
 * MMIO. The guest records both exception frames before touching the state. */
static void permission_loop(struct endpoint *e, struct kvm_vcpu_init *init, void *ram, int id)
{
	struct trace { uint64_t esr, elr, spsr, kctl, value; } *log = (void *)((char *)ram + PAGE);
	struct native_stats s;
	uint64_t first = 0x123456780000ULL + id * 256, reply, old_mmio, old_svc, old_entries;
	uint64_t old_runs, old_eret, old_local, old_sys, old_timer;
	int fd = e->fd;

	_Static_assert(2 * ROUNDS * sizeof(*log) <= PAGE, "trace exceeds data page");
	assert(GPA(sync_vector) == BASE + 0x400);
	memset(log, 0xaa, PAGE);
	assert(!ioctl(fd, KVM_ARM_VCPU_INIT, init));
	put(fd, ARM64_SYS_REG(3, 0, 12, 0, 0), BASE);
	put(fd, PC, GPA(user_read));
	put(fd, CORE(regs.pstate), 0); /* EL0t */
	put(fd, X(5), 1 << 8);
	put(fd, X(6), GPA(user_read));
	put(fd, X(7), ROUNDS);
	put(fd, X(8), 0x5151);
	put(fd, X(9), first);
	put(fd, X(10), DEVICE);
	put(fd, X(11), BASE + PAGE);
	put(fd, X(12), 2 * ROUNDS);
	stats_open(&s, fd);
	stats_snapshot(&s);
	old_mmio = metric(&s, "mmio_exit_user");
	old_svc = metric(&s, "svc_exceptions");
	old_entries = metric(&s, "el1_entries");
	old_runs = metric(&s, "run_calls");
	old_eret = metric(&s, "el1_sys_eret");
	old_local = metric(&s, "el1_local_regs");
	old_sys = metric(&s, "el1_sys_traps");
	old_timer = metric(&s, "el1_sys_timer");
	mmio(e, 1);
	memcpy(&reply, e->run->mmio.data, 8);
	assert(reply == 0x5151 && get(fd, PC) == GPA(sync_done));
	complete(e, GPA(sync_done) + 4);
	assert(!get(fd, X(12)) && !get(fd, KCTL) && get(fd, CVAL) == first + ROUNDS - 1);
	for (unsigned int n = 0; n < ROUNDS; n++) {
		const struct trace *deny = &log[2*n], *allow = deny + 1;
		/* EC=SYS64, IL=1, MRS X4,S3_3_C14_C3_2 and SVC64 #0x31. */
		assert(deny->esr == 0x6234f887 && deny->elr == GPA(user_read));
		assert(!deny->spsr && !deny->kctl && !deny->value);
		assert(allow->esr == 0x56000031 && allow->elr == GPA(user_read) + 8);
		assert(!allow->spsr && allow->kctl == 256 && allow->value == first + n);
	}
	stats_snapshot(&s);
	assert(metric(&s, "mmio_exit_user") == old_mmio + 1 && !metric(&s, "emulation_failures"));
	assert(metric(&s, "svc_exceptions") == old_svc + ROUNDS);
	assert(metric(&s, "el1_sys_eret") == old_eret + 2 * ROUNDS - 1);
	assert(metric(&s, "el1_sys_timer") == old_timer + 3 * ROUNDS);
	/* Exclude only the final immediate_exit used to complete the store. */
	printf("PASS endpoint=%d same-PC EL0 deny/retry/SVC/revoke=%d entries=%lu user_mmio=1 "
	       "runs_to_mmio=%lu sys=%lu local=%lu eret=%lu timer=%lu\n",
	       id, ROUNDS, metric(&s, "el1_entries") - old_entries, metric(&s, "run_calls") - old_runs - 1,
	       metric(&s, "el1_sys_traps") - old_sys, metric(&s, "el1_local_regs") - old_local,
	       metric(&s, "el1_sys_eret") - old_eret, metric(&s, "el1_sys_timer") - old_timer);
	close(s.fd);
}

int main(void)
{
	int dev = open("/dev/kvm", O_RDWR | O_CLOEXEC), vm[2];
	struct endpoint cpu[4];
	int retained = 0;
	struct kvm_vcpu_init init[2];
	void *ram[2];
	size_t len = GPA(image_end) - BASE;
	alarm(30);
	assert(dev >= 0 && sysconf(_SC_PAGESIZE) == PAGE && len && len <= PAGE);
	for (int m = 0; m < 2; m++) {
		struct native_stats stats;
		struct kvm_userspace_memory_region slot = { .guest_phys_addr = BASE, .memory_size = 2 * PAGE };
		vm[m] = ioctl(dev, KVM_CREATE_VM, 0);
		assert(vm[m] >= 0 && !ioctl(vm[m], KVM_ARM_PREFERRED_TARGET, &init[m]));
		stats_open(&stats, vm[m]);
		assert(stats_index(&stats, "el1_gpt_verified") < 0 && stats_index(&stats, "el1_ghost_pages") >= 0);
		close(stats.fd);
		ram[m] = mmap(NULL, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		assert(ram[m] != MAP_FAILED);
		memcpy(ram[m], state_start, len);
		slot.userspace_addr = (uintptr_t)ram[m];
		assert(!ioctl(vm[m], KVM_SET_USER_MEMORY_REGION, &slot));
		for (int i = 0; i < 2; i++) {
			struct endpoint *e = &cpu[2*m+i];
			e->fd = ioctl(vm[m], KVM_CREATE_VCPU, i);
			assert(e->fd >= 0 && !ioctl(e->fd, KVM_ARM_VCPU_INIT, &init[m]));
			e->run = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, e->fd, 0);
			assert(e->run != MAP_FAILED);
		}
	}
	for (int n = 0; n < ROUNDS; n++) {
		for (int i = 0; i < 4; i++) {
			int j = (n + i) % 4;
			issue(&cpu[j], 0x100000000ULL + (4*n + j)*16);
		}
		for (int i = 3; i >= 0; i--)
			commit(&cpu[(n+i) % 4]);
		for (int i = 0; i < 4; i++)
			resume(&cpu[i]);
		for (int i = 3; i >= 0; i--) {
			finish(&cpu[i]);
			assert(!ioctl(cpu[i].fd, KVM_ARM_VCPU_INIT, &init[i/2]));
			assert(!get(cpu[i].fd, TLS) && !(get(cpu[i].fd, CTL) & 3));
		}
	}
	for (int i = 0; i < 4; i++) {
		struct native_stats s;
		stats_open(&s, cpu[i].fd);
		stats_snapshot(&s);
		assert(!metric(&s, "emulation_failures") && !metric(&s, "irq_injections"));
		assert(metric(&s, "mmio_exit_user") == 2 * ROUNDS && metric(&s, "timer_notifications") == 2 * ROUNDS);
		printf("vm=%d cpu=%d entries=%lu gate_mrs=%lu local_regs=%lu sys_traps=%lu mmio=%lu timer_edges=%lu\n",
		       i/2, i%2, metric(&s, "el1_entries"), metric(&s, "el1_fast_mrs"), metric(&s, "el1_local_regs"),
		       metric(&s, "el1_sys_traps"), metric(&s, "mmio_exit_user"), metric(&s, "timer_notifications"));
		close(s.fd);
		retained += irq_cases(vm[i/2], &cpu[i], i%2, &init[i/2]);
		permission_loop(&cpu[i], &init[i/2], ram[i/2], i);
	}
	for (int i = 0; i < 4; i++)
		return_event(&cpu[i], &cpu[i ^ 1], &init[i/2], i);
	for (int i = 0; i < 4; i++) {
		assert(!munmap(cpu[i].run, PAGE));
		close(cpu[i].fd);
	}
	for (int m = 0; m < 2; m++) {
		assert(!memcmp(ram[m], state_start, len));
		close(vm[m]);
		assert(!munmap(ram[m], 2 * PAGE));
	}
	close(dev);
	assert(retained == 0 || retained == 4);
	puts("PASS 28 masked IRQ controls: held/withdrawn, INIT+redrive, rejected INIT");
	printf("OBSERVE INIT without redrive retained IRQ %d/4 (Android 6.1 source predicts 0/4)\n", retained);
	printf("PASS 2 VMs x 2 vCPUs x %d interleaved rounds: TLS, CNTKCTL, CVAL, MMIO commit, MP state, timer levels, INIT\n", ROUNDS);
	return 0;
}
