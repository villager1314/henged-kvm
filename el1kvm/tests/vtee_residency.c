// SPDX-License-Identifier: GPL-2.0-only
/* Matched guest-register workload for the existing shadow module. One
 * thread runs at a time, including in the two-vCPU configuration. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/perf_event.h>
#include <sched.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include "native_stats.h"

#ifdef NDEBUG
#error Keep assertions enabled
#endif
#define PAGE 4096
#define BASE 0x400000UL
#define MMIO 0x10000000UL
#define READS 2048UL
#define CORE(m) (KVM_REG_ARM64 | KVM_REG_ARM_CORE | KVM_REG_SIZE_U64 | KVM_REG_ARM_CORE_REG(m))
#define X(n) CORE(regs.regs[n])
#define TLS ARM64_SYS_REG(3, 0, 13, 0, 4)
#define ELR CORE(elr_el1)
extern const char probe_start[], probe_tls[], probe_elr[], probe_end[];

static void put(int fd, uint64_t id, uint64_t value)
{
	struct kvm_one_reg r = { .id = id, .addr = (uintptr_t)&value };
	assert(!ioctl(fd, KVM_SET_ONE_REG, &r));
}

static uint64_t get(int fd, uint64_t id)
{
	uint64_t value;
	struct kvm_one_reg r = { .id = id, .addr = (uintptr_t)&value };
	assert(!ioctl(fd, KVM_GET_ONE_REG, &r));
	return value;
}

static uint64_t now(clockid_t clock)
{
	struct timespec t;
	assert(!clock_gettime(clock, &t));
	return t.tv_sec * 1000000000UL + t.tv_nsec;
}

static int counter(void)
{
	struct perf_event_attr attr = {
		.size = sizeof(attr), .type = PERF_TYPE_HARDWARE, .config = PERF_COUNT_HW_CPU_CYCLES,
		.read_format = PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING,
		.disabled = 1,
	};
	return syscall(__NR_perf_event_open, &attr, 0, -1, -1, 0);
}

struct endpoint {
	int fd;
	struct kvm_run *run;
	struct native_stats stats;
};

struct counts {
	uint64_t entries, gate, local, traps, calls, mmio, fail;
};

static struct counts snapshot(struct native_stats *s)
{
	stats_snapshot(s);
#define COUNT(field, name) do { int k = stats_index(s, #name); assert(k >= 0); c.field = s->data[k]; } while (0)
	struct counts c;
	COUNT(entries, el1_entries);
	COUNT(gate, el1_fast_mrs);
	COUNT(local, el1_local_regs);
	COUNT(traps, el1_sys_traps);
	COUNT(calls, run_calls);
	COUNT(mmio, mmio_exit_user);
	COUNT(fail, emulation_failures);
#undef COUNT
	return c;
}

static void trial(struct endpoint *e, const struct kvm_vcpu_init *init, int n, int round,
		  int order, int tls, int h, unsigned int period, int gate_enabled)
{
	int fd = e->fd, ret, pmu;
	struct kvm_run *r = e->run;
	struct counts a, b;
	uint64_t id = tls ? TLS : ELR;
	uint64_t pc = BASE + (uintptr_t)(tls ? probe_tls : probe_elr) - (uintptr_t)probe_start;
	uint64_t start = round % 4 == 0 ? 0 : 0x100000000UL + 0x10000UL * (round + 1);
	uint64_t writes = READS / period - 1, want = start + 4 * writes;
	uint64_t cycles = 0, cpu, wall, result, perf[3];
	int host = sched_getcpu();

	assert(!ioctl(fd, KVM_ARM_VCPU_INIT, init));
	assert(!get(fd, TLS) && !get(fd, ELR));
	if (start)
		put(fd, id, start);
	put(fd, CORE(regs.pstate), h ? 0x3c5 : 0x3c4); /* guest EL1h or EL1t */
	put(fd, CORE(regs.pc), pc);
	put(fd, X(0), READS);
	put(fd, X(1), start);
	put(fd, X(2), period - 1);
	put(fd, X(3), MMIO);
	put(fd, X(4), ~start);
	a = snapshot(&e->stats);
	pmu = counter();
	cpu = now(CLOCK_THREAD_CPUTIME_ID);
	wall = now(CLOCK_MONOTONIC);
	if (pmu >= 0)
		assert(!ioctl(pmu, PERF_EVENT_IOC_ENABLE, 0));
	do {
		ret = ioctl(fd, KVM_RUN, 0);
	} while (ret < 0 && (errno == EAGAIN || errno == EINTR));
	if (pmu >= 0)
		assert(!ioctl(pmu, PERF_EVENT_IOC_DISABLE, 0));
	wall = now(CLOCK_MONOTONIC) - wall;
	cpu = now(CLOCK_THREAD_CPUTIME_ID) - cpu;
	if (pmu >= 0) {
		assert(read(pmu, perf, sizeof(perf)) == sizeof(perf));
		if (perf[1] && perf[1] == perf[2])
			cycles = perf[0]; /* never scale multiplexed samples */
		close(pmu);
	}
	assert(host >= 0 && host == sched_getcpu());
	assert(!ret && r->exit_reason == KVM_EXIT_MMIO && r->mmio.is_write && r->mmio.len == 8);
	assert(r->mmio.phys_addr == MMIO);
	memcpy(&result, r->mmio.data, 8);
	assert(result == want);
	b = snapshot(&e->stats);
	r->immediate_exit = 1;
	assert(ioctl(fd, KVM_RUN, 0) == -1 && errno == EINTR);
	r->immediate_exit = 0;
	assert(get(fd, id) == want && get(fd, X(4)) == want && !get(fd, X(0)));
	assert(get(fd, CORE(regs.pstate)) % 16 == (h ? 5U : 4U));
	assert(b.mmio == a.mmio + 1 && !b.fail && b.entries > a.entries);
	assert(b.gate - a.gate + b.traps - a.traps == READS + writes);
	assert(b.local - a.local <= b.traps - a.traps);
	if (tls && h && gate_enabled)
		assert(b.gate > a.gate && b.gate - a.gate <= READS);
	else
		assert(b.gate == a.gate);
	if (!h || n == 1)
		assert(b.local == a.local);
	printf("%d,%d,%d,%d,%s,%s,%u,%lu,%lu,%lu,%lu,%lu,%lu,%lu,%lu,%lu,%lu\n",
	       host, n, round, order, tls ? "tls" : "elr", h ? "h" : "t", period,
	       READS, writes, b.entries-a.entries, b.gate-a.gate, b.local-a.local,
	       b.traps-a.traps, b.calls-a.calls, cycles, cpu, wall);
}

int main(int argc, char **argv)
{
	int dev = open("/dev/kvm", O_RDWR | O_CLOEXEC);
	struct endpoint ep[2];
	struct kvm_vcpu_init init;
	struct native_stats stats;
	int vm = ioctl(dev, KVM_CREATE_VM, 0);
	void *ram = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	struct kvm_userspace_memory_region slot = {
		.guest_phys_addr = BASE, .userspace_addr = (uintptr_t)ram, .memory_size = PAGE,
	};
	size_t len = (uintptr_t)probe_end - (uintptr_t)probe_start;
	cpu_set_t mask;

	/* --tls-via-c checks a separately built control; it cannot change the live module. */
	assert(argc == 1 || (argc == 2 && !strcmp(argv[1], "--tls-via-c")));
	alarm(60);
	assert(!sched_getaffinity(0, sizeof(mask), &mask) && CPU_COUNT(&mask) == 1);
	assert(dev >= 0 && vm >= 0 && ram != MAP_FAILED && sysconf(_SC_PAGESIZE) == PAGE);
	assert(len && len <= PAGE);
	memcpy(ram, probe_start, len);
	assert(!ioctl(vm, KVM_SET_USER_MEMORY_REGION, &slot));
	assert(!ioctl(vm, KVM_ARM_PREFERRED_TARGET, &init));
	stats_open(&stats, vm);
	assert(stats_index(&stats, "el1_gpt_verified") < 0 && stats_index(&stats, "el1_ghost_pages") >= 0);
	close(stats.fd);
	puts("host,vcpus,round,order,reg,mode,period,reads,writes,entries,gate,local,traps,calls,cycles,cpu_ns,wall_ns");
	for (int n = 1; n <= 2; n++) {
		struct endpoint *e = &ep[n-1];
		e->fd = ioctl(vm, KVM_CREATE_VCPU, n-1);
		assert(e->fd >= 0 && !ioctl(e->fd, KVM_ARM_VCPU_INIT, &init));
		e->run = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, e->fd, 0);
		assert(e->run != MAP_FAILED);
		stats_open(&e->stats, e->fd);
		for (int round = 0; round <= 12; round++) {
			int active = round % n, peer = 1-active;
			uint64_t sentinel = 0x55550000UL + 4 * round;
			if (n == 2) {
				put(ep[peer].fd, TLS, sentinel);
				put(ep[peer].fd, ELR, sentinel + 4);
			}
			for (int i = 0; i < 12; i++) {
				/* Rotate workload, register and first mode; matched modes stay adjacent. */
				static const unsigned int periods[] = { READS, 16, 1 };
				int pair = (i/2 + round) % 6;
				trial(&ep[active], &init, n, round, i, pair % 2, (round + i) % 2,
				      periods[pair/2], argc == 1);
			}
			if (n == 2) {
				assert(get(ep[peer].fd, TLS) == sentinel);
				assert(get(ep[peer].fd, ELR) == sentinel + 4);
			}
			fflush(stdout);
		}
	}
	assert(!memcmp(ram, probe_start, len));
	for (int i = 0; i < 2; ++i) {
		close(ep[i].stats.fd);
		assert(!munmap(ep[i].run, PAGE));
		close(ep[i].fd);
	}
	close(vm);
	close(dev);
	assert(!munmap(ram, PAGE));
	return 0;
}
