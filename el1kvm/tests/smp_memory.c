// SPDX-License-Identifier: GPL-2.0
/* Two native vCPUs run from the same code page during live HVA replacement.
 * Each writes its own guest page, so both translations must be reprotected. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/kvm.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>
#include "native_stats.h"

#ifdef NDEBUG
#error Keep assertions enabled for this test
#endif
#define PAGE 4096
#define BASE 0x400000UL
#define TARGET (BASE + 4 * PAGE)
#define TARGET_ALIAS (BASE + 5 * PAGE)
#define CORE(member) (KVM_REG_ARM64 | KVM_REG_ARM_CORE | KVM_REG_SIZE_U64 |                      KVM_REG_ARM_CORE_REG(member))

struct worker {
	int fd, host;
	pthread_t thread;
	_Atomic uint64_t *word;
	struct kvm_run *run;
	unsigned long target;
	_Atomic uint64_t mmio;
	_Atomic unsigned int mmio_count;
};

static atomic_bool stop;
static int mixed, data_remap, slot_revoke, table_remap, burst;
#define SYSREG(crn, crm, op2) (KVM_REG_ARM64 | KVM_REG_SIZE_U64 | KVM_REG_ARM64_SYSREG | \
	(3U << KVM_REG_ARM64_SYSREG_OP0_SHIFT) | ((crn) << KVM_REG_ARM64_SYSREG_CRN_SHIFT) | \
	((crm) << KVM_REG_ARM64_SYSREG_CRM_SHIFT) | ((op2) << KVM_REG_ARM64_SYSREG_OP2_SHIFT))

static void set_reg(int fd, uint64_t id, uint64_t value)
{
	struct kvm_one_reg reg = { .id = id, .addr = (uintptr_t)&value };

	assert(!ioctl(fd, KVM_SET_ONE_REG, &reg));
}

static void *enter(void *opaque)
{
	struct worker *w = opaque;
	cpu_set_t mask;

	CPU_ZERO(&mask);
	CPU_SET(w->host, &mask);
	assert(!sched_setaffinity(0, sizeof(mask), &mask));
	while (!atomic_load(&stop)) {
		int ret = ioctl(w->fd, KVM_RUN, 0);

		if (!ret && slot_revoke) {
			uint64_t value;

			assert(w->run->exit_reason == KVM_EXIT_MMIO && w->run->mmio.is_write);
			assert(w->run->mmio.phys_addr == w->target && w->run->mmio.len == sizeof(value));
			memcpy(&value, w->run->mmio.data, sizeof(value));
			atomic_store(&w->mmio, value);
			atomic_fetch_add(&w->mmio_count, 1);
			continue; /* Acknowledge, but never write into the backing page. */
		}
		assert(ret == -1 && (errno == EAGAIN || errno == EINTR));
	}
	return NULL;
}

static void *allocate(size_t n)
{
	void *p = mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);

	assert(p != MAP_FAILED);
	return p;
}

static void program(uint32_t *p, unsigned int generation)
{
	if (slot_revoke) {
		/* One store after each permission change, then release an ack. */
		static const uint32_t loop[] = {
			0xc8dffc43, 0xeb05007f, 0x54ffffc0, /* ldar x3,[x2]; cmp x3,x5; b.eq loop */
			0xf9000083, 0xc89ffc03,             /* str x3,[x4]; stlr x3,[x0] */
			0xaa0303e5, 0x17fffffa,             /* mov x5,x3; b loop */
		};
		memcpy(p, loop, sizeof(loop));
		return;
	}
	if (data_remap) {
		/* Keep the data mapping hot, then sample it once after observing
		 * the host's release of each epoch. No later load overwrites the
		 * result for that epoch, so a stale first sample is visible. */
		static const uint32_t loop[] = {
			0xf9400081, /* ldr x1, [x4] */
			0xc8dffc43, /* ldar x3, [x2] */
			0xeb05007f, /* cmp x3, x5 */
			0x54ffffa0, /* b.eq loop */
			0xf9400081, /* ldr x1, [x4] */
			0xaa038021, /* orr x1, x1, x3, lsl #32 */
			0xf9000001, /* str x1, [x0] */
			0xaa0303e5, /* mov x5, x3 */
			0x17fffff8, /* b loop */
		};
		memcpy(p, loop, sizeof(loop));
		return;
	}
	if (mixed) {
		/* Exercise re-entry with a live execution alias during both
		 * replacement and dirty-page revocation. All PCs remain valid. */
		p[0] = 0x180000a1; /* LDR W1, .+20 */
		p[1] = 0xd51bd041; /* MSR TPIDR_EL0, X1 */
		p[2] = 0xd53bd041; /* MRS X1, TPIDR_EL0 */
		p[3] = 0xf9000001; /* STR X1, [X0] */
		p[4] = 0x17fffffc; /* B .-16 */
		p[5] = generation;
		return;
	}
	p[0] = 0xd2800001 | (generation << 5); /* MOV X1, #generation */
	p[1] = 0xf9000001;                    /* STR X1, [X0] */
	p[2] = 0x17fffffe;                    /* B .-8 */
}

static void wait_writes(struct worker *workers, unsigned int generation)
{
	for (int i = 0; i < 2; i++) {
		if (!data_remap && !slot_revoke)
			atomic_store(workers[i].word, 0);
		for (int n = 0; ; n++) {
			uint64_t value = atomic_load(workers[i].word);

			if (data_remap && (value >> 32) == generation) {
				unsigned int expected = table_remap ? 1 + ((generation - 1) & 1) : generation;

				if ((uint32_t)value != expected)
					fprintf(stderr, "CPU %d: epoch %u saw data %u (expected %u)\n",
						i, generation, (uint32_t)value, expected);
				assert((uint32_t)value == expected);
				break;
			}
			if (!data_remap && value == generation)
				break;
			assert(n < 10000);
			usleep(100);
		}
	}
}

static void check_writes(int vm, struct worker *workers, unsigned int generation)
{
	uint64_t bits = 0;
	struct kvm_dirty_log log = { .slot = 0, .dirty_bitmap = &bits };

	wait_writes(workers, generation);
	assert(!ioctl(vm, KVM_GET_DIRTY_LOG, &log));
	assert(bits == 6); /* pages 1 and 2, never the code page */
}

static void check_slot_revoke(int vm, struct worker *workers, _Atomic uint64_t *epoch,
			      uint64_t *target, unsigned int rounds)
{
	struct kvm_userspace_memory_region region = {
		.slot = 1, .guest_phys_addr = TARGET, .userspace_addr = (uintptr_t)target,
	};
	uint64_t last_write = 0;
	unsigned int exits = 0;

	for (unsigned int g = 1; g <= rounds; ++g) {
		bool write = g & 1, absent = g % 4 == 2;

		/* In-place changes of the readonly flag aren't supported by
		 * this ABI. Delete the old slot, then recreate where needed. */
		if (region.memory_size) {
			region.memory_size = 0;
			assert(!ioctl(vm, KVM_SET_USER_MEMORY_REGION, &region));
		}
		if (!absent) {
			region.memory_size = PAGE;
			region.flags = write ? 0 : KVM_MEM_READONLY;
			assert(!ioctl(vm, KVM_SET_USER_MEMORY_REGION, &region));
		}
		atomic_store_explicit(epoch, g, memory_order_release);
		wait_writes(workers, g);
		if (write)
			last_write = g;
		else
			++exits;
		for (int i = 0; i < 2; ++i) {
			assert(target[i] == last_write);
			assert(atomic_load(&workers[i].mmio_count) == exits);
			if (!write)
				assert(atomic_load(&workers[i].mmio) == g);
		}
	}
	printf("PASS two vCPUs, %u absent and %u readonly slots, one MMIO per rejected store and unchanged RAM\n",
	       rounds / 4, rounds / 4);
}

int main(int argc, char **argv)
{
	struct worker workers[2] = {};
	struct native_stats stats;
	int calls, hits, stale, conflicts;
	struct kvm_vcpu_init init;
	unsigned int pages, rounds;
	_Atomic uint64_t *epoch;

	mixed = argc == 4 && !strcmp(argv[3], "--mixed");
	table_remap = argc == 4 && !strcmp(argv[3], "--table");
	burst = argc == 4 && !strcmp(argv[3], "--burst");
	data_remap = burst || table_remap || (argc == 4 && !strcmp(argv[3], "--data"));
	slot_revoke = argc == 4 && !strcmp(argv[3], "--slot");
	pages = table_remap ? 9 : data_remap || slot_revoke ? 5 : 3;
	rounds = burst ? 257 : data_remap || slot_revoke ? 64 : 16;
	uint8_t *ram = allocate(pages * PAGE);
	struct kvm_userspace_memory_region slot = {
		.guest_phys_addr = BASE, .userspace_addr = (uintptr_t)ram,
		.memory_size = (pages - slot_revoke - table_remap) * PAGE, .flags = KVM_MEM_LOG_DIRTY_PAGES,
	};
	int dev = open("/dev/kvm", O_RDWR | O_CLOEXEC);
	int vm = ioctl(dev, KVM_CREATE_VM, 0);

	assert((argc == 3 || mixed || data_remap || slot_revoke) &&
	       sysconf(_SC_PAGESIZE) == PAGE && dev >= 0 && vm >= 0);
	epoch = NULL;
	if (data_remap || slot_revoke) {
		epoch = (_Atomic uint64_t *)(ram + 3 * PAGE);
		if (data_remap) {
			*(uint64_t *)(ram + 4 * PAGE) = 1;
			atomic_store(epoch, 1);
		}
	}
	stats_open(&stats, vm);
	calls = stats_index(&stats, "el1_notifier_calls");
	hits = stats_index(&stats, "el1_notifier_hits");
	stale = stats_index(&stats, "el1_notifier_stale");
	conflicts = stats_index(&stats, "el1_pin_stale");
	assert(calls >= 0 && hits >= 0 && stale >= 0 && conflicts >= 0);
	program((uint32_t *)ram, 1);
	assert(!ioctl(vm, KVM_SET_USER_MEMORY_REGION, &slot));
	if (table_remap) {
		uint64_t *l1 = (void *)(ram + 6 * PAGE), *l2 = l1 + PAGE / 8, *l3 = l2 + PAGE / 8;
		struct kvm_userspace_memory_region table = {
			.slot = 1, .guest_phys_addr = BASE + 8 * PAGE,
			.userspace_addr = (uintptr_t)l3, .memory_size = PAGE,
		};

		/* Leave L3 outside slot 0 and never map its IPA as guest data. */
		l1[0] = (BASE + 7 * PAGE) | 3;
		l2[BASE >> 21] = (BASE + 8 * PAGE) | 3;
		for (unsigned int i = 0; i < 4; i++)
			l3[i] = (BASE + i * PAGE) | 0x703;
		l3[9] = (BASE + 4 * PAGE) | 0x703;
		((uint64_t *)(ram + 5 * PAGE))[0] = 2;
		assert(!ioctl(vm, KVM_SET_USER_MEMORY_REGION, &table));
	} else if (data_remap) {
		/* Two IPAs name the same userspace backing, with independent
		 * slot/notifier paths and independent shadow bindings. */
		struct kvm_userspace_memory_region alias = {
			.slot = 1, .guest_phys_addr = TARGET_ALIAS,
			.userspace_addr = (uintptr_t)(ram + 4 * PAGE), .memory_size = PAGE,
		};

		assert(!ioctl(vm, KVM_SET_USER_MEMORY_REGION, &alias));
	}
	assert(!ioctl(vm, KVM_ARM_PREFERRED_TARGET, &init));
	for (int i = 0; i < 2; i++) {
		struct worker *w = workers + i;

		w->host = atoi(argv[i + 1]);
		assert(w->host >= 0 && w->host < CPU_SETSIZE);
		w->word = (_Atomic uint64_t *)(ram + (i + 1) * PAGE);
		w->fd = ioctl(vm, KVM_CREATE_VCPU, i);
		assert(w->fd >= 0 && !ioctl(w->fd, KVM_ARM_VCPU_INIT, &init));
		set_reg(w->fd, CORE(regs.pc), BASE);
		set_reg(w->fd, CORE(regs.regs[0]), BASE + (i + 1) * PAGE);
		if (data_remap || slot_revoke) {
			w->target = table_remap ? BASE + 9 * PAGE :
				slot_revoke ? TARGET + i * sizeof(uint64_t) : i ? TARGET_ALIAS : TARGET;
			set_reg(w->fd, CORE(regs.regs[2]), BASE + 3 * PAGE);
			set_reg(w->fd, CORE(regs.regs[4]), w->target);
		}
		if (table_remap) {
			set_reg(w->fd, SYSREG(2, 0, 0), BASE + 6 * PAGE);
			set_reg(w->fd, SYSREG(2, 0, 2), 0x280993519ULL);
			set_reg(w->fd, SYSREG(10, 2, 0), 0xff);
			set_reg(w->fd, SYSREG(1, 0, 0), 1);
		}
		if (slot_revoke) {
			w->run = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, w->fd, 0);
			assert(w->run != MAP_FAILED);
		}
	}
	for (int i = 0; i < 2; i++)
		assert(!pthread_create(&workers[i].thread, NULL, enter, workers + i));
	if (slot_revoke)
		check_slot_revoke(vm, workers, epoch, (uint64_t *)(ram + 4 * PAGE), rounds);
	for (unsigned int generation = 1; !slot_revoke && generation <= rounds; generation++) {
		if (generation > 1) {
			void *next = allocate(PAGE);
			void *target = data_remap ? ram + 4 * PAGE : ram;

			/* Publish a complete replacement, never partial code/data. */
			if (table_remap) {
				uint64_t *desc = next;

				target = ram + 8 * PAGE;
				memcpy(next, target, PAGE);
				desc[9] = (BASE + (4 + ((generation - 1) & 1)) * PAGE) | 0x703;
			} else if (data_remap)
				*(uint64_t *)next = generation;
			else
				program(next, generation);
			wait_writes(workers, generation - 1);
			/* Keep the old epoch until every intermediate backing has been
			 * retired. A stale first read can see either the previous value
			 * or a distinct poison, never a valid current generation. */
			if (burst) {
				for (unsigned int j = 0; j < 32; j++) {
					uint64_t *tmp = allocate(PAGE);

					*tmp = 0x80000000U | (generation << 8) | j;
					assert(mremap(tmp, PAGE, PAGE, MREMAP_MAYMOVE | MREMAP_FIXED, target) == target);
					if ((j & 7) == 7)
						usleep(1);
				}
			}
			assert(mremap(next, PAGE, PAGE, MREMAP_MAYMOVE | MREMAP_FIXED, target) == target);
			if (data_remap)
				atomic_store_explicit(epoch, generation, memory_order_release);
		}
		check_writes(vm, workers, generation);
		if (!data_remap)
			check_writes(vm, workers, generation);
	}
	atomic_store(&stop, 1);
	for (int i = 0; i < 2; i++) {
		assert(!pthread_join(workers[i].thread, NULL));
		if (slot_revoke)
			assert(!munmap(workers[i].run, PAGE));
		close(workers[i].fd);
	}
	stats_snapshot(&stats);
	assert(stats.data[calls] >= stats.data[hits] && stats.data[hits] >= stats.data[stale]);
	int published = stats_index(&stats, "el1_gpt_published");
	if (published >= 0) {
		int mismatch = stats_index(&stats, "el1_gpt_mismatch");
		int aliases = stats_index(&stats, "el1_gpt_alias");
		int retries = stats_index(&stats, "el1_gpt_retries");
		int epochs = stats_index(&stats, "el1_gpt_epochs");

		assert(mismatch >= 0 && aliases >= 0 && retries >= 0 && epochs >= 0);
		assert(stats.data[published] && !stats.data[mismatch]);
		if (burst)
			assert(stats.data[retries] > 0);
		if (data_remap && !table_remap)
			assert(stats.data[aliases]);
		printf("leaf published=%lu alias=%lu retries=%lu epochs=%lu mismatch=0\n",
		       stats.data[published], stats.data[aliases], stats.data[retries], stats.data[epochs]);
	}
	if (!slot_revoke)
		assert(stats.data[stale] >= rounds - 1);
	printf("MMU callbacks %lu, hits %lu, notifier resets %lu, pin resets %lu\n",
	       stats.data[calls], stats.data[hits], stats.data[stale], stats.data[conflicts]);
	close(stats.fd);
	close(vm);
	close(dev);
	assert(!munmap(ram, pages * PAGE));
	if (burst)
		printf("PASS two vCPUs, %u bursts of 33 replacements, both first reads saw final backing\n", rounds - 1);
	else if (table_remap)
		printf("PASS two vCPUs, %u live S1 table-page remaps, first access followed new descriptor\n", rounds - 1);
	else if (data_remap)
		printf("PASS two vCPUs, %u live data remaps via two IPA aliases, each first read saw new backing\n", rounds - 1);
	else if (!slot_revoke)
		printf("PASS two live KVM_RUN threads, 15 code remaps and 32 dirty bitmap checks%s\n",
		       mixed ? " with same-page loads and TLS" : "");
	return 0;
}
