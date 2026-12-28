// SPDX-License-Identifier: GPL-2.0-only
/* Real KVM slot ABA, HVA replacement and legal GFN aliases. Test data only. */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/memfd.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/mman.h>
#include "native_stats.h"

#ifdef NDEBUG
#error Keep assertions enabled
#endif
#define PAGE 4096
#define CODE 0x400000UL
#define DATA 0x500000UL
#define ALIAS 0x600000UL
#define DEVICE 0x10000000UL
#define CORE(member) (KVM_REG_ARM64 | KVM_REG_ARM_CORE | KVM_REG_SIZE_U64 | KVM_REG_ARM_CORE_REG(member))

static void set(int fd, uint64_t id, uint64_t value)
{
	struct kvm_one_reg reg = { .id = id, .addr = (uintptr_t)&value };
	assert(!ioctl(fd, KVM_SET_ONE_REG, &reg));
}

static void slot(int vm, int n, uint64_t gpa, void *page)
{
	struct kvm_userspace_memory_region r = {
		.slot = n, .guest_phys_addr = gpa, .userspace_addr = (uintptr_t)page,
		.memory_size = page ? PAGE : 0,
	};
	assert(!ioctl(vm, KVM_SET_USER_MEMORY_REGION, &r));
}

static uint64_t metric(struct native_stats *s, const char *key)
{
	int i = stats_index(s, key);
	assert(i >= 0);
	return s->data[i];
}

static void step(int cpu, struct kvm_run *run, uint64_t want)
{
	uint64_t value;
	int ret;
	do {
		ret = ioctl(cpu, KVM_RUN, 0);
	} while (ret < 0 && (errno == EAGAIN || errno == EINTR));
	assert(!ret && run->exit_reason == KVM_EXIT_MMIO && run->mmio.is_write &&
	       run->mmio.len == 8 && run->mmio.phys_addr == DEVICE);
	memcpy(&value, run->mmio.data, sizeof(value));
	if (value != want)
		fprintf(stderr, "MMIO expected=%#llx actual=%#llx\n",
			(unsigned long long)want, (unsigned long long)value);
	assert(value == want);
}

#define SYSREG(crn, crm, op2) (KVM_REG_ARM64 | KVM_REG_ARM64_SYSREG | KVM_REG_SIZE_U64 | \
	(3U << KVM_REG_ARM64_SYSREG_OP0_SHIFT) | ((crn) << KVM_REG_ARM64_SYSREG_CRN_SHIFT) | \
	((crm) << KVM_REG_ARM64_SYSREG_CRM_SHIFT) | ((op2) << KVM_REG_ARM64_SYSREG_OP2_SHIFT))

static void table_transition(int dev, int alias, int walk_first, int two_parents)
{
	struct kvm_vcpu_init init;
	struct native_stats stats;
	int vm = ioctl(dev, KVM_CREATE_VM, 0), cpu;
	int prot = PROT_READ | PROT_WRITE;
	uint64_t (*ram)[512] = mmap(NULL, 6 * PAGE, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	struct kvm_run *run;
	const uint32_t program[] = {
		0xf9000002, /* STR X2,[X0]: construct the new L3 via a writable alias */
		0xd5033b9f, /* DSB ISH */
		0xf9400064, /* LDR X4,[X3]: first walk through the new L3 */
		two_parents ? 0xf9400274 : 0xd503201f, /* LDR X20,[X19] via L2[4] or NOP */
		0xf9000402, /* STR X2,[X0,#8]: must fault again after discovery */
		0xb9001005, /* STR W5,[X0,#16]: partial update of invalid word */
		0xa9021402, /* STP X2,X5,[X0,#32] */
		0xf8267802, /* STR X2,[X0,X6,LSL #3] */
		0xf9000024, /* STR X4,[X1]: MMIO completion */
		0xc85f7cea, 0xc80b7ce5, 0x35ffffcb, /* LDXR X10; STXR W11,X5; retry */
		0xf900002a, /* old swap value */
		0xc85f7d0c, 0xca06018d, 0xb500006d, /* LDXR X12; EOR X13,X12,X6; CBNZ */
		0xc80d7d05, 0x35ffff8d, /* STXR W13,X5; retry */
		0xf900002c, /* old CAS value */
		0xf900002d, /* success */
		0xaa0403e5, /* MOV X5,X4: rejected CAS must not store 0x5a5a */
		0x14000004, /* enter next STXR with no reservation, expected != current */
		0xc85f7d0c, 0xca06018d, 0xb500006d,
		0xc80d7d05, 0x35ffff8d,
		0xf900002c, /* mismatch must return current word, not stale X12 */
		0xf900002d, /* XOR result, not a false success */
		0xd50b7429, 0xd5033b9f, 0xf9000024, /* DC ZVA,X9; DSB ISH; done */
		0xc89ffdee, /* STLR X14,[X15] */
		0x885ffe0c, 0x4a06018d, 0x3500006d, /* LDAXR W12; EOR W13,W12,W6; CBNZ */
		0x880d7e05, 0x35ffff8d, /* STXR W13,W5,[X16]; retry */
		0xf900002c, 0xf900002d, /* old value, status */
		/* A global flush with the parent intact must not demote L3. */
		0xd5033a9f, 0xd508831f, 0xd5033b9f, 0xd5033fdf,
		0xf9002c05, 0xf9000024, /* STR X5,[X0,#88]; checkpoint */
		0xf9400064, /* rewalk L3 before unlinking it */
		0xf9000e3f, 0xd5033a9f, /* clear L2[3]; DSB ISHST */
		0xf9003005, 0xf9000024, /* unlinked without TLBI: still watched */
		0xd5088375, 0xd5033b9f, 0xd5033fdf, /* VAAE1IS X21 */
		0xf9003005, 0xf9000024, /* VA-only invalidation */
		0xd508835f, 0xd5033b9f, 0xd5033fdf, /* ASIDE1IS XZR */
		0xf9003005, 0xf9000024, /* ASID-only invalidation */
		0xd5033a9f, 0xd508831f, 0xd5033b9f, 0xd5033fdf,
		0xf9003405, 0xf9000024, /* first ordinary store after detach */
		0xf9000e32, 0xd5033b9f, 0xd5033fdf, /* restore L2[3] */
		0xf9400064, 0xf9003805, 0xf9000024, /* rewalk; guarded store */
		0xb40000f6, /* CBZ X22,+28: skip on modules without sub32 */
		0x885f7e0c, 0x4b0e018c, /* LDXR W12,[X16]; SUB W12,W12,W14 */
		0x880dfe0c, 0x35ffffad, /* STLXR W13,W12,[X16]; CBNZ W13,.-12 */
		0xf900002c, 0xf900002d, /* wrapping result and status */
		0xb40000d7, /* CBZ X23,+24: skip on older modules */
		0x089fff5f, 0x089fff26, /* STLRB WZR,[X26]; STLRB W6,[X25] */
		0x489fff05, 0x889ffeee, /* STLRH W5,[X24]; STLR W14,[X23] */
		0xf9000024, /* checkpoint */
		/* Negative control: the same STXR but a different loop body.
		 * The checked retry matcher must decline, not skip the NOP. */
		0xc85f7cea, 0xd503201f, 0xc80b7ce5, 0x35ffffab,
		0xf900002a,
	};

	void *walk = NULL;
	int peer = -1;
	struct kvm_run *other = NULL;

	assert(vm >= 0 && ram != MAP_FAILED);
	if (alias) {
		/* Distinct VMAs and GFNs, same physical page. Comparing HVAs is
		 * insufficient. Only the walker ever accesses the second GFN. */
		int fd = syscall(SYS_memfd_create, "l3-alias", MFD_CLOEXEC);

		assert(fd >= 0 && !ftruncate(fd, PAGE));
		assert(mmap(ram[4], PAGE, prot, MAP_SHARED | MAP_FIXED, fd, 0) == ram[4]);
		walk = mmap(NULL, PAGE, prot, MAP_SHARED, fd, 0);
		assert(walk != MAP_FAILED && walk != ram[4]);
		close(fd);
		slot(vm, 6, CODE + 6 * PAGE, walk);
	}
	memcpy(ram[0], program, sizeof(program));
	/* CPU1 uses the MMU-off identity view. Its first store earns a
	 * writable binding while L3 sleeps; the second must refault. */
	const uint32_t remote[] = {
		0xf9006405, 0xf9000025, /* STR X5,[X0,#200]; MMIO */
		0xf9006805, 0xf9000025, /* STR X5,[X0,#208]; MMIO */
	};
	memcpy(&ram[0][128], remote, sizeof(remote));
	if (walk_first) {
		ram[4][0] = (CODE + 5 * PAGE) | 0x703;
		((uint32_t *)ram[0])[0] = 0xd503201f; /* NOP instead of first STR */
	}
	ram[1][0] = (CODE + 2 * PAGE) | 3;
	ram[2][CODE >> 21] = (CODE + 3 * PAGE) | 3;
	ram[2][ALIAS >> 21] = (CODE + (alias ? 6 : 4) * PAGE) | 3;
	if (two_parents)
		ram[2][4] = ram[2][ALIAS >> 21];
	ram[2][DEVICE >> 21] = DEVICE | 0x701;
	ram[3][0] = CODE | 0x703;
	ram[3][2] = (CODE + 2 * PAGE) | 0x703;
	ram[3][4] = (CODE + 4 * PAGE) | 0x703;
	ram[4][2] = 0x123400000000ULL;
	ram[4][8] = 0x123456780000ULL;
	ram[4][9] = 6;
	ram[4][27] = 0xaaaaaaaaaaaaaaaaULL;
	memset(&ram[4][15], 0xaa, 80);
	ram[5][0] = 0x5a5a;
	for (int i = 0; i < 6; i++)
		slot(vm, i, CODE + i * PAGE, ram[i]);
	assert(!ioctl(vm, KVM_ARM_PREFERRED_TARGET, &init));
	cpu = ioctl(vm, KVM_CREATE_VCPU, 0);
	assert(cpu >= 0 && !ioctl(cpu, KVM_ARM_VCPU_INIT, &init));
	run = mmap(NULL, PAGE, prot, MAP_SHARED, cpu, 0);
	assert(run != MAP_FAILED);
	set(cpu, CORE(regs.pc), CODE);
	set(cpu, CORE(regs.regs[0]), CODE + 4 * PAGE);
	set(cpu, CORE(regs.regs[1]), DEVICE);
	set(cpu, CORE(regs.regs[2]), (CODE + 5 * PAGE) | 0x703);
	set(cpu, CORE(regs.regs[3]), ALIAS);
	set(cpu, CORE(regs.regs[5]), 0x5678);
	set(cpu, CORE(regs.regs[6]), 6);
	set(cpu, CORE(regs.regs[7]), CODE + 4 * PAGE + 64);
	set(cpu, CORE(regs.regs[8]), CODE + 4 * PAGE + 72);
	set(cpu, CORE(regs.regs[9]), CODE + 4 * PAGE + 128);
	set(cpu, CORE(regs.regs[14]), 0x60000cafeULL);
	set(cpu, CORE(regs.regs[15]), CODE + 4 * PAGE + 80);
	set(cpu, CORE(regs.regs[16]), CODE + 4 * PAGE + 84);
	set(cpu, CORE(regs.regs[17]), CODE + 2 * PAGE);
	set(cpu, CORE(regs.regs[18]), ram[2][ALIAS >> 21]);
	set(cpu, CORE(regs.regs[19]), 4UL << 21);
	set(cpu, CORE(regs.regs[21]), ALIAS >> 12);
	set(cpu, SYSREG(2, 0, 0), CODE + PAGE);
	set(cpu, SYSREG(2, 0, 2), 0x280993519ULL);
	set(cpu, SYSREG(10, 2, 0), 0xff);
	set(cpu, SYSREG(1, 0, 0), 1);
	if (!alias && !two_parents) {
		peer = ioctl(vm, KVM_CREATE_VCPU, 1);
		assert(peer >= 0 && !ioctl(peer, KVM_ARM_VCPU_INIT, &init));
		other = mmap(NULL, PAGE, prot, MAP_SHARED, peer, 0);
		assert(other != MAP_FAILED);
		set(peer, CORE(regs.pc), CODE + 1024);
		set(peer, CORE(regs.regs[0]), CODE + 4 * PAGE);
		set(peer, CORE(regs.regs[1]), DEVICE);
		set(peer, CORE(regs.regs[5]), 0x6b6a);
	}
	stats_open(&stats, vm);
	int sub32 = stats_index(&stats, "el1_gpt_sub32") >= 0;
	int small = stats_index(&stats, "el1_gpt_stlr_small") >= 0;
	set(cpu, CORE(regs.regs[22]), sub32);
	set(cpu, CORE(regs.regs[23]), small ? CODE + 4 * PAGE + 216 : 0);
	set(cpu, CORE(regs.regs[24]), CODE + 4 * PAGE + 220);
	set(cpu, CORE(regs.regs[25]), CODE + 4 * PAGE + 222);
	set(cpu, CORE(regs.regs[26]), CODE + 4 * PAGE + 223);
	step(cpu, run, 0x5a5a);
	assert(ram[4][0] == ((CODE + 5 * PAGE) | 0x703) && ram[4][1] == ram[4][0]);
	assert(ram[4][2] == 0x123400005678ULL);
	assert(ram[4][4] == ram[4][0] && ram[4][5] == 0x5678 && ram[4][6] == ram[4][0]);
	stats_snapshot(&stats);
	if (stats_index(&stats, "el1_gpt_tables") >= 0) {
		fprintf(stderr, "table alias=%d walk_first=%d reprotected=%lu str=%lu\n", alias, walk_first,
			metric(&stats, "el1_gpt_reprotected"), metric(&stats, "el1_gpt_str"));
		if (stats_index(&stats, "el1_gpt_desc_reads") >= 0) {
			assert(metric(&stats, "el1_gpt_desc_reads") >= 4);
			assert(metric(&stats, "el1_gpt_tables") == 4);
			assert(metric(&stats, "el1_gpt_table_aliases") == (uint64_t)alias);
		}
		assert(metric(&stats, "el1_gpt_reprotected") == (uint64_t)!walk_first);
		assert(metric(&stats, "el1_gpt_str") == 4 && !metric(&stats, "el1_gpt_native"));
		puts("PASS revoked writable L3 alias, captured STR X/W, STP and indexed STR without writable rebind");
	}
	step(cpu, run, 0x123456780000ULL);
	step(cpu, run, 6);
	step(cpu, run, 0);
	step(cpu, run, 0x5678);
	step(cpu, run, 0x5678 ^ 6);
	step(cpu, run, 0x5a5a);
	assert(ram[4][8] == 0x5678 && ram[4][9] == 0x5678);
	for (int i = 16; i < 24; i++)
		assert(!ram[4][i]);
	assert(ram[4][15] == 0xaaaaaaaaaaaaaaaaULL && ram[4][24] == ram[4][15]);
	stats_snapshot(&stats);
	if (stats_index(&stats, "el1_gpt_swap") >= 0) {
		assert(metric(&stats, "el1_gpt_swap") == 1 && metric(&stats, "el1_gpt_cas") == 1);
		assert(!metric(&stats, "el1_gpt_native") && !metric(&stats, "el1_gpt_mismatch"));
		printf("PASS table swap, CAS, lost reservation and guarded ZVA, retry failures=%lu\n",
		       metric(&stats, "el1_gpt_failed"));
	}
	step(cpu, run, 6);
	step(cpu, run, 0);
	assert(ram[4][10] == 0x5a5a0000cafeULL);
	stats_snapshot(&stats);
	if (stats_index(&stats, "el1_gpt_stlr") >= 0) {
		assert(metric(&stats, "el1_gpt_stlr") == 1 && metric(&stats, "el1_gpt_cas32") == 1);
		assert(!metric(&stats, "el1_gpt_native"));
		puts("PASS table STLR X and LDAXR/STXR W upper half with preserved lower half");
	}
	for (int phase = 0; phase < 6; ++phase) {
		static const int index[] = {11, 12, 12, 12, 13, 14};

		step(cpu, run, 0x5a5a);
		assert(ram[4][index[phase]] == 0x5a5a);
		assert(!!ram[2][ALIAS >> 21] == (phase == 0 || phase == 5));
		if (peer >= 0 && phase >= 4) {
			step(peer, other, 0x6b6a);
			assert(ram[4][21 + phase] == 0x6b6a);
		}
		stats_snapshot(&stats);
		if (stats_index(&stats, "el1_gpt_dormant") >= 0) {
			uint64_t retired = !alias && !two_parents && phase >= 4;
			uint64_t rearmed = retired && phase == 5;
			static const uint64_t stores[] = {5, 7, 8, 9, 10, 12};

			assert(metric(&stats, "el1_gpt_dormant") == retired);
			assert(metric(&stats, "el1_gpt_dormant_writes") == 2 * retired);
			assert(metric(&stats, "el1_gpt_rearmed") == rearmed);
			assert(metric(&stats, "el1_gpt_reprotected") == !walk_first + rearmed);
			assert(metric(&stats, "el1_gpt_str") == stores[phase] - retired + rearmed);
			assert(!metric(&stats, "el1_gpt_native"));
		}
	}
	printf("PASS L3 unlink, VA/ASID/global TLBI, relink: aliases=%d parents=%d cpus=%d\n",
	       alias, 1 + two_parents, 1 + (peer >= 0));
	if (peer >= 0) {
		munmap(other, PAGE);
		close(peer);
	}
	if (sub32) {
		step(cpu, run, 0xffff8f5cU);
		step(cpu, run, 0);
		assert(ram[4][10] == 0xffff8f5c0000cafeULL);
		stats_snapshot(&stats);
		assert(metric(&stats, "el1_gpt_sub32") == 1);
		assert(!metric(&stats, "el1_gpt_native") && !metric(&stats, "el1_gpt_mismatch"));
		puts("PASS rearmed L3 release subtract wraps W result and preserves lower half");
	}
	if (small) {
		step(cpu, run, 0x5a5a);
		assert(ram[4][27] == 0x00065a5a0000cafeULL);
		stats_snapshot(&stats);
		assert(metric(&stats, "el1_gpt_stlr_small") == 4);
		assert(metric(&stats, "el1_gpt_stlr") == 1);
		assert(!metric(&stats, "el1_gpt_native") && !metric(&stats, "el1_gpt_mismatch"));
		puts("PASS table STLRB/H/W, WZR and adjacent fields");
	}
	step(cpu, run, 0x5678);
	assert(ram[4][8] == 0x5a5a);
	stats_snapshot(&stats);
	if (stats_index(&stats, "el1_gpt_swap") >= 0) {
		assert(metric(&stats, "el1_gpt_swap") == 1 && metric(&stats, "el1_gpt_cas") == 1);
		assert(metric(&stats, "el1_gpt_native") == 1);
		puts("PASS nonmatching exclusive loop retained native fallback");
	}
	close(stats.fd);
	munmap(run, PAGE);
	close(cpu);
	close(vm);
	if (walk)
		munmap(walk, PAGE);
	munmap(ram, 6 * PAGE);
}

/* A block is one guest translation, even when only a non-base 4K slice
 * was faulted into the shadow tree. Invalidate at the block base, not at
 * the warmed VA. Keep both loads in one run, with no host intervention. */
static void block_bbm(int dev, int l1, uint32_t tlbi, int pair)
{
	struct kvm_vcpu_init init;
	int vm = ioctl(dev, KVM_CREATE_VM, 0), cpu;
	int prot = PROT_READ | PROT_WRITE;
	uint64_t (*ram)[512] = mmap(NULL, 7 * PAGE, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	struct kvm_run *run, *other = NULL;
	int peer = -1;
	uint64_t va = l1 ? 1UL << 30 : 5UL << 21;
	uint64_t offset = (l1 ? CODE : 0) + 5 * PAGE;
	uint64_t replacement = l1 ? 1UL << 30 : 8UL << 20;
	unsigned int level = l1 ? 1 : 2, index = l1 ? 1 : 5;
	const uint32_t program[] = {
		0xf9400006, /* LDR X6,[X0] */
		0xf900005f, 0xd5033a9f, tlbi, 0xd5033b9f, 0xd5033fdf, /* break, DSB, TLBI, DSB, ISB */
		0xf9000044, 0xd5033a9f, 0xd5033fdf, /* make, DSB ISHST, ISB */
		0xf9400007, 0xf9000026, 0xf9000027, /* read again; report both */
	};
	const uint32_t remote[] = {
		0xf9400006, 0xf9000026, /* prewarm the dormant peer view */
		0xd5033fdf, 0xf9400007, 0xf9000027, /* ISB; load after BBM */
	};

	assert(vm >= 0 && ram != MAP_FAILED);
	memcpy(ram[0], program, sizeof(program));
	memcpy(&ram[0][128], remote, sizeof(remote));
	ram[1][0] = (CODE + 2 * PAGE) | 3;
	ram[2][CODE >> 21] = (CODE + 3 * PAGE) | 3;
	ram[2][DEVICE >> 21] = DEVICE | 0x701;
	ram[3][0] = CODE | 0x703;
	ram[3][level] = (CODE + level * PAGE) | 0x703;
	ram[level][index] = (l1 ? 0 : CODE) | 0x701;
	ram[5][0] = 0xaaaa;
	ram[6][0] = 0xbbbb;
	for (int i = 0; i < 6; ++i)
		slot(vm, i, CODE + i * PAGE, ram[i]);
	slot(vm, 6, replacement + offset, ram[6]);
	assert(!ioctl(vm, KVM_ARM_PREFERRED_TARGET, &init));
	cpu = ioctl(vm, KVM_CREATE_VCPU, 0);
	assert(cpu >= 0 && !ioctl(cpu, KVM_ARM_VCPU_INIT, &init));
	run = mmap(NULL, PAGE, prot, MAP_SHARED, cpu, 0);
	assert(run != MAP_FAILED);
	set(cpu, CORE(regs.pc), CODE);
	set(cpu, CORE(regs.regs[0]), va + offset);
	set(cpu, CORE(regs.regs[1]), DEVICE);
	set(cpu, CORE(regs.regs[2]), CODE + level * PAGE + index * 8);
	set(cpu, CORE(regs.regs[3]), va >> 12);
	set(cpu, CORE(regs.regs[4]), replacement | 0x701);
	set(cpu, SYSREG(2, 0, 0), CODE + PAGE);
	set(cpu, SYSREG(2, 0, 2), 0x280993519ULL);
	set(cpu, SYSREG(10, 2, 0), 0xff);
	set(cpu, SYSREG(1, 0, 0), 1);
	fprintf(stderr, "L%u block BBM TLBI=%08x VA=%#lx offset=%#lx cpus=%d\n",
		level, tlbi, va, offset, 1 + pair);
	if (pair) {
		peer = ioctl(vm, KVM_CREATE_VCPU, 1);
		assert(peer >= 0 && !ioctl(peer, KVM_ARM_VCPU_INIT, &init));
		other = mmap(NULL, PAGE, prot, MAP_SHARED, peer, 0);
		assert(other != MAP_FAILED);
		set(peer, CORE(regs.pc), CODE + 1024);
		set(peer, CORE(regs.regs[0]), va + offset);
		set(peer, CORE(regs.regs[1]), DEVICE);
		set(peer, SYSREG(2, 0, 0), CODE + PAGE);
		set(peer, SYSREG(2, 0, 2), 0x280993519ULL);
		set(peer, SYSREG(10, 2, 0), 0xff);
		set(peer, SYSREG(1, 0, 0), 1);
		step(peer, other, 0xaaaa);
	}
	step(cpu, run, 0xaaaa);
	assert(ram[level][index] == (replacement | 0x701));
	step(cpu, run, 0xbbbb);
	if (pair) {
		step(peer, other, 0xbbbb);
		munmap(other, PAGE);
		close(peer);
	}
	printf("PASS L%u block BBM TLBI=%08x non-base read cpus=%d\n", level, tlbi, 1 + pair);
	munmap(run, PAGE);
	close(cpu);
	close(vm);
	munmap(ram, 7 * PAGE);
}

int main(void)
{
	struct kvm_vcpu_init init;
	struct native_stats stats;
	const int flags = MAP_ANONYMOUS | MAP_PRIVATE;
	const int prot = PROT_READ | PROT_WRITE;
	int dev = open("/dev/kvm", O_RDWR | O_CLOEXEC);
	int vm = ioctl(dev, KVM_CREATE_VM, 0), cpu;
	struct kvm_run *run;
	uint32_t *code = mmap(NULL, PAGE, prot, flags, -1, 0);
	uint64_t *a = mmap(NULL, PAGE, prot, flags, -1, 0);
	uint64_t *b = mmap(NULL, PAGE, prot, flags, -1, 0);

	alarm(15);
	assert(dev >= 0 && vm >= 0 && sysconf(_SC_PAGESIZE) == PAGE);
	assert(code != MAP_FAILED && a != MAP_FAILED && b != MAP_FAILED);
	*a = 0xaaaa;
	*b = 0xbbbb;
	for (int i = 0; i < 5; ++i) {
		code[2*i] = i == 4 ? 0xf9400062 : 0xf9400002; /* LDR X2,[X3 or X0] */
		code[2*i+1] = 0xf9000022; /* STR X2,[X1] -> MMIO */
	}
	/* Force copy_page's exact STNP through the code-page slow path.
	 * The source and destination are disjoint regions of one frame. */
	code[10] = 0xaa0403e0; /* MOV X0,X4 */
	code[11] = 0xa8300c02; /* STNP X2,X3,[X0,#-256] */
	code[12] = 0xa8701c06; /* LDNP X6,X7,[X0,#-256] */
	code[13] = 0xf9000026; /* STR X6,[X1] */
	code[14] = 0xf9000027; /* STR X7,[X1] */
	code[15] = 0xf9000020; /* STR X0,[X1] */
	slot(vm, 0, CODE, code);
	slot(vm, 1, DATA, a);
	slot(vm, 2, ALIAS, a);
	assert(!ioctl(vm, KVM_ARM_PREFERRED_TARGET, &init));
	cpu = ioctl(vm, KVM_CREATE_VCPU, 0);
	assert(cpu >= 0 && !ioctl(cpu, KVM_ARM_VCPU_INIT, &init));
	run = mmap(NULL, PAGE, prot, MAP_SHARED, cpu, 0);
	assert(run != MAP_FAILED);
	set(cpu, CORE(regs.pc), CODE);
	set(cpu, CORE(regs.regs[0]), DATA);
	set(cpu, CORE(regs.regs[1]), DEVICE);
	set(cpu, CORE(regs.regs[3]), ALIAS);
	set(cpu, CORE(regs.regs[4]), CODE + 512);
	stats_open(&stats, vm);
	step(cpu, run, 0xaaaa);
	slot(vm, 1, DATA, NULL);
	slot(vm, 1, DATA, b);
	step(cpu, run, 0xbbbb);
	slot(vm, 1, DATA, NULL);
	slot(vm, 1, DATA, a);
	step(cpu, run, 0xaaaa);
	/* No slot ioctl: the host interval notifier must retire the old pin. */
	assert(mmap(a, PAGE, prot, flags | MAP_FIXED, -1, 0) == a);
	*a = 0xcccc;
	step(cpu, run, 0xcccc);
	step(cpu, run, 0xcccc);
	stats_snapshot(&stats);
	assert(metric(&stats, "el1_notifier_hits") > 0);
	if (stats_index(&stats, "el1_gpt_verified") >= 0) {
		uint64_t verified = metric(&stats, "el1_gpt_verified");
		uint64_t alias = metric(&stats, "el1_gpt_alias");
		uint64_t epochs = metric(&stats, "el1_gpt_epochs");
		uint64_t stale = metric(&stats, "el1_gpt_stale");
		assert(verified >= 4 && alias && epochs >= 3 && stale >= 3);
		assert(!metric(&stats, "el1_gpt_mismatch"));
		if (stats_index(&stats, "el1_gpt_published") >= 0) {
			assert(metric(&stats, "el1_gpt_published") == verified);
			printf("active unique leaf publications=%lu\n", verified);
		}
		printf("audit verified=%lu alias=%lu epochs=%lu stale_samples=%lu mismatch=0\n",
		       verified, alias, epochs, stale);
	}
	step(cpu, run, 0xcccc);
	step(cpu, run, ALIAS);
	step(cpu, run, CODE + 512);
	assert(code[64] == 0xcccc && !code[65] && code[66] == ALIAS && !code[67]);
	puts("PASS copy_page STNP/LDNP on executable frame, signed offset, no writeback");
	close(stats.fd);
	munmap(run, PAGE);
	close(cpu);
	close(vm);
	/* VAE1, VAAE1, VALE1 and VAALE1, both IS and local. The KVM
	 * profile deliberately broadcasts local invalidations as well. */
	static const uint32_t tlbis[] = {
		0xd5088323, 0xd5088363, 0xd50883a3, 0xd50883e3,
		0xd5088723, 0xd5088763, 0xd50887a3, 0xd50887e3,
	};
	for (unsigned int i = 0; i < sizeof(tlbis) / sizeof(tlbis[0]); i++)
		for (int l1 = 0; l1 <= 1; l1++)
			for (int pair = 0; pair <= 1; pair++)
				block_bbm(dev, l1, tlbis[i], pair);
	table_transition(dev, 0, 0, 0);
	table_transition(dev, 0, 0, 1);
	table_transition(dev, 1, 0, 0);
	table_transition(dev, 1, 1, 0);
	close(dev);
	munmap(code, PAGE);
	munmap(a, PAGE);
	munmap(b, PAGE);
	puts("PASS slot A/B/A, same-HVA replacement, alias readback");
	return 0;
}
