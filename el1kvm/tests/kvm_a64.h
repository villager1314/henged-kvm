/* SPDX-License-Identifier: GPL-2.0-only */
/* Independent expectations from Android 14 / 6.1 handle_exit.c. Exercise the
 * shared handler and the native marker admission before testing KVM_RUN. */
#include "../a64_rewrite.h"
#include "crc32_cases.h"

static void test_crc32_profile(void)
{
	const __u64 isar0 = ARM64_SYS_REG(3, 0, 0, 6, 0);
	const __u64 state = 0xa00003c5;
	int vm = IO(0, KVM_CREATE_VM, 0), fd = init_cpu(vm);
	__u32 *code = new_ram(1);

	map_run(fd);
	assert(!region(vm, 0, CODE, code, PAGE_SIZE, 0));
	for (unsigned int i = 0; i < ARRAY_SIZE(sh_crc32_cases); i++) {
		__u32 word = sh_crc32_cases[i].word | (5U << 16) | (4U << 5) | 6U;

		assert(sh_a64_decode(word) == SH_A64_CRC32 && sh_rewrite(word, false, false) == SH_MARKER);
		assert(sh_a64_decode(word ^ 0x80000000U) == SH_A64_UNDEF);
		assert(!IO(fd, KVM_ARM_VCPU_INIT, &preferred));
		code[0] = 0xd5380608; /* MRS X8, ID_AA64ISAR0_EL1 */
		code[1] = word;
		code[2] = 0xd503207f; /* WFI */
		set64(fd, PC, CODE);
		set64(fd, PSTATE, state);
		set64(fd, X(4), SH_CRC_TEST_SEED);
		set64(fd, X(5), SH_CRC_TEST_DATA);
		set64(fd, X(6), ~0ULL);
		assert(IO(fd, KVM_RUN, 0) == -EAGAIN);
		assert(get64(fd, PC) == CODE + 12 && get64(fd, PSTATE) == state);
		assert(get64(fd, X(8)) == (1U << 16) && get64(fd, isar0) == get64(fd, X(8)));
		assert(get64(fd, X(6)) == sh_crc32_cases[i].result);
	}
	drop(fd);
	drop(vm);
	assert(!munmap(code, PAGE_SIZE));
	puts("PASS virtual CRC32 declaration, scanner admission and eight checksum forms in KVM_RUN");
}

static void test_hvc_smc(void)
{
	struct sh_vm vm = { 0 };
	struct sh_cpu cpu = { 0 };
	struct kvm_run run = { 0 };
	__u64 *x = cpu.core.regs.regs;
	const unsigned int modes[] = { PSR_MODE_EL0t, PSR_MODE_EL1t, PSR_MODE_EL1h };

	for (unsigned int i = 0; i < ARRAY_SIZE(modes); i++) {
		unsigned int mode = modes[i];
		__u64 state = mode | 0xa00003c0U;

		for (unsigned int imm = 0; imm < 65536; imm++) {
			for (unsigned int smc = 0; smc <= 1; smc++) {
				__u32 word = (0xd4000002U | (imm << 5)) + smc;
				__u64 calls = cpu.stats.hvc_exit_stat;
				int ret;

				assert(sh_a64_decode(word) == (smc ? SH_A64_SMC : SH_A64_HVC));
				assert(sh_rewrite(word, !mode, false) == SH_MARKER);
				cpu.core.regs.pc = CODE;
				cpu.core.regs.pstate = state;
				cpu.sys.vbar = DATA;
				cpu.sys.esr = 0;
				cpu.vector_pending = false;
				x[0] = smc ? PSCI_0_2_FN_SYSTEM_OFF : 0x80000000U;
				x[1] = 1;
				x[2] = 2;
				x[3] = 3;
				x[4] = 4;
				ret = sh_trap_insn(&vm, &cpu, &run, word);
				assert(!run.exit_reason && !cpu.stopped && !cpu.waiting && x[4] == 4);
				assert(cpu.stats.hvc_exit_stat == calls + (mode && !smc));
				if (mode) {
					assert(ret == SH_ADVANCE && cpu.core.regs.pc == CODE);
					assert(cpu.core.regs.pstate == state && !cpu.vector_pending);
					assert(x[0] == (smc ? ~0ULL : 0x10001));
				} else {
					assert(ret == SH_TRAP && cpu.core.regs.pc == DATA + 0x400);
					assert(cpu.core.elr_el1 == CODE && cpu.sys.esr == (1U << 25));
					assert(cpu.core.spsr[KVM_SPSR_EL1] == state);
					assert(x[0] == (smc ? PSCI_0_2_FN_SYSTEM_OFF : 0x80000000U));
				}
				for (unsigned int j = 1; j <= 3; j++)
					assert(x[j] == (smc || !mode ? j : 0));
			}
		}
	}
	puts("PASS HVC/SMC all 65536 immediates x EL0t/EL1t/EL1h, X0-X4, PC, ESR, SPSR and markers");
}

static void test_indirect_pc_alignment(void)
{
	struct sh_vm vm = { 0 };
	struct sh_cpu cpu = { 0 };
	struct kvm_run run = { 0 };
	const __u64 target = CODE + 0x102, state = 0xa00003c0U;

	cpu.core.regs.pc = CODE;
	cpu.core.regs.pstate = state; /* EL0t. */
	cpu.core.regs.regs[30] = target;
	cpu.sys.vbar = DATA;
	assert(sh_trap_insn(&vm, &cpu, &run, 0xd63f03c0) == SH_BRANCH); /* BLR X30 */
	assert(cpu.vector_pending && cpu.core.regs.pc == DATA + 0x400);
	assert(cpu.core.regs.regs[30] == CODE + 4);
	assert(cpu.sys.esr == 0x8a000000 && cpu.sys.far == target && cpu.core.elr_el1 == target);
	assert(cpu.core.spsr[KVM_SPSR_EL1] == state);
	puts("PASS BLR X30 link retires before the target PC alignment fault");
}

static void test_eret_faults(void)
{
	static const struct {
		unsigned int mode;
		bool unaligned, illegal;
		unsigned int vector;
	} cases[] = {
		{ PSR_MODE_EL1h, false, false, 0 },
		{ 9, false, true, 0x200 }, /* Guest EL2h is unavailable. */
		{ PSR_MODE_EL1h, true, false, 0x200 },
		{ PSR_MODE_EL1t, true, false, 0 },
		{ PSR_MODE_EL0t, true, false, 0x400 },
		{ 9, true, true, 0x200 }, /* Alignment precedes PSTATE.IL. */
	};
	__u32 target_word = 0xd503201f; /* NOP, fetched but not executed in illegal state. */
	struct sh_vm vm = {
		.ipa_limit = 1ULL << 40,
		.slots[0] = {
			.guest_phys_addr = CODE + 0x100, .memory_size = sizeof(target_word),
			.userspace_addr = (uintptr_t)&target_word,
		},
	};
	struct kvm_run run = { 0 };

	for (unsigned int i = 0; i < ARRAY_SIZE(cases); i++) {
		struct sh_cpu cpu = { 0 };
		__u64 target = CODE + 0x100 + (cases[i].unaligned ? 2 : 0);
		__u64 state = 0x40000200 | cases[i].mode;
		__u64 post = cases[i].illegal ? 0x40000205 | SH_PSTATE_IL : state;
		int ret;

		cpu.sys.vbar = DATA;
		cpu.sys.far = 0x1234;
		cpu.core.regs.pc = CODE;
		cpu.core.regs.pstate = 0xa00003c5;
		cpu.core.elr_el1 = target;
		cpu.core.spsr[KVM_SPSR_EL1] = state;
		cpu.exclusive.valid = true;
		ret = sh_trap_insn(&vm, &cpu, &run, 0xd69f03e0);
		assert(ret == (cases[i].unaligned ? SH_TRAP : SH_BRANCH));
		assert(!cpu.exclusive.valid && cpu.event_pending);
		if (!cases[i].unaligned) {
			assert(cpu.core.regs.pc == target && cpu.core.regs.pstate == post);
			assert(!sh_prepare_entry(&vm, &cpu, &run));
		}
		if (i == 0) {
			assert(cpu.core.regs.pc == target && !cpu.vector_pending && !cpu.sys.esr);
			continue;
		}
		assert(cpu.vector_pending && cpu.core.regs.pc == DATA + cases[i].vector);
		assert(cpu.core.elr_el1 == target && cpu.core.spsr[KVM_SPSR_EL1] == post);
		assert(cpu.core.regs.pstate == 0x400003c5);
		assert(cpu.sys.esr == (cases[i].unaligned ? 0x8a000000 : 0x3a000000));
		assert(cpu.sys.far == (cases[i].unaligned ? target : 0x1234));
	}
	/* A translation fault at the target wins over the illegal-state fault. */
	{
		__u64 invalid_descriptor = 0;
		struct sh_cpu cpu = { 0 };

		vm.slots[1] = (struct kvm_userspace_memory_region) {
			.guest_phys_addr = DATA, .memory_size = sizeof(invalid_descriptor),
			.userspace_addr = (uintptr_t)&invalid_descriptor,
		};
		cpu.sys.tcr = 16;
		cpu.sys.ttbr0 = DATA;
		cpu.sys.sctlr = 1;
		cpu.sys.vbar = DATA;
		cpu.core.regs.pstate = 0x3c5;
		cpu.core.elr_el1 = CODE + 0x100;
		cpu.core.spsr[KVM_SPSR_EL1] = 0x3c9;
		assert(sh_trap_insn(&vm, &cpu, &run, 0xd69f03e0) == SH_BRANCH);
		assert(!sh_prepare_entry(&vm, &cpu, &run));
		assert(cpu.core.regs.pc == DATA + 0x200 && cpu.sys.esr == 0x86000004);
		assert(cpu.sys.far == CODE + 0x100 && cpu.core.elr_el1 == CODE + 0x100);
		assert(cpu.core.spsr[KVM_SPSR_EL1] == (0x3c5 | SH_PSTATE_IL));
	}
	puts("PASS ERET illegal state, return alignment, priority, vectors and saved exception state");
}

static void test_debug_sysreg_access(void)
{
	struct sh_vm vm = { 0 };
	struct sh_cpu cpu = { 0 };
	struct kvm_run run = { 0 };
	const __u32 read = 0xd5307ec4, write = 0xd5107ec4; /* DBGAUTHSTATUS_EL1, X4 */

	for (unsigned int mode = 4; mode <= 5; mode++) {
		cpu.core.regs.pstate = 0xa00003c0U | mode;
		cpu.core.regs.regs[4] = ~0ULL;
		assert(sh_trap_insn(&vm, &cpu, &run, write) == SH_ADVANCE);
		assert(cpu.core.regs.regs[4] == ~0ULL);
		assert(sh_trap_insn(&vm, &cpu, &run, read) == SH_ADVANCE);
		assert(!cpu.core.regs.regs[4] && !cpu.vector_pending);
		assert(cpu.core.regs.pstate == (0xa00003c0U | mode));
	}
	for (unsigned int is_write = 0; is_write < 2; is_write++) {
		cpu.core.regs.pc = CODE;
		cpu.core.regs.pstate = 0xa00003c0U;
		cpu.core.regs.regs[4] = ~0ULL;
		cpu.sys.vbar = DATA;
		assert(sh_trap_insn(&vm, &cpu, &run, is_write ? write : read) == SH_TRAP);
		assert(cpu.core.regs.pc == DATA + 0x400 && cpu.core.elr_el1 == CODE);
		assert(cpu.sys.esr == 0x02000000 && cpu.core.regs.regs[4] == ~0ULL);
	}
	puts("PASS DBGAUTHSTATUS guest WI at EL1 and UNDEF at EL0");
}

static void test_guest_events(void)
{
	const __u32 wfe = 0xd503205f, sev = 0xd503209f, sevl = 0xd50320bf;
	int vm = IO(0, KVM_CREATE_VM, 0), fd = init_cpu(vm);
	struct sh_cpu *cpu = ((struct sh_vcpu_file *)fds[fd]->private_data)->cpu;
	struct sh_vm *state = &((struct sh_vm_file *)fds[vm]->private_data)->vm;
	struct sh_cpu peer = { .initialized = true };
	struct kvm_run *run = map_run(fd);
	__u32 *code = new_ram(1);

	assert(!region(vm, 0, CODE, code, PAGE_SIZE, 0));
	/* One local event is a latch even after two SEVLs. SEV reaches other
	 * initialized vCPUs, and neither operation is an interrupt for WFI. */
	assert(!state->cpus[1]);
	state->cpus[1] = &peer;
	peer.waiting = true;
	assert(sh_trap_insn(state, cpu, run, sevl) == SH_ADVANCE && !peer.event_pending);
	assert(sh_trap_insn(state, cpu, run, sevl) == SH_ADVANCE && cpu->event_pending);
	assert(sh_trap_insn(state, cpu, run, wfe) == SH_ADVANCE && !cpu->event_pending);
	assert(sh_trap_insn(state, cpu, run, wfe) == SH_YIELD && !cpu->waiting);
	/* A guest ERET sends one local event, even when SEVL has already
	 * set the latch. A rejected EL0 ERET never performs the return. */
	for (unsigned int preset = 0; preset < 2; preset++) {
		const __u32 eret = 0xd69f03e0;

		assert(!IO(fd, KVM_ARM_VCPU_INIT, &preferred));
		cpu->core.elr_el1 = CODE;
		cpu->core.spsr[KVM_SPSR_EL1] = PSR_MODE_EL0t;
		if (preset)
			assert(sh_trap_insn(state, cpu, run, sevl) == SH_ADVANCE);
		assert(sh_trap_insn(state, cpu, run, eret) == SH_BRANCH);
		assert(cpu->event_pending && !peer.event_pending && peer.waiting);
		assert(sh_trap_insn(state, cpu, run, wfe) == SH_ADVANCE && !cpu->event_pending);
		assert(sh_trap_insn(state, cpu, run, eret) == SH_TRAP);
		assert(!cpu->event_pending && !peer.event_pending && cpu->sys.esr == 0x02000000);
	}
	puts("PASS guest ERET local event, SEVL coalescing, WFE consumption and rejected EL0 ERET");
	assert(sh_trap_insn(state, cpu, run, sev) == SH_ADVANCE);
	assert(cpu->event_pending && peer.event_pending && peer.waiting);
	state->cpus[1] = NULL;
	for (unsigned int mode = 0; mode <= 5; mode += mode ? 1 : 4) {
		for (unsigned int ntwe = 0; ntwe <= 1; ntwe++) {
			bool trap = !mode && !ntwe;
			__u64 before = cpu->stats.wfe_exit_stat;

			assert(!IO(fd, KVM_ARM_VCPU_INIT, &preferred) && !cpu->event_pending);
			code[0] = sevl;
			code[1] = code[2] = wfe;
			code[3] = code[0x400 / 4] = 0xd503207f; /* WFI */
			set64(fd, ARM64_SYS_REG(3, 0, 12, 0, 0), CODE);
			set64(fd, SCTLR, (1U << 16) | (ntwe << 18));
			set64(fd, PSTATE, mode | 0x3c0);
			set64(fd, PC, CODE);
			assert(IO(fd, KVM_RUN, 0) == -EAGAIN);
			assert(get64(fd, PC) == CODE + (trap ? 0x404 : 16));
			assert(get64(fd, CORE(elr_el1)) == (trap ? CODE + 8 : 0));
			assert(cpu->sys.esr == (trap ? 0x06000001 : 0));
			assert(cpu->stats.wfe_exit_stat == before + !trap);
			assert(cpu->waiting && !cpu->event_pending);
		}
	}
	for (unsigned int mode = 4; mode <= 5; mode++) {
		assert(!IO(fd, KVM_ARM_VCPU_INIT, &preferred));
		code[0] = 0xd41fffe2; /* HVC #65535 */
		code[1] = 0xaa0003e4; /* MOV X4, X0 */
		code[2] = 0xd4000023; /* SMC #1 */
		set64(fd, PC, CODE);
		set64(fd, PSTATE, mode | 0x3c0);
		set64(fd, X(0), 0x80000000);
		assert(IO(fd, KVM_RUN, 0) == -EAGAIN && get64(fd, PC) == CODE + 16);
		assert(get64(fd, X(0)) == ~0ULL && get64(fd, X(4)) == 0x10001);
	}
	drop(fd);
	drop(vm);
	assert(!munmap(code, PAGE_SIZE));
	puts("PASS WFE nTWE, SEV/SEVL scope, reset, WFI independence and HVC/SMC retirement");
}
