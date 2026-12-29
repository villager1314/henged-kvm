// SPDX-License-Identifier: GPL-2.0
/* Exception handling shared by EL1 and the software reference. No integer
 * ALU, ordinary branch, or RAM instruction dispatch belongs here. */
#include "execute.h"
#include "a64_profile.h"

/* DCZID_EL0.DZP reports the permission for DC ZVA at the current EL. */
static bool sh_zva_allowed(const struct sh_cpu *cpu)
{
	return (cpu->core.regs.pstate & PSR_MODE_MASK) != PSR_MODE_EL0t ||
	       (cpu->sys.sctlr & (1U << 14)); /* SCTLR_EL1.DZE */
}

static int sh_sysreg(struct sh_cpu *cpu, __u32 insn)
{
	__u64 id = ARM64_SYS_REG(0, 0, 0, 0, 0) | ((insn >> 5) & 0xffff);
	bool write = !(insn & (1U << 21));
	bool el0 = (cpu->core.regs.pstate & PSR_MODE_MASK) == PSR_MODE_EL0t;
	unsigned int rt = insn & 31;
	__u64 value = sh_read_x(cpu, rt), *slot;
	int ret;

	/* The model exposes no EL2/EL3 or IDST. At EL0 only op1=3
	 * registers can be accessible. Check each permission below. */
	if (el0 && ((insn >> 16) & 7) != 3)
		return sh_undefined(cpu);
	switch (id) {
	case ARM64_SYS_REG(3, 3, 0, 0, 1): /* CTR_EL0 */
		if (write)
			return sh_undefined(cpu);
		if (el0 && !(cpu->sys.sctlr & (1U << 15))) /* UCT */
			return sh_sys64_trap(cpu, insn);
		if (!sh_fixed_sysreg(cpu, id, &value))
			return -EOPNOTSUPP;
		sh_write_x(cpu, rt, value);
		return SH_ADVANCE;
	case ARM64_SYS_REG(3, 3, 0, 0, 7): /* DCZID_EL0 */
		if (write)
			return sh_undefined(cpu);
		sh_write_x(cpu, rt, SH_DCZID | (sh_zva_allowed(cpu) ? 0 : 1U << 4));
		return SH_ADVANCE;
	case ARM64_SYS_REG(3, 0, 4, 2, 2): /* CurrentEL */
		if (write)
			return sh_undefined(cpu);
		sh_write_x(cpu, rt, 4); /* this model implements only EL1 and EL0 */
		return SH_ADVANCE;
	case ARM64_SYS_REG(3, 0, 4, 2, 0): /* SPSel selects a virtual stack only */
		if (write)
			cpu->core.regs.pstate = (cpu->core.regs.pstate & ~1ULL) | (value & 1);
		else
			sh_write_x(cpu, rt, cpu->core.regs.pstate & 1);
		return SH_ADVANCE;
	case ARM64_SYS_REG(3, 3, 4, 2, 1): /* DAIF */
		if (!sh_daif_access_allowed(cpu))
			return sh_sys64_trap(cpu, insn);
		if (write)
			cpu->core.regs.pstate = (cpu->core.regs.pstate & ~0x3c0ULL) | (value & 0x3c0);
		else
			sh_write_x(cpu, rt, cpu->core.regs.pstate & 0x3c0);
		return SH_ADVANCE;
	case ARM64_SYS_REG(3, 3, 4, 2, 0): /* NZCV, accessible at EL0 too */
		if (write)
			cpu->core.regs.pstate = (cpu->core.regs.pstate & ~0xf0000000ULL) |
				(value & 0xf0000000ULL);
		else
			sh_write_x(cpu, rt, cpu->core.regs.pstate & 0xf0000000ULL);
		return SH_ADVANCE;
	case ARM64_SYS_REG(3, 3, 4, 4, 0): /* FPCR */
	case ARM64_SYS_REG(3, 3, 4, 4, 1): { /* FPSR */
		__u32 *fp = id & 1 ? &cpu->core.fp_regs.fpsr : &cpu->core.fp_regs.fpcr;

		if (!sh_simd_enabled(cpu))
			return sh_fp_trap(cpu);
		if (write)
			*fp = value;
		else
			sh_write_x(cpu, rt, *fp);
		return SH_ADVANCE;
	}
	case ARM64_SYS_REG(3, 3, 13, 0, 2): /* TPIDR_EL0 */
		slot = &cpu->sys.tpidr_el0;
		break;
	case ARM64_SYS_REG(3, 3, 13, 0, 3): /* TPIDRRO_EL0 */
		if (el0 && write)
			return sh_undefined(cpu);
		slot = &cpu->sys.tpidrro_el0;
		break;
	case ARM64_SYS_REG(3, 0, 13, 0, 4): /* TPIDR_EL1 */
		slot = &cpu->sys.tpidr_el1;
		break;
	case ARM64_SYS_REG(3, 0, 13, 0, 1): /* CONTEXTIDR_EL1 */
		slot = &cpu->sys.contextidr;
		break;
	case ARM64_SYS_REG(2, 0, 0, 0, 4): /* DBGBVR0_EL1 */
	case ARM64_SYS_REG(2, 0, 0, 0, 5): /* DBGBCR0_EL1 */
	case ARM64_SYS_REG(2, 0, 0, 0, 6): /* DBGWVR0_EL1 */
	case ARM64_SYS_REG(2, 0, 0, 0, 7): /* DBGWCR0_EL1 */
		/* Permit staging disabled comparator state, but do not pretend
		 * to implement a match or program physical debug registers. */
		if (write && sh_debug_control(id) && (value & 1))
			return -EOPNOTSUPP;
		slot = &cpu->sys.debug[id - SH_DEBUG_FIRST];
		if (sh_debug_control(id))
			value = (__u32)value;
		break;
	case ARM64_SYS_REG(2, 0, 0, 2, 0): /* MDCCINT_EL1 */
		slot = &cpu->sys.mdccint;
		break;
	case ARM64_SYS_REG(2, 0, 0, 2, 2): /* MDSCR_EL1, virtual debug state only */
		slot = &cpu->sys.mdscr;
		break;
	case ARM64_SYS_REG(2, 0, 1, 0, 4): /* OSLAR_EL1 */
		if (!write)
			return sh_undefined(cpu);
		cpu->sys.oslsr = SH_OSLSR_MODEL | ((value & 1) * SH_OSLSR_LOCK);
		return SH_ADVANCE;
	case ARM64_SYS_REG(2, 0, 1, 1, 4): /* OSLSR_EL1 */
		if (write)
			return sh_undefined(cpu);
		sh_write_x(cpu, rt, cpu->sys.oslsr);
		return SH_ADVANCE;
	case ARM64_SYS_REG(2, 3, 0, 1, 0): /* MDCCSR_EL0 */
	case ARM64_SYS_REG(2, 3, 0, 4, 0): /* DBGDTR_EL0 */
	case ARM64_SYS_REG(2, 3, 0, 5, 0): /* DBGDTRRX_EL0 / DBGDTRTX_EL0 */
		if (write && id == ARM64_SYS_REG(2, 3, 0, 1, 0))
			return sh_undefined(cpu);
		if (el0 && (cpu->sys.mdscr & (1U << 12))) /* TDCC */
			return sh_sys64_trap(cpu, insn);
		if (!write)
			sh_write_x(cpu, rt, 0);
		return SH_ADVANCE;
	case ARM64_SYS_REG(2, 0, 1, 0, 0): /* MDRAR_EL1 */
		if (write)
			return sh_undefined(cpu);
		sh_write_x(cpu, rt, 0);
		return SH_ADVANCE;
	case ARM64_SYS_REG(2, 0, 7, 14, 6): /* DBGAUTHSTATUS_EL1 */
		/* Android 6.1 KVM ignores guest writes. Keep the read value
		 * synthetic: this vCPU exposes no external debug interface. */
		if (!write)
			sh_write_x(cpu, rt, 0);
		return SH_ADVANCE;
	case ARM64_SYS_REG(2, 0, 1, 3, 4): /* OSDLR_EL1 */
	case ARM64_SYS_REG(2, 0, 1, 4, 4): /* DBGPRCR_EL1 */
	case ARM64_SYS_REG(2, 0, 7, 8, 6): /* DBGCLAIMSET_EL1 */
	case ARM64_SYS_REG(2, 0, 7, 9, 6): /* DBGCLAIMCLR_EL1 */
		if (!write)
			sh_write_x(cpu, rt, 0);
		return SH_ADVANCE;
	case ARM64_SYS_REG(3, 0, 2, 0, 1): /* TTBR1_EL1 */
		slot = &cpu->sys.ttbr1;
		break;
	case ARM64_SYS_REG(3, 2, 0, 0, 0): /* CSSELR_EL1 */
		slot = &cpu->sys.csselr;
		value &= 15;
		break;
	case ARM64_SYS_REG(3, 0, 7, 4, 0): /* PAR_EL1 */
		slot = &cpu->sys.par;
		break;
	case ARM64_SYS_REG(3, 1, 0, 0, 0): /* CCSIDR_EL1 */
		if (write)
			return sh_undefined(cpu);
		/* Mirror access_ccsidr: guest data/unified geometry is one
		 * set, one way. DEMUX retains the full synthetic geometry. */
		sh_write_x(cpu, rt, (cpu->sys.csselr & 15) ? 0 : SH_CCSIDR_L1 & ~0x0ffffff8U);
		return SH_ADVANCE;
	case ARM64_SYS_REG(3, 0, 1, 0, 1): /* ACTLR_EL1, guest writes ignored */
		if (!write)
			sh_write_x(cpu, rt, cpu->sys.actlr);
		return SH_ADVANCE;
	case ARM64_SYS_REG(3, 0, 1, 0, 0): /* SCTLR_EL1 */
		slot = &cpu->sys.sctlr;
		value = sh_sctlr_value(value);
		break;
	case ARM64_SYS_REG(3, 0, 1, 0, 2): /* CPACR_EL1 */
		slot = &cpu->sys.cpacr;
		break;
	case ARM64_SYS_REG(3, 0, 4, 1, 0): /* SP_EL0 with SP_EL1 selected */
		if ((cpu->core.regs.pstate & PSR_MODE_MASK) != PSR_MODE_EL1h)
			return sh_undefined(cpu);
		slot = &cpu->core.regs.sp;
		break;
	case ARM64_SYS_REG(3, 0, 2, 0, 0): /* TTBR0_EL1 */
		slot = &cpu->sys.ttbr0;
		break;
	case ARM64_SYS_REG(3, 0, 2, 0, 2): /* TCR_EL1 */
		slot = &cpu->sys.tcr;
		break;
	case ARM64_SYS_REG(3, 0, 5, 1, 0): /* AFSR0_EL1 */
		slot = &cpu->sys.afsr0;
		break;
	case ARM64_SYS_REG(3, 0, 5, 1, 1): /* AFSR1_EL1 */
		slot = &cpu->sys.afsr1;
		break;
	case ARM64_SYS_REG(3, 0, 10, 3, 0): /* AMAIR_EL1 */
		slot = &cpu->sys.amair;
		break;
	case ARM64_SYS_REG(3, 0, 10, 2, 0): /* MAIR_EL1 */
		slot = &cpu->sys.mair;
		break;
	case ARM64_SYS_REG(3, 0, 12, 0, 0): /* VBAR_EL1 */
		slot = &cpu->sys.vbar;
		value &= ~0x7ffULL;
		break;
	case ARM64_SYS_REG(3, 0, 5, 2, 0): /* ESR_EL1 */
		slot = &cpu->sys.esr;
		break;
	case ARM64_SYS_REG(3, 0, 6, 0, 0): /* FAR_EL1 */
		slot = &cpu->sys.far;
		break;
	case ARM64_SYS_REG(3, 0, 4, 0, 0): /* SPSR_EL1 */
		slot = &cpu->core.spsr[KVM_SPSR_EL1];
		break;
	case ARM64_SYS_REG(3, 0, 4, 0, 1): /* ELR_EL1 */
		slot = &cpu->core.elr_el1;
		break;
	case ARM64_SYS_REG(3, 0, 14, 1, 0): /* CNTKCTL_EL1 */
		if (el0)
			return sh_undefined(cpu);
		if (write)
			sh_timer_set_cntkctl(cpu, value);
		else
			sh_write_x(cpu, rt, cpu->sys.cntkctl);
		return SH_ADVANCE;
	default:
		if (!el0 && !write && sh_fixed_sysreg(cpu, id, &value)) {
			sh_write_x(cpu, rt, value);
			return SH_ADVANCE;
		}
		/* A missing descriptor in the virtual CPU is an architectural
		 * UNDEF. Keep errors from recognized operations distinct. */
		ret = sh_timer_reg(NULL, cpu, id, write, &value, true);

		if (ret == -ENOENT)
			return sh_undefined(cpu);
		if (ret == -EACCES)
			return sh_sys64_trap(cpu, insn);
		if (ret)
			return ret;
		if (!write)
			sh_write_x(cpu, rt, value);
		return SH_ADVANCE;
	}
	if (el0 && slot != &cpu->sys.tpidr_el0 && slot != &cpu->sys.tpidrro_el0)
		return sh_undefined(cpu);
	if (write) {
		if (slot == &cpu->sys.sctlr || slot == &cpu->sys.tcr || slot == &cpu->sys.mair ||
		    slot == &cpu->sys.ttbr0 || slot == &cpu->sys.ttbr1)
			sh_flush_tlb(cpu);
		*slot = value;
	} else {
		sh_write_x(cpu, rt, *slot);
	}
	return SH_ADVANCE;
}

#if defined(SH_EL1) || defined(SH_TEST_LOCAL)
/* Only use this for EL1 operations that cannot fault, sleep or change
 * translation context. The active reference pins the view, not the VM
 * mutex: even TTBR writes can race with a broadcast software TLBI. */
bool sh_local_sysreg(struct sh_cpu *cpu, __u32 insn)
{
	__u64 id = ARM64_SYS_REG(0, 0, 0, 0, 0) | ((insn >> 5) & 0xffff);
	unsigned int mode = cpu->core.regs.pstate & PSR_MODE_MASK;

	if ((insn & 0xffd00000) != 0xd5100000 ||
	    (mode != PSR_MODE_EL1h && mode != PSR_MODE_EL1t))
		return false;
	switch (id) {
#ifdef SH_LOCAL_TIMER
	/* The vCPU owns its comparator state. KVM_SET_ONE_REG drains active
	 * windows before rebasing either VM-wide clock. Read through the
	 * normal decoder, never cache time, and leave CNTVCT to the gate's
	 * polling protocol. All writes still require deadline handling. */
	case ARM64_SYS_REG(3, 3, 14, 0, 0): /* CNTFRQ */
	case ARM64_SYS_REG(3, 3, 14, 0, 1): /* CNTPCT */
	case ARM64_SYS_REG(3, 3, 14, 2, 0): /* CNTP_TVAL */
	case ARM64_SYS_REG(3, 3, 14, 2, 1): /* CNTP_CTL */
	case ARM64_SYS_REG(3, 3, 14, 2, 2): /* CNTP_CVAL */
	case ARM64_SYS_REG(3, 3, 14, 3, 0): /* CNTV_TVAL */
	case ARM64_SYS_REG(3, 3, 14, 3, 1): /* CNTV_CTL */
	case ARM64_SYS_REG(3, 3, 14, 3, 2): /* CNTV_CVAL */
		if (mode != PSR_MODE_EL1h || !(insn & (1U << 21)))
			return false;
		break;
#endif
	case SH_MPIDR:
	case ARM64_SYS_REG(3, 0, 2, 0, 0): /* TTBR0_EL1 */
	case ARM64_SYS_REG(3, 0, 2, 0, 1): /* TTBR1_EL1 */
	case ARM64_SYS_REG(3, 0, 2, 0, 2): /* TCR_EL1 */
		if (!(insn & (1U << 21)))
			return false;
		break;
	case ARM64_SYS_REG(3, 0, 4, 1, 0): /* SP_EL0 (inactive) */
		if (mode != PSR_MODE_EL1h)
			return false;
		break;
	case ARM64_SYS_REG(3, 3, 13, 0, 2): /* TPIDR_EL0 */
	case ARM64_SYS_REG(3, 3, 13, 0, 3): /* TPIDRRO_EL0 */
	case ARM64_SYS_REG(3, 0, 13, 0, 4): /* TPIDR_EL1 */
	case ARM64_SYS_REG(3, 0, 13, 0, 1): /* CONTEXTIDR_EL1 */
	case ARM64_SYS_REG(3, 0, 4, 0, 0): /* SPSR_EL1 */
	case ARM64_SYS_REG(3, 0, 4, 0, 1): /* ELR_EL1 */
	case ARM64_SYS_REG(3, 0, 5, 2, 0): /* ESR_EL1 */
	case ARM64_SYS_REG(3, 0, 6, 0, 0): /* FAR_EL1 */
	case ARM64_SYS_REG(3, 0, 12, 0, 0): /* VBAR_EL1 */
	case ARM64_SYS_REG(3, 0, 14, 1, 0): /* CNTKCTL_EL1 */
		break;
	default:
		return false;
	}
	return sh_sysreg(cpu, insn) == SH_ADVANCE;
}
#endif

/* All affinity fields above Aff0 are zero in this topology. The VM
 * mutex serializes competing CPU_ON requests with CPU_OFF and INIT. */
static int sh_cpu_on(const struct sh_vm *vm, __u64 affinity, __u64 pc, __u64 context,
		     bool legacy)
{
	struct sh_cpu *target;

	if (affinity >= SH_MAX_VCPUS)
		return PSCI_RET_INVALID_PARAMS;
	target = vm->cpus[affinity];
	if (!target || !target->initialized)
		return PSCI_RET_INVALID_PARAMS;
	if (!target->stopped)
		return legacy ? PSCI_RET_INVALID_PARAMS : PSCI_RET_ALREADY_ON;
	if ((pc & 3) || pc >= vm->ipa_limit)
		return PSCI_RET_INVALID_PARAMS;
#ifdef SH_EL1
	sh_el1_reset(vm->el1, target->id);
#endif
	sh_reset_cpu(target);
	target->core.regs.pc = pc;
	target->core.regs.regs[0] = context;
	sh_wake_cpu(vm, target->id);
	return PSCI_RET_SUCCESS;
}

static int sh_affinity_info(const struct sh_vm *vm, __u64 affinity, __u64 level)
{
	int result = PSCI_RET_INVALID_PARAMS;
	unsigned int i;

	if (level > 3 || (affinity & ~0xff00ffffffULL))
		return result;
	for (i = 0; i < SH_MAX_VCPUS; i++) {
		struct sh_cpu *target = vm->cpus[i];

		if (!target || !target->initialized || ((affinity ^ i) >> (8 * level)))
			continue;
		if (!target->stopped)
			return PSCI_0_2_AFFINITY_LEVEL_ON;
		result = PSCI_0_2_AFFINITY_LEVEL_OFF;
	}
	return result;
}

/* SMCCC function ID in W0. Android 6.1 handle_hvc traces the immediate
 * but dispatches the call by function ID. Never call host firmware. */
static int sh_hvc(const struct sh_vm *vm, struct sh_cpu *cpu, struct kvm_run *run)
{
	__u64 *x = cpu->core.regs.regs;
	__u32 fn = x[0], event = 0;
	__u64 affinity = x[1], arg2 = x[2], context = x[3];
	unsigned int i;
	__s64 result = PSCI_RET_NOT_SUPPORTED;

	if ((cpu->core.regs.pstate & PSR_MODE_MASK) == PSR_MODE_EL0t)
		return sh_undefined(cpu);
	cpu->stats.hvc_exit_stat++;
	if (fn == 0x80000000U) { /* ARM_SMCCC_VERSION_FUNC_ID */
		result = 0x10001; /* SMCCC 1.1 */
		goto finish;
	}
	if (sh_psci_version(cpu) == PSCI_VERSION(0, 1)) {
		if (fn == KVM_PSCI_FN_CPU_OFF) {
			cpu->stopped = true;
			result = PSCI_RET_SUCCESS;
		} else if (fn == KVM_PSCI_FN_CPU_ON) {
			result = sh_cpu_on(vm, affinity, arg2, context, true);
		}
		goto finish;
	}
	if (!(fn & PSCI_0_2_64BIT)) {
		affinity = (__u32)affinity;
		arg2 = (__u32)arg2;
		context = (__u32)context;
	}
	switch (fn) {
	case PSCI_0_2_FN_PSCI_VERSION:
		result = sh_psci_version(cpu);
		break;
	case PSCI_0_2_FN_CPU_OFF:
		cpu->stopped = true;
		result = PSCI_RET_SUCCESS;
		break;
	case PSCI_0_2_FN_CPU_SUSPEND:
	case PSCI_0_2_FN64_CPU_SUSPEND:
		cpu->waiting = true;
		result = PSCI_RET_SUCCESS;
		break;
	case PSCI_0_2_FN_CPU_ON:
	case PSCI_0_2_FN64_CPU_ON:
		result = sh_cpu_on(vm, affinity, arg2, context, false);
		break;
	case PSCI_0_2_FN_AFFINITY_INFO:
	case PSCI_0_2_FN64_AFFINITY_INFO:
		result = sh_affinity_info(vm, affinity, arg2);
		break;
	case PSCI_0_2_FN_MIGRATE_INFO_TYPE:
		result = PSCI_0_2_TOS_MP;
		break;
	case PSCI_0_2_FN_SYSTEM_OFF:
	case PSCI_0_2_FN_SYSTEM_RESET:
		event = fn == PSCI_0_2_FN_SYSTEM_OFF ? KVM_SYSTEM_EVENT_SHUTDOWN :
			KVM_SYSTEM_EVENT_RESET;
		result = PSCI_RET_INTERNAL_FAILURE; /* If userspace resumes after the event */
		break;
	}
finish:
	x[0] = result;
	x[1] = x[2] = x[3] = 0;
	if (!event)
		return SH_ADVANCE;
	cpu->core.regs.pc += 4;
#ifdef SH_EL1
	sh_el1_drain(vm->el1);
#endif
	for (i = 0; i < SH_MAX_VCPUS; i++) {
		if (vm->cpus[i]) {
			vm->cpus[i]->stopped = true;
			sh_wake_cpu(vm, i);
		}
	}
	memset(&run->system_event, 0, sizeof(run->system_event));
	run->system_event.type = event;
#ifdef KVM_CAP_SYSTEM_EVENT_DATA
	run->system_event.ndata = 1;
#endif
	cpu->stats.system_events++;
	run->exit_reason = KVM_EXIT_SYSTEM_EVENT;
	return SH_EXIT;
}

/* Shared, host-independent FEAT_CRC32 implementation. ARM feeds the
 * low 8/16/32/64 bits least-significant byte first, with no complement. */
static int sh_crc32(struct sh_cpu *cpu, __u32 insn)
{
	unsigned int size = (insn >> 10) & 3;
	__u32 poly = (insn & (1U << 12)) ? 0x82f63b78U : 0xedb88320U;
	__u32 crc = sh_read_x(cpu, (insn >> 5) & 31);
	__u64 data = sh_read_x(cpu, (insn >> 16) & 31);

	if (!(SH_A64_ISAR0 & (1ULL << 16)) || (insn >> 31) != (size == 3))
		return sh_undefined(cpu);
	for (unsigned int i = 0; i < (8U << size); ++i) {
		__u32 bit = (crc ^ (__u32)data) & 1;

		crc = (crc >> 1) ^ ((0U - bit) & poly);
		data >>= 1;
	}
	sh_write_x(cpu, insn & 31, crc);
	return SH_ADVANCE;
}

int sh_trap_insn(const struct sh_vm *vm, struct sh_cpu *cpu,
		 struct kvm_run *run, __u32 insn)
{
	unsigned int rd = insn & 31;
	bool el0 = (cpu->core.regs.pstate & PSR_MODE_MASK) == PSR_MODE_EL0t;

	if (sh_crc32_group(insn))
		return sh_crc32(cpu, insn);
	if ((insn & 0xffe0001f) == 0xd4200000) /* Original guest BRK, never the marker ISS */
		return sh_breakpoint(cpu, (insn >> 5) & 0xffff);

	if ((insn & 0xffe0001f) == 0xd4000001) { /* SVC #imm16 */
		sh_take_svc(cpu, (insn >> 5) & 0xffff);
		return SH_BRANCH;
	}
	if ((insn & 0xffe0001f) == 0xd4000002) /* HVC #imm16 */
		return sh_hvc(vm, cpu, run);
	if ((insn & 0xffe0001f) == 0xd4000003) { /* SMC trapped by HCR.TSC */
		if (el0)
			return sh_undefined(cpu);
		sh_write_x(cpu, 0, ~0ULL); /* handle_smc leaves X1-X3 alone */
		return SH_ADVANCE;
	}
	if (insn == 0xd503209f || insn == 0xd50320bf) { /* SEV / SEVL */
		cpu->event_pending = true;
		if (insn == 0xd503209f)
			for (unsigned int i = 0; i < SH_MAX_VCPUS; i++)
				if (vm->cpus[i] && vm->cpus[i]->initialized)
					vm->cpus[i]->event_pending = true;
		return SH_ADVANCE;
	}
	if (insn == 0xd503205f) { /* WFE checks the event register before trapping. */
		sh_timer_event_poll(cpu);
		if (cpu->event_pending) {
			cpu->event_pending = false;
			return SH_ADVANCE;
		}
		if (el0 && !(cpu->sys.sctlr & (1U << 18))) /* nTWE */
			return sh_wfx_trap(cpu, true);
		cpu->stats.wfe_exit_stat++;
		return SH_YIELD;
	}
	if (insn == 0xd503207f) { /* WFI */
		if (el0 && !(cpu->sys.sctlr & (1U << 16))) /* nTWI */
			return sh_wfx_trap(cpu, false);
		cpu->waiting = true;
		cpu->stats.wfi_exit_stat++;
		return SH_ADVANCE;
	}
	/* No native cache or TLB maintenance is performed on behalf of a guest. */
	if (sh_guest_hint(insn) || (insn & 0xfffff0ff) == 0xd50330df || /* HINT or ISB */
	    (insn & 0xfffff0df) == 0xd503309f) /* DSB / DMB */
		return SH_ADVANCE;
	if ((insn & ~31U) == 0xd50b7420) { /* DC ZVA, DCZID_EL0.BS = 4 */
		__u8 zero[64] = { 0 };
		__u64 addr = sh_read_x(cpu, rd) & ~63ULL, ipa;
		bool device;
		int ret;

		if (!sh_zva_allowed(cpu))
			return sh_sys64_trap(cpu, insn);
		ret = sh_resolve_device(vm, cpu, SH_STORE, addr, &ipa, &device);
		if (ret)
			return ret;
		if (device)
			return sh_memory_abort(cpu, SH_STORE, addr, cpu->core.regs.pc, SH_FSC_ALIGNMENT);
		ret = sh_access_guest(vm, cpu, SH_STORE, addr, &ipa, zero, sizeof(zero));
		if (ret == -ENOENT)
			return -EOPNOTSUPP;
		return ret ? ret : SH_ADVANCE;
	}
	if (sh_tlbi_all(insn) || sh_tlbi_asid(insn) || sh_tlbi_va(insn)) {
		if (el0)
			return sh_undefined(cpu);
		/* Ordinary arm64 KVM sets HCR.FB: local EL1 invalidates are
		 * broadcast too. The software walker caches only guest stage 1. */
		sh_flush_tlb(cpu);
		for (unsigned int i = 0; i < SH_MAX_VCPUS; i++)
			if (vm->cpus[i] && vm->cpus[i] != cpu)
				sh_flush_tlb(vm->cpus[i]);
		return SH_ADVANCE;
	}
	if (sh_ic_all(insn) || (insn & ~31U) == 0xd5087620) /* DC IVAC */
		return (cpu->core.regs.pstate & PSR_MODE_MASK) == PSR_MODE_EL0t ?
			sh_undefined(cpu) : SH_ADVANCE;
	if ((insn & ~31U) == 0xd50b7520 || sh_dc_maint(insn)) {
		__u64 ipa;
		int ret;

		if ((cpu->core.regs.pstate & PSR_MODE_MASK) != PSR_MODE_EL0t)
			return SH_ADVANCE;
		/* UCI gates DC CVAU/CVAC/CIVAC and IC IVAU separately from
		 * UCT (CTR) and DZE (ZVA). A trap precedes address translation.
		 * Guest stores already retire executable aliases. For IC IVAU
		 * the native caller also checks the contents of the pinned page.
		 * Never issue a cache operation on a host VA for the guest. */
		if (!(cpu->sys.sctlr & (1U << 26)))
			return sh_sys64_trap(cpu, insn);
		ret = sh_resolve(vm, cpu, SH_LOAD, sh_read_x(cpu, rd), &ipa);
		if (ret == SH_TRAP)
			cpu->sys.esr |= 1U << 8; /* Data Abort, CM */
		return ret ? ret : SH_ADVANCE;
	}
	if ((insn & 0xfffffc1f) == 0xd65f0000 || /* RET Xn */
	    (insn & 0xffdffc1f) == 0xd61f0000) { /* BR / BLR */
		__u64 target = sh_read_x(cpu, (insn >> 5) & 31);

		if (insn & (1U << 21))
			sh_write_x(cpu, 30, cpu->core.regs.pc + 4);
		cpu->core.regs.pc = target;
		/* The branch retires (including the link) before target fetch.
		 * The native fast path sends unaligned targets here. */
		if (target & 3)
			sh_pc_alignment(cpu);
		return SH_BRANCH;
	}
	if ((insn & 0xffd00000) == 0xd5100000) /* MRS/MSR, op0 = 2 or 3 */
		return sh_sysreg(cpu, insn);
	if ((insn & 0xfffff0ff) == 0xd503305f) { /* CLREX */
		cpu->exclusive.valid = false;
		return SH_ADVANCE;
	}
	if (insn == 0xd69f03e0) { /* ERET */
		__u64 state = cpu->core.spsr[KVM_SPSR_EL1];

		if (el0)
			return sh_undefined(cpu);
		/* An illegal return retains the current mode, restores NZCV/DAIF,
		 * and sets PSTATE.IL. The target, not the ERET, faults. */
		if (!sh_valid_pstate(state)) {
			const __u64 restored = 0xf0000000U | PSR_D_BIT | PSR_A_BIT | PSR_I_BIT | PSR_F_BIT;

			state = (cpu->core.regs.pstate & ~restored) | (state & restored) | SH_PSTATE_IL;
		}
		cpu->exclusive.valid = false;
		/* AArch64_ExceptionReturn: SendEventLocal belongs to the guest
		 * ERET, not to the physical exception returns in entry.S. */
		cpu->event_pending = true;
		sh_flush_tlb(cpu);
		cpu->core.regs.pstate = state;
		cpu->core.regs.pc = cpu->core.elr_el1;
		/* Alignment takes priority over illegal execution state, and the
		 * exception is taken from the post-return mode. */
		if (cpu->core.regs.pc & 3)
			return sh_pc_alignment(cpu);
		return SH_BRANCH;
	}
	if ((insn & ~0x100U) == 0xd50040bf) { /* MSR SPSel, #0 or #1 */
		if (el0)
			return sh_undefined(cpu);
		cpu->core.regs.pstate = (cpu->core.regs.pstate & ~1ULL) | ((insn >> 8) & 1);
		return SH_ADVANCE;
	}
	if ((insn & 0xfffff0df) == 0xd50340df) { /* DAIFSet / DAIFClr */
		__u64 mask = ((insn >> 8) & 15) << 6;

		if (!sh_daif_access_allowed(cpu))
			return sh_sys64_trap(cpu, insn);
		if (insn & 32)
			cpu->core.regs.pstate &= ~mask;
		else
			cpu->core.regs.pstate |= mask;
		return SH_ADVANCE;
	}
	if ((insn & ~0x7fU) == 0xd5087800)
		return sh_at_s1(vm, cpu, insn);
	/* DC ISW, CSW and CISW target the synthetic cache only. All CPU
	 * and VMM data accesses share coherent RAM. There is no separate
	 * dirty guest cache to write back, nor a non-coherent DMA model.
	 * Never issue a physical set/way operation with a guest operand. */
	if (sh_dc_setway(insn))
		return el0 ? sh_undefined(cpu) : SH_ADVANCE;
	if ((insn & 0xffd80000U) == 0xd5080000 || (insn & 0xfff8f01fU) == 0xd500401f)
		return sh_undefined(cpu); /* other SYS/SYSL or MSR (immediate) */
	return -EOPNOTSUPP;
}
