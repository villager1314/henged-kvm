/* SPDX-License-Identifier: GPL-2.0 */
#ifndef SH_KVM_EXECUTE_H
#define SH_KVM_EXECUTE_H
#ifdef __KERNEL__
#include <linux/kernel.h>
#include <linux/errno.h>
#include <linux/string.h>
#else
#include "tests/uaccess.h"
#endif
#include "uapi.h"

static inline __u64 *sh_gpr_or_sp(struct sh_cpu *cpu, unsigned int reg)
{
	if (reg != 31)
		return &cpu->core.regs.regs[reg];
	if ((cpu->core.regs.pstate & PSR_MODE_MASK) == PSR_MODE_EL1h)
		return &cpu->core.sp_el1;
	return &cpu->core.regs.sp;
}

static inline __u64 sh_read_x(const struct sh_cpu *cpu, unsigned int reg)
{
	return reg == 31 ? 0 : cpu->core.regs.regs[reg];
}

static inline void sh_write_x(struct sh_cpu *cpu, unsigned int reg, __u64 value)
{
	if (reg != 31)
		cpu->core.regs.regs[reg] = value;
}

/* AARCHMRS ldstord: STLRB/H and STLR W/X, no writeback. Exclude
 * STLLR, exclusives, SP (needs separate SP alignment checks) and accesses
 * which could require unaligned or cross-page handling. */
static inline unsigned int sh_table_release_size(__u32 insn, __u64 va)
{
	unsigned int size = 1U << (insn >> 30);

	if ((insn & 0x3ffffc00U) != 0x089ffc00U || ((insn >> 5) & 31) == 31 ||
	    (va & (size - 1)))
		return 0;
	return size;
}

/* Number of instructions preceding STXR/STLXR in a candidate retry loop.
 * Bound both sides before the caller reads the execution snapshot. The
 * caller still has to match the complete body and register dependencies. */
static inline unsigned int sh_retry_span(const __u32 *page, unsigned int words,
					 unsigned int at, __u32 insn)
{
	unsigned int rs = (insn >> 16) & 31, back;
	__u32 branch;

	if (at >= words || words - at < 2 || page[at] != insn)
		return 0;
	branch = page[at + 1];
	if ((insn & 0xffe0fc00U) == 0x8800fc00U)
		back = 2; /* release subtract */
	else if ((insn & 0xbfe0fc00U) == 0x88007c00U)
		back = branch == (0x35ffffc0U | rs) ? 1 : 3; /* swap or CAS */
	else
		return 0;
	if (at < back || branch != ((0x35ffffe0U - (back << 5)) | rs))
		return 0;
	return back;
}

static inline bool sh_crc32_group(__u32 word)
{
	return (word & 0x7fe0e000U) == 0x1ac04000U;
}

/* LDRSB/H may target a 32-bit W register (opc=3) or a 64-bit X (opc=2).
 * LDRSW always targets X. Apply the same extension after an MMIO exit.
 */
static inline __u64 sh_load_value(__u64 value, unsigned int size, unsigned int sign)
{
	if (sign) {
		__u64 bit = 1ULL << (8 * size - 1);

		value = (value ^ bit) - bit;
	}
	return sign == 3 ? (__u32)value : value;
}

static inline void sh_flush_tlb(struct sh_cpu *cpu)
{
	memset(&cpu->tlb, 0, sizeof(cpu->tlb));
}

static inline bool sh_daif_access_allowed(const struct sh_cpu *cpu)
{
	return (cpu->core.regs.pstate & PSR_MODE_MASK) != PSR_MODE_EL0t ||
	       (cpu->sys.sctlr & (1U << 9)); /* SCTLR_EL1.UMA */
}

static inline bool sh_simd_enabled(const struct sh_cpu *cpu)
{
	unsigned int fpen = (cpu->sys.cpacr >> 20) & 3;

	return fpen == 3 || (fpen == 1 && (cpu->core.regs.pstate & PSR_MODE_MASK) != PSR_MODE_EL0t);
}

/* Cache the guest leaf level in unused offset bits above AttrIndx[2:0].
 * A 4K shadow leaf alone cannot tell us the extent of a guest TLBI. */
#define SH_WALK_LEVEL_SHIFT 3
static inline struct sh_translation *sh_walk_entry(struct sh_cpu *cpu, enum sh_access access,
						    __u64 va)
{
	return &cpu->tlb.entries[access][(va >> 12) & 7];
}

static inline bool sh_tlbi_asid(__u32 w)
{
	return (w & ~0x41fU) == 0xd5088340; /* ASIDE1 / ASIDE1IS */
}

static inline bool sh_tlbi_all(__u32 w)
{
	return (w & ~0x400U) == 0xd508831f; /* VMALLE1 / VMALLE1IS */
}

static inline bool sh_tlbi_va(__u32 w)
{
	/* VAE1, VAAE1, VALE1 and VAALE1, including the IS forms. */
	return (w & ~0x4dfU) == 0xd5088320;
}

static inline bool sh_ic_all(__u32 w)
{
	return w == 0xd508751f || w == 0xd508711f; /* IALLU / IALLUIS */
}

static inline bool sh_dc_maint(__u32 w)
{
	__u32 op = w & ~31U;

	return op == 0xd50b7b20 || op == 0xd50b7a20 || /* CVAU / CVAC */
	       op == 0xd50b7e20 || op == 0xd5087620;   /* CIVAC / IVAC */
}

static inline bool sh_dc_setway(__u32 w)
{
	__u32 op = w & ~31U;

	return op == 0xd5087640 || op == 0xd5087a40 || op == 0xd5087e40;
}

static inline bool sh_guest_hint(__u32 w)
{
	/* WFE, WFI, SEV and SEVL have stateful handlers. */
	return (w & 0xfffff01fU) == 0xd503201fU && (w < 0xd503205fU || w > 0xd50320bfU);
}

static inline bool sh_unprivileged(__u32 insn)
{
	return (insn & 0x3f200c00U) == 0x38000800U; /* LDTR / STTR */
}

int sh_access_data(const struct sh_vm *vm, struct sh_cpu *cpu, enum sh_access access,
		   __u64 va, __u64 *ipa, void *buf, unsigned int size, unsigned int element,
		   bool unprivileged);
int sh_slot(const struct sh_vm *vm, __u64 addr, unsigned int size, bool write);
void sh_mark_dirty(const struct sh_vm *vm, unsigned int slot, __u64 off);
#if defined(SH_EL1) || defined(SH_TEST_LOCAL)
bool sh_local_sysreg(struct sh_cpu *cpu, __u32 insn);
#endif
#ifdef SH_EL1
bool sh_pinned_load(struct sh_cpu *cpu, __u32 insn, __u64 far, const __u8 *ram);
int sh_shadow_read_desc(const struct sh_vm *vm, unsigned int slot, __u64 ipa, __u64 *desc,
			__u64 l3_parent);
int sh_shadow_prepare_write(const struct sh_vm *vm, struct sh_cpu *cpu, unsigned int slot, __u64 ipa);
#endif
int sh_at_s1(const struct sh_vm *vm, struct sh_cpu *cpu, __u32 insn);
int sh_resolve(const struct sh_vm *vm, struct sh_cpu *cpu, enum sh_access access,
	       __u64 va, __u64 *ipa);
int sh_resolve_device(const struct sh_vm *vm, struct sh_cpu *cpu, enum sh_access access,
		      __u64 va, __u64 *ipa, bool *device);
int sh_prepare_entry(const struct sh_vm *vm, struct sh_cpu *cpu, const struct kvm_run *run);
int sh_execution_error(struct sh_cpu *cpu, struct kvm_run *run, __u32 insn);
int sh_trap_insn(const struct sh_vm *vm, struct sh_cpu *cpu, struct kvm_run *run, __u32 insn);
int sh_execute(const struct sh_vm *vm, struct sh_cpu *cpu, struct kvm_run *run);
int sh_simd(const struct sh_vm *vm, struct sh_cpu *cpu, __u32 insn);
bool sh_condition(__u64 state, unsigned int cond);
int sh_integer(struct sh_cpu *cpu, __u32 insn);
int sh_exclusive(const struct sh_vm *vm, struct sh_cpu *cpu, __u32 insn);
#ifdef SH_GHOST_LEAF
bool sh_table_store_supported(struct sh_cpu *cpu, __u32 insn, __u64 far);
#endif
int sh_transfer(const struct sh_vm *vm, struct sh_cpu *cpu, struct kvm_run *run, __u32 insn);
int sh_struct_transfer(const struct sh_vm *vm, struct sh_cpu *cpu, struct kvm_run *run, __u32 insn);
int sh_pair(const struct sh_vm *vm, struct sh_cpu *cpu, struct kvm_run *run, __u32 insn);
#endif
