// SPDX-License-Identifier: GPL-2.0
/* Guest translation tables are data in registered VM memory. This code
 * never installs guest mappings in the host or uses a guest VA as a pointer.
 */
#ifdef __KERNEL__
#include <linux/uaccess.h>
#include <asm/barrier.h>
#include <asm/futex.h>
#endif
#include "execute.h"

/* Misses denote devices only for data accesses. A bad RAM mapping is EFAULT. */
int sh_slot(const struct sh_vm *vm, __u64 addr, unsigned int size, bool write)
{
	unsigned int i;

	if (addr >= vm->ipa_limit || size > vm->ipa_limit - addr)
		return -EFAULT;
	for (i = 0; i < SH_MEMSLOTS; i++) {
		const struct kvm_userspace_memory_region *slot = &vm->slots[i];
		__u64 off;

		if (addr < slot->guest_phys_addr)
			continue;
		off = addr - slot->guest_phys_addr;
		if (off >= slot->memory_size)
			continue;
		if (size > slot->memory_size - off)
			return -EFAULT;
		if (write && (slot->flags & KVM_MEM_READONLY))
			return -ENOENT;
		return i;
	}
	return -ENOENT;
}

void sh_mark_dirty(const struct sh_vm *vm, unsigned int slot, __u64 off)
{
	__u64 page = off / PAGE_SIZE;

	if (vm->dirty[slot])
		vm->dirty[slot][page / 64] |= 1ULL << (page % 64);
}

static int sh_ram(const struct sh_vm *vm, struct sh_cpu *cpu, __u64 addr,
		  void *buf, unsigned int size, bool write)
{
	int i = sh_slot(vm, addr, size, write);
	void __user *hva;
	__u64 off;

	if (i < 0)
		return i;
	off = addr - vm->slots[i].guest_phys_addr;
	hva = (void __user *)(unsigned long)(vm->slots[i].userspace_addr + off);
	if (write) {
		size_t left;
#ifdef SH_EL1
		/* Covers both halves of a split store, and DC ZVA, which can
		 * arrive without taking an ordinary shadow write fault. */
		int ret = sh_shadow_prepare_write(vm, cpu, i, addr);

		if (ret)
			return ret;
#endif
		left = copy_to_user(hva, buf, size);

		/* Even a partial copy may have modified this RAM page. */
		if (left < size)
			sh_mark_dirty(vm, i, off);
		return left ? -EFAULT : 0;
	}
	return copy_from_user(buf, hva, size) ? -EFAULT : 0;
}

/* AArch64 stage 1, 4 KiB granule, up to four levels starting at L0. These
 * constants are guest architectural fields, independent of host PAGE_SIZE.
 */
/* No SVE or SME in this CPU model, hence no non-faulting accesses
 * affected by NFD. TBID restricts top-byte ignore to data accesses. */
#define SH_TCR_AS        (1ULL << 36)
#define SH_TCR_TBI(n)    (1ULL << (37 + (n)))
#define SH_TCR_TBID(n)   (1ULL << (51 + (n)))
#define SH_TCR_NFD(n)    (1ULL << (53 + (n)))
/* TCMA controls tag checks only. Linux may set it even on a CPU
 * without MTE. It never authorizes a tagged address on its own. */
#define SH_TCR_TCMA(n)   (1ULL << (57 + (n)))
#define SH_TCR_HIGH_OK   (SH_TCR_AS | SH_TCR_TBI(0) | SH_TCR_TBI(1) | SH_TCR_TBID(0) | \
			  SH_TCR_TBID(1) | SH_TCR_NFD(0) | SH_TCR_NFD(1) | \
			  SH_TCR_TCMA(0) | SH_TCR_TCMA(1))
#define SH_DESC_BASE     0x0000fffffffff000ULL
#define SH_DESC_USER     (1ULL << 6)
#define SH_DESC_RO       (1ULL << 7)
#define SH_DESC_AF       (1ULL << 10)
#define SH_DESC_PXN      (1ULL << 53)
#define SH_DESC_UXN      (1ULL << 54)
#define SH_TABLE_PXN     (1ULL << 59)
#define SH_TABLE_UXN     (1ULL << 60)
#define SH_TABLE_NO_USER (1ULL << 61)
#define SH_TABLE_RO      (1ULL << 62)
#define SH_SCTLR_M       1ULL
#define SH_SCTLR_C       (1ULL << 2)
#define SH_SCTLR_WXN     (1ULL << 19)
#define SH_FSC_SIZE      0x00U
#define SH_FSC_TRANSLATE 0x04U
#define SH_FSC_ACCESS    0x08U
#define SH_FSC_PERM      0x0cU
#define SH_FSC_EXTERNAL  0x10U
#define SH_FSC_WALK      0x14U

static bool sh_access_allowed(const struct sh_cpu *cpu, enum sh_access access,
			      __u64 desc, __u64 tables, bool unprivileged)
{
	bool el0 = unprivileged || (cpu->core.regs.pstate & PSR_MODE_MASK) == PSR_MODE_EL0t;
	bool user = (desc & SH_DESC_USER) && !(tables & SH_TABLE_NO_USER);
	bool ro = (desc & SH_DESC_RO) || (tables & SH_TABLE_RO);

	if (access == SH_FETCH) {
		/* Arm ARM D8.4.1.2: AP restricts data access. WXN uses
		 * write permission at the level performing the fetch. */
		if (!ro && (!el0 || user) && (cpu->sys.sctlr & SH_SCTLR_WXN))
			return false;
		if (el0)
			return !(desc & SH_DESC_UXN) && !(tables & SH_TABLE_UXN);
		/* EL1 cannot execute a mapping writable by EL0. */
		return !(user && !ro) && !(desc & SH_DESC_PXN) && !(tables & SH_TABLE_PXN);
	}
	return (!el0 || user) && (access != SH_STORE || !ro);
}

/* A small, disposable software TLB cuts repeated four-level walks during
 * firmware decompression. Tags include privilege and access type. Flush on
 * any guest store that might touch a walked page (hash collisions only
 * cause extra flushes). Re-entry discards all entries, so changes to slots
 * or page tables by the VMM never require a separate shootdown ioctl.
 */
static __u64 sh_table_bit(__u64 ipa)
{
	return 1ULL << ((ipa >> 12) & 63);
}

static void sh_check_table_write(struct sh_cpu *cpu, __u64 ipa)
{
	if (cpu->tlb.tables & sh_table_bit(ipa))
		sh_flush_tlb(cpu);
}

/* A 64-bit PAR for this single security state, non-RME CPU. Use the
 * same bit 11 and zero NS convention as KVM's software stage-1 walk.
 * Failed translations report stage 1, never stage 2 or a stage-2 PTW. */
#define SH_PAR_RES1 (1ULL << 11)
#define SH_PAR_F    1ULL
#define SH_PAR_OSH  2U

static __u64 sh_par_success(const struct sh_cpu *cpu, __u64 ipa, __u64 desc)
{
	unsigned int index = (desc >> 2) & 7;
	__u64 attr = (cpu->sys.mair >> (8 * index)) & 0xff;
	unsigned int share = (desc >> 8) & 3;

	if (!(cpu->sys.sctlr & SH_SCTLR_M))
		attr = 0; /* Device-nGnRnE */
	else if (!(cpu->sys.sctlr & SH_SCTLR_C) && (attr & 0xf0))
		attr = 0x44; /* Normal, Inner/Outer Non-cacheable */
	if (!(attr & 0xf0) || attr == 0x44)
		share = SH_PAR_OSH;
	else if (share == 1)
		share = 0; /* reserved, choose Non-shareable */
	return (attr << 56) | (ipa & SH_DESC_BASE) | SH_PAR_RES1 | (share << 7);
}

static __u64 sh_par_failure(unsigned int fsc)
{
	return SH_PAR_RES1 | (fsc << 1) | SH_PAR_F;
}

/* A non-NULL par requests an AT lookup. Never use a cached page without
 * its attributes, update the TLB, or inject an exception for this query. */
static int sh_walk_tables(const struct sh_vm *vm, struct sh_cpu *cpu, enum sh_access access,
			  __u64 va, __u64 *ipa, bool unprivileged, __u64 *par,
			  unsigned int *attr_index)
{
	bool upper = (va >> 55) & 1;
	__u64 tcr = cpu->sys.tcr, ttbr = upper ? cpu->sys.ttbr1 : cpu->sys.ttbr0;
	__u64 table, address = va;
	unsigned int field = upper ? 16 : 0;
	unsigned int ips = (tcr >> 32) & 7, tsz = (tcr >> field) & 63;
	unsigned int level, first_level, root_bits, fsc = SH_FSC_SIZE;
	__u64 tables = 0, limit;
#ifdef SH_EL1
	__u64 l3_parent = ~0ULL; /* a root or non-L3 table is never a retirement candidate */
#endif
	struct sh_translation *entry = sh_walk_entry(cpu, access, va);
	__u64 tag = (va & ~0xfffULL) | ((cpu->core.regs.pstate & PSR_MODE_MASK) << 1) | 1;

	/* LDTR/STTR use EL0 permissions but an abort must still save the
	 * actual EL1 state. Never reuse a privileged translation for them. */
	if (unprivileged)
		tag |= 1ULL << 8;
	if (!par && entry->tag == tag) {
		*ipa = (entry->page_attr & ~0xfffULL) | (va & 0xfff);
		if (attr_index)
			*attr_index = entry->page_attr & 7;
		return 0;
	}

	/* AT reports an invalid input size in PAR instead of taking a
	 * guest exception. Keep the unsupported-config result for accesses. */
	if (par && (tsz < 16 || tsz > 39)) {
		fsc = SH_FSC_TRANSLATE;
		goto fault;
	}

	/* Treat ASIDs as tags, never as guest-physical address bits. T0SZ
	 * and T1SZ have independent start levels. Linux enables TBI0 and
	 * AS with its kernel mapping even when no tagged pointer is in use. */
	if (tsz < 16 || tsz > 39 || ((tcr >> (field + 14)) & 3) != (upper ? 2 : 0) ||
	    ((tcr >> (field + 12)) & 3) == 1 || (!upper && (tcr & (1ULL << 6))) ||
	    ((tcr & ~SH_TCR_HIGH_OK) >> 35) || ips > 2 ||
	    (cpu->core.regs.pstate & (3ULL << 22)))
		return -EOPNOTSUPP;
	if ((tcr & SH_TCR_TBI(upper)) && (access != SH_FETCH || !(tcr & SH_TCR_TBID(upper))))
		address = (va & ((1ULL << 56) - 1)) | (upper ? 0xffULL << 56 : 0);
	/* D8.2.4, D8.15.4: range and EPD faults are level-zero
	 * translation faults, before checking the root output address. */
	if (((upper ? ~address : address) >> (64 - tsz)) || (tcr & (1ULL << (field + 7)))) {
		fsc = SH_FSC_TRANSLATE;
		goto fault;
	}
	first_level = (tsz - 16) / 9;
	/* Unlike subsequent tables, the initial table only needs its own
	 * size alignment. Decode BADDR[47:1] without consuming ASID or CnP. */
	root_bits = 64 - tsz - (12 + (3 - first_level) * 9) + 3;
	table = (ttbr & ((1ULL << 48) - 1)) & ~((1ULL << root_bits) - 1);
	limit = 1ULL << (32 + ips * 4);
	if (limit > vm->ipa_limit)
		limit = vm->ipa_limit;
	if (table >= limit)
		goto fault;
	/* Upper canonical sign bits are not part of a partial root index. */
	address &= (1ULL << (64 - tsz)) - 1;
	for (level = first_level; level <= 3; level++) {
		unsigned int shift = 12 + (3 - level) * 9;
		__u64 mask = (1ULL << shift) - 1;
		__u64 addr = table + ((address >> shift) & 511) * 8;
		__u64 desc, base;
#ifdef SH_EL1
		int slot = sh_slot(vm, addr, sizeof(desc), false);
		int ret = slot < 0 ? slot : sh_shadow_read_desc(vm, slot, addr, &desc, l3_parent);
#else
		int ret = sh_ram(vm, cpu, addr, &desc, sizeof(desc), false);
#endif

		/* A missing table is never a VMM device transaction. A failed
		 * host copy, in contrast, must leave architectural state intact.
		 */
		if (ret == -ENOENT) {
			fsc = SH_FSC_WALK + level;
			goto fault;
		}
		if (ret)
			return ret;
		if (!par)
			cpu->tlb.tables |= sh_table_bit(table);
		fsc = SH_FSC_TRANSLATE + level;
		if (!(desc & 1) || ((!level || level == 3) && !(desc & 2)))
			goto fault;
		base = desc & SH_DESC_BASE;
		if (base >= limit) {
			fsc = SH_FSC_SIZE + level;
			goto fault;
		}
		if (level < 3 && (desc & 2)) {
			tables |= desc;
#ifdef SH_EL1
			if (level == 2)
				l3_parent = addr;
#endif
			table = base;
			continue;
		}
		/* L1/L2 blocks and L3 pages. Never round a bad block down. */
		if (base & mask)
			goto fault;
		if (!(desc & SH_DESC_AF)) {
			fsc = SH_FSC_ACCESS + level;
			goto fault;
		}
		if (!sh_access_allowed(cpu, access, desc, tables, unprivileged)) {
			fsc = SH_FSC_PERM + level;
			goto fault;
		}
		*ipa = base | (va & mask);
		if (par) {
			*par = sh_par_success(cpu, *ipa, desc);
		} else {
			unsigned int index = (desc >> 2) & 7;

			entry->tag = tag;
			entry->page_attr = (*ipa & ~0xfffULL) | index | (level << SH_WALK_LEVEL_SHIFT);
			if (attr_index)
				*attr_index = index;
		}
		return 0;
	}
fault:
	if (par) {
		*par = sh_par_failure(fsc);
		return 0;
	}
	if (access != SH_FETCH || !cpu->vector_pending)
		cpu->stats.stage1_faults++;
	return sh_memory_abort(cpu, access, va, cpu->core.regs.pc, fsc);
}

/* AT S1E{0,1}{R,W}. Only the descriptors are read, even for a write
 * permission check or a translation to MMIO. Host failures leave PAR as-is. */
int sh_at_s1(const struct sh_vm *vm, struct sh_cpu *cpu, __u32 insn)
{
	__u64 va = sh_read_x(cpu, insn & 31), ipa, par;
	enum sh_access access = (insn & 32) ? SH_STORE : SH_LOAD;
	int ret;

	if ((cpu->core.regs.pstate & PSR_MODE_MASK) == PSR_MODE_EL0t)
		return sh_undefined(cpu);
	if (!(cpu->sys.sctlr & SH_SCTLR_M)) {
		if (cpu->sys.tcr & SH_TCR_TBI((va >> 55) & 1))
			va &= (1ULL << 56) - 1;
		par = va < vm->ipa_limit ? sh_par_success(cpu, va, 0) :
			sh_par_failure(SH_FSC_SIZE);
	} else {
		if (cpu->sys.sctlr & SH_SCTLR_ENDIAN)
			return -EOPNOTSUPP;
		ret = sh_walk_tables(vm, cpu, access, va, &ipa, insn & 64, &par, NULL);
		if (ret)
			return ret;
	}
	cpu->sys.par = par;
	return SH_ADVANCE;
}

static bool sh_is_device(const struct sh_cpu *cpu, unsigned int attr_index)
{
	return !((cpu->sys.mair >> (8 * attr_index)) & 0xf0);
}

/* One address/permission check shared by slow accesses and shadow faults.
 * device describes an explicit stage-1 Device mapping, not an absent slot. */
int sh_resolve_device(const struct sh_vm *vm, struct sh_cpu *cpu, enum sh_access access,
		      __u64 va, __u64 *ipa, bool *device)
{
	unsigned int attr_index;
	int ret;

	if (device)
		*device = false;
	if (cpu->sys.sctlr & SH_SCTLR_ENDIAN)
		return -EOPNOTSUPP;
	if (!(cpu->sys.sctlr & SH_SCTLR_M)) {
		*ipa = va;
		return 0;
	}
	ret = sh_walk_tables(vm, cpu, access, va, ipa, false, NULL, device ? &attr_index : NULL);
	if (!ret && device)
		*device = sh_is_device(cpu, attr_index);
	return ret;
}

int sh_resolve(const struct sh_vm *vm, struct sh_cpu *cpu, enum sh_access access,
	       __u64 va, __u64 *ipa)
{
	return sh_resolve_device(vm, cpu, access, va, ipa, NULL);
}

static void sh_device_barrier(void)
{
#ifdef __KERNEL__
	mb();
#else
	__atomic_thread_fence(__ATOMIC_SEQ_CST);
#endif
}

static int sh_access_mode(const struct sh_vm *vm, struct sh_cpu *cpu, enum sh_access access,
			  __u64 va, __u64 *ipa, void *buf, unsigned int size, bool unprivileged,
			  unsigned int element)
{
	unsigned int first = 4096 - (va & 0xfff), attr_index;
	bool device = false, unaligned = element && (va & (element - 1));
	int ret;

	/* LD1/ST1 with three registers transfers 24 or 48 bytes. */
	if (!size || size > 64 || ((size & (size - 1)) && size != 24 && size != 48) ||
	    (cpu->sys.sctlr & SH_SCTLR_ENDIAN))
		return -EOPNOTSUPP;
	if (cpu->sys.sctlr & SH_SCTLR_M) {
		ret = sh_walk_tables(vm, cpu, access, va, ipa, unprivileged, NULL,
				     element ? &attr_index : NULL);
		if (ret)
			return ret;
		device = element && sh_is_device(cpu, attr_index);
		/* Unlike SCTLR.A, the Device check needs a successful guest
		 * translation. Do not manufacture MMIO for this alignment fault. */
		if (device && unaligned)
			return sh_memory_abort(cpu, access, va, cpu->core.regs.pc, SH_FSC_ALIGNMENT);
	} else {
		*ipa = va;
	}
	if (access == SH_STORE) {
		cpu->exclusive.valid = false;
		sh_check_table_write(cpu, *ipa);
	}
	if (size > first) {
		__u64 second;
		bool write = access == SH_STORE;

		/* An MMU-off access uses Device memory semantics. Never split an
		 * access into multiple MMIO exits. Translate and check both RAM
		 * ranges before committing anything to the first page.
		 */
		if (!(cpu->sys.sctlr & SH_SCTLR_M) || access == SH_FETCH)
			return -EOPNOTSUPP;
		ret = sh_walk_tables(vm, cpu, access, va + first, &second, unprivileged, NULL,
				     element ? &attr_index : NULL);
		if (ret)
			return ret;
		if (element && (device || sh_is_device(cpu, attr_index)))
			return -EOPNOTSUPP; /* Do not split a Device or mixed-type access. */
		ret = sh_slot(vm, *ipa, first, write);
		if (ret >= 0)
			ret = sh_slot(vm, second, size - first, write);
		if (ret < 0)
			return ret == -ENOENT ? -EOPNOTSUPP : ret;
		if (write) {
			sh_check_table_write(cpu, *ipa);
			sh_check_table_write(cpu, second);
		}
		ret = sh_ram(vm, cpu, *ipa, buf, first, write);
		if (ret)
			return ret;
		return sh_ram(vm, cpu, second, (__u8 *)buf + first, size - first, write);
	}
	/* Backed Device aliases use the existing Normal host mapping, never
	 * a conflicting hardware Device alias of the same physical page. */
	if (device)
		sh_device_barrier();
	ret = sh_ram(vm, cpu, *ipa, buf, size, access == SH_STORE);
	if (device)
		sh_device_barrier();
	if (ret == -ENOENT && access == SH_FETCH) {
		if (!(cpu->sys.sctlr & SH_SCTLR_M))
			return -ENOEXEC;
		return sh_memory_abort(cpu, access, va, cpu->core.regs.pc, SH_FSC_EXTERNAL);
	}
	return ret;
}

int sh_access_guest(const struct sh_vm *vm, struct sh_cpu *cpu, enum sh_access access,
		    __u64 va, __u64 *ipa, void *buf, unsigned int size)
{
	return sh_access_mode(vm, cpu, access, va, ipa, buf, size, false, 0);
}

int sh_access_data(const struct sh_vm *vm, struct sh_cpu *cpu, enum sh_access access,
		   __u64 va, __u64 *ipa, void *buf, unsigned int size, unsigned int element,
		   bool unprivileged)
{
	return sh_access_mode(vm, cpu, access, va, ipa, buf, size, unprivileged, element);
}

#ifndef SH_EL1
/* A local, word-sized reservation for the single vCPU. A competing change
 * to guest RAM must not be overwritten by a stale read/modify/write. Linux
 * provides a fault-aware user-word compare/exchange on arm64.
 */
static int sh_store_exclusive(const struct sh_vm *vm, struct sh_cpu *cpu,
			      __u64 va, __u32 value, unsigned int rs)
{
	__u64 ipa = va, off;
	__u32 __user *word;
	__u32 observed = cpu->exclusive.value;
	bool failed = true;
	int i, ret;

	ret = sh_resolve(vm, cpu, SH_STORE, va, &ipa);
	if (ret)
		return ret;
	i = sh_slot(vm, ipa, sizeof(value), true);
	if (i < 0)
		return i == -ENOENT ? -EOPNOTSUPP : i;
	if (cpu->exclusive.valid && cpu->exclusive.ipa == ipa &&
	    cpu->exclusive.generation == vm->stats.memslot_updates) {
		off = ipa - vm->slots[i].guest_phys_addr;
		word = (__u32 __user *)(unsigned long)(vm->slots[i].userspace_addr + off);
#ifdef __KERNEL__
		ret = futex_atomic_cmpxchg_inatomic(&observed, word, cpu->exclusive.value, value);
		if (ret && ret != -EAGAIN)
			return ret;
		failed = ret || observed != cpu->exclusive.value;
#else
		if (copy_from_user(&observed, word, sizeof(observed)))
			return -EFAULT;
		observed = cpu->exclusive.value;
		failed = !__atomic_compare_exchange_n(word, &observed, value, false,
						      __ATOMIC_SEQ_CST, __ATOMIC_RELAXED);
#endif
		if (!failed) {
			sh_mark_dirty(vm, i, off);
			sh_check_table_write(cpu, ipa);
		}
	}
	cpu->exclusive.valid = false;
	sh_write_x(cpu, rs, failed);
	return SH_ADVANCE;
}

int sh_exclusive(const struct sh_vm *vm, struct sh_cpu *cpu, __u32 insn)
{
	unsigned int rn = (insn >> 5) & 31, rt = insn & 31, rs = (insn >> 16) & 31;
	bool load = insn & (1U << 22), exclusive = !(insn & (1U << 23));
	__u64 va = *sh_gpr_or_sp(cpu, rn), ipa;
	__u32 value = sh_read_x(cpu, rt);
	int ret;

	if (va & 3)
		return -EOPNOTSUPP;
	if (exclusive && !load) {
		if (rs == rt || (rn != 31 && rs == rn))
			return -EOPNOTSUPP;
		return sh_store_exclusive(vm, cpu, va, value, rs);
	}
	if (!load)
		__atomic_thread_fence(__ATOMIC_RELEASE);
	ret = sh_access_guest(vm, cpu, load ? SH_LOAD : SH_STORE, va, &ipa, &value, sizeof(value));
	if (ret)
		return ret == -ENOENT ? -EOPNOTSUPP : ret;
	if (load) {
		if (insn & (1U << 15))
			__atomic_thread_fence(__ATOMIC_ACQUIRE);
		sh_write_x(cpu, rt, value);
		if (exclusive) {
			cpu->exclusive.ipa = ipa;
			cpu->exclusive.value = value;
			cpu->exclusive.generation = vm->stats.memslot_updates;
			cpu->exclusive.valid = true;
		}
	}
	return SH_ADVANCE;
}
#endif
