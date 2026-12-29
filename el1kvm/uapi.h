/* SPDX-License-Identifier: GPL-2.0 */
#ifndef SH_KVM_UAPI_H
#define SH_KVM_UAPI_H

/* Reject stale KCFLAGS as well as the retired Kbuild options. */
#if defined(SH_GHOST_LEAF) || defined(SH_GHOST_AUDIT)
#error "Ghost page-table experiments are archived; see el1kvm/Makefile"
#endif

#ifdef __KERNEL__
#include <linux/types.h>
#include <uapi/linux/kvm.h>
#include <uapi/linux/psci.h>
/* Linux v6.1 include/uapi/linux/kvm.h: this module serves the stats
 * ioctl itself, even when built against Android 12's older headers. */
#ifndef KVM_GET_STATS_FD
#define KVM_GET_STATS_FD _IO(KVMIO, 0xce)
#define KVM_CAP_BINARY_STATS_FD 203
#define KVM_STATS_TYPE_CUMULATIVE 0
#define KVM_STATS_TYPE_INSTANT 1
#define KVM_STATS_UNIT_NONE 0
#define KVM_STATS_BASE_POW10 0
struct kvm_stats_header {
	__u32 flags, name_size, num_desc, id_offset, desc_offset, data_offset;
};
struct kvm_stats_desc {
	__u32 flags;
	__s16 exponent;
	__u16 size;
	__u32 offset, bucket_size;
	char name[];
};
_Static_assert(sizeof(struct kvm_stats_header) == 24, "stats header ABI");
_Static_assert(sizeof(struct kvm_stats_desc) == 16, "stats descriptor ABI");
#endif
#else
#include <stdbool.h>
#include <stddef.h>
#include <linux/kvm.h>
#include <linux/psci.h>
#endif

#define SH_MAX_VCPUS 8
#define SH_MPIDR ARM64_SYS_REG(3, 0, 0, 0, 5)
#define SH_MPIDR_BASE 0x80000000ULL /* Aff0 is the vCPU ID */
#define SH_MEMSLOTS 8
#define SH_DIRTY_CAPS (KVM_DIRTY_LOG_MANUAL_PROTECT_ENABLE | KVM_DIRTY_LOG_INITIALLY_SET)
#define SH_IPA_BITS 40
#define SH_IOEVENTS 32
#define SH_CNTFRQ 24000000U
#define SH_COUNTER_WINDOW 512U /* exclusive guest delta, 9 bits in the gate */
#define SH_COUNTER_GUARD 64U
#define SH_OSLSR_MODEL (1U << 3)
#define SH_OSLSR_LOCK (1U << 1)
#define SH_CCSIDR_L1 ((127U << 13) | (3U << 3) | 2) /* 128 sets, 4 ways, 64 bytes */
#define SH_CCSIDR_ID (KVM_REG_ARM64 | KVM_REG_SIZE_U32 | KVM_REG_ARM_DEMUX | KVM_REG_ARM_DEMUX_ID_CCSIDR)
#define SH_DCZID 4U /* DC ZVA permitted, 4 << 4 = 64 bytes */

struct sh_ioevent {
	struct eventfd_ctx *ctx;
	__u64 addr, value;
	__u32 length;
	bool match;
};

struct sh_vm_stats {
	__u64 memslot_updates, ioeventfd_updates, irq_line_changes;
#ifdef SH_EL1
	__u64 el1_pinned_pages, el1_ghost_pages, el1_pt_pages;
#ifdef SH_TIMING
	__u64 el1_drains, el1_drain_ns;
#endif
	__u64 el1_notifier_calls, el1_notifier_hits, el1_notifier_stale;
	__u64 el1_notifier_clear, el1_notifier_unmap, el1_notifier_protect;
	__u64 el1_pin_retries, el1_pin_stale;
#ifdef SH_GHOST_AUDIT
	__u64 el1_gpt_verified, el1_gpt_alias, el1_gpt_mismatch;
	__u64 el1_gpt_epochs, el1_gpt_stale;
#ifdef SH_GHOST_LEAF
	__u64 el1_gpt_published, el1_gpt_retries;
	__u64 el1_gpt_tables, el1_gpt_reprotected, el1_gpt_str, el1_gpt_native;
	__u64 el1_gpt_desc_reads, el1_gpt_table_aliases;
	__u64 el1_gpt_dormant, el1_gpt_rearmed, el1_gpt_dormant_writes;
	__u64 el1_gpt_swap, el1_gpt_cas, el1_gpt_failed, el1_gpt_zva;
	__u64 el1_gpt_stlr, el1_gpt_cas32, el1_gpt_sub32, el1_gpt_stlr_small;
#endif
#endif
#endif
};

struct sh_cpu_stats {
	__u64 run_calls;
#ifdef SH_EL1
	/* Hardware does not report a retired count on each exception. */
	__u64 el1_entries, el1_fetch_faults, el1_data_faults, el1_code_pages;
	__u64 el1_ram_maps, el1_sys_traps, el1_indirect, el1_interrupts;
	__u64 el1_mmu_enables, el1_mmu_fetches, el1_code_writes, el1_cache_hits;
	__u64 el1_timeslices, el1_code_reads, el1_mixed_reads, el1_fast_indirect;
	__u64 el1_host_invalidations, el1_zva_faults;
	__u64 el1_fast_ic, el1_ic_reloads, el1_fast_daif, el1_fast_mrs;
#ifdef SH_TIMING
	__u64 el1_window_ns, el1_switch_ns, el1_handler_ns, el1_wait_ns, el1_relock_ns;
	__u64 el1_contended_ns, el1_wake_ns, el1_wait_lock_ns, el1_resume_ns, el1_ic_all_ns;
	__u64 el1_view_clear_ns, el1_walk_ns, el1_bind_ns, el1_compare_ns;
	__u64 el1_relocks, el1_contended, el1_wait_wakes;
	__u64 el1_decode_hits, el1_decode_misses;
	__u64 el1_cntpct_reads, el1_cntvct_reads, el1_timer_reads, el1_local_timer;
	__u64 el1_virt_gicc, el1_virt_gicd, el1_virt_iar, el1_virt_eoir;
	__u64 el1_view_hits, el1_view_misses, el1_view_evictions, el1_view_clears;
	__u64 el1_view_unbinds, el1_view_resets, el1_tlbi_asid, el1_tlbi_vmalle1;
	__u64 el1_sctlr_writes, el1_tcr_writes, el1_fetch_upper, el1_fetch_el0;
	__u64 el1_map_upper, el1_map_el0, el1_ttbr0_writes, el1_ttbr1_writes;
#endif
	/* Disjoint breakdown of full system exits, including firmware boot. */
	__u64 el1_sys_tlbi, el1_sys_ic, el1_sys_dc, el1_sys_zva;
	__u64 el1_sys_daif, el1_sys_counter, el1_sys_timer, el1_sys_tls;
	__u64 el1_sys_eret, el1_sys_mrs, el1_sys_msr, el1_sys_other;
#else
	__u64 instructions;
#endif
	__u64 mmio_exit_user, mmio_exit_kernel;
	__u64 hvc_exit_stat, wfi_exit_stat, wfe_exit_stat, timer_notifications;
	__u64 irq_injections, fiq_injections, system_events, emulation_failures;
	__u64 stage1_faults, svc_exceptions;
#ifdef SH_EL1
	__u64 el1_fast_tlbi, el1_fast_counter, el1_parallel;
	__u64 el1_irq_kicks, el1_drain_kicks, el1_deadlines, el1_local_regs;
	__u64 el1_ic_all, el1_ic_checks, el1_local_loads;
#endif
};

#ifdef SH_EL1
struct sh_cpu;
struct sh_el1;
struct mutex;
struct sh_el1 *sh_el1_alloc(struct mutex *lock);
int sh_el1_add(struct sh_el1 *el1, struct sh_cpu *cpu);
void sh_el1_remove(struct sh_el1 *el1, unsigned int id);
void sh_el1_snapshot(struct sh_el1 *el1, struct sh_vm_stats *out);
void sh_el1_drain(struct sh_el1 *el1);
void sh_el1_reprotect(struct sh_el1 *el1, unsigned long first, __u64 bits);
void sh_el1_kick(struct sh_el1 *el1, unsigned int id);
void sh_el1_reset(struct sh_el1 *el1, unsigned int id);
void sh_el1_free(struct sh_el1 *el1);
void sh_el1_invalidate(struct sh_el1 *el1, bool release);
#endif

struct sh_clock {
	__u64 virt, phys;
	bool started;
};

struct sh_vm {
#ifdef SH_EL1
	struct sh_el1 *el1;
#endif
	struct kvm_userspace_memory_region slots[SH_MEMSLOTS];
	__u64 *dirty[SH_MEMSLOTS];
	__u32 dirty_mode;
	struct sh_ioevent events[SH_IOEVENTS];
	__u64 ipa_limit;
	struct sh_vm_stats stats;
	struct sh_cpu *cpus[SH_MAX_VCPUS]; /* owned until VM teardown */
	struct sh_clock clock;
	__u32 tgid, nr_vcpus;
	bool nisv_to_user;
};

struct sh_timer {
	__u64 cval;
	__u32 ctl;
};

/* Cached IPA page and its three-bit AttrIndx, never an address in the VMM. */
struct sh_translation {
	__u64 tag, page_attr;
};

/* One pair of comparators of each kind, entirely virtual. */
#define SH_DEBUG_FIRST ARM64_SYS_REG(2, 0, 0, 0, 4)
#define SH_DEBUG_REGS 4

static inline bool sh_debug_control(__u64 id)
{
	return id == SH_DEBUG_FIRST + 1 || id == SH_DEBUG_FIRST + 3;
}

/* State belongs to this vCPU. Never alias the native experiment's ledger. */
struct sh_cpu {
	struct kvm_regs core;
	struct {
		__u64 sctlr, cpacr, ttbr0, ttbr1, tcr, mair, vbar;
		__u64 tpidr_el0, tpidrro_el0, tpidr_el1, contextidr;
		__u64 esr, far, csselr, par, afsr0, afsr1, amair;
		__u64 cntkctl;
		__u64 mdscr, mdccint, oslsr, actlr;
		__u64 debug[SH_DEBUG_REGS]; /* BVR0, BCR0, WVR0, WCR0 */
	} sys;
	struct {
		struct sh_translation entries[3][8]; /* fetch, load and store */
		__u64 tables;
	} tlb;
	struct sh_timer vtimer, ptimer;
	struct {
		__u64 next_pc, va;
		__u8 size, rt, sign;
		bool read, nisv;
	} pending;
	struct {
		__u64 ipa, generation;
		__u32 value;
		bool valid;
	} exclusive;
	bool stopped, waiting, serror_pending, vector_pending;
	bool event_pending; /* SEV/SEVL and CNTVCT event latch, protected by the VM mutex */
	__u64 event_sample; /* last sampled host tick for CNTKCTL event generation */
	bool timer_changed; /* reconsider the pinned deadline after a guest timer write */

	/* Everything from here survives INIT and PSCI CPU_ON. */
	struct sh_cpu_stats stats;
	struct sh_clock *clock;
	__u64 reported_irqs, reset_seq;
	__u32 id, irq_lines, features;
	__u32 entry_irqs; /* single snapshot used by exception selection and entry */
	bool initialized;
};

/* Header, fixed-size descriptors and a snapshot of the live counters. */
#define SH_STATS_NAME_SIZE 32
#define SH_STATS_STRIDE (sizeof(struct kvm_stats_desc) + SH_STATS_NAME_SIZE)
struct sh_stats_image {
	struct kvm_stats_header header;
	char id[SH_STATS_NAME_SIZE];
	__u8 body[sizeof(struct sh_cpu_stats) / sizeof(__u64) * (SH_STATS_STRIDE + sizeof(__u64))];
};

size_t sh_stats_size(bool vcpu);
void sh_build_stats(struct sh_stats_image *out, const struct sh_vm *vm, const struct sh_cpu *cpu);

static inline __u64 sh_psci_version(const struct sh_cpu *cpu)
{
	return (cpu->features & (1U << KVM_ARM_VCPU_PSCI_0_2)) ?
		PSCI_VERSION(0, 2) : PSCI_VERSION(0, 1);
}

/* Offline userspace UAPI headers do not all export the PSTATE.IL bit. */
#define SH_PSTATE_IL (1U << 20)

static inline bool sh_valid_pstate(__u64 state)
{
	switch (state & (PSR_MODE32_BIT | PSR_MODE_MASK)) {
	case PSR_MODE_EL0t:
	case PSR_MODE_EL1t:
	case PSR_MODE_EL1h:
		return true;
	default:
		return false;
	}
}

/* MMFR0 declares no mixed-endian support. Both guest SCTLR writes and
 * ONE_REG writes must leave the fixed little-endian fields clear. */
#define SH_SCTLR_ENDIAN (3ULL << 24)
static inline __u64 sh_sctlr_value(__u64 value)
{
	return value & ~SH_SCTLR_ENDIAN;
}

/* The virtual CPU exposes the base Generic Timer, not ECV or NV. */
#define SH_CNTKCTL_MASK 0x3ffULL

#define SH_ALIGN_A    (1U << 1)
#define SH_ALIGN_SA   (1U << 3)
#define SH_ALIGN_SA0  (1U << 4)
#define SH_FSC_ALIGNMENT 0x21U

static inline unsigned int sh_guest_alignment(const struct sh_cpu *cpu)
{
	unsigned int align = cpu->sys.sctlr & (SH_ALIGN_A | SH_ALIGN_SA | SH_ALIGN_SA0);

	/* With stage 1 disabled the guest's data accesses use Device memory. */
	return align | ((cpu->sys.sctlr & 1) ? 0 : SH_ALIGN_A);
}

enum sh_access { SH_FETCH, SH_LOAD, SH_STORE };
enum sh_step_result { SH_EXIT, SH_ADVANCE, SH_BRANCH, SH_TRAP, SH_YIELD };

/* 0 for a RAM hit, SH_TRAP for a guest exception, -ENOENT for data MMIO.
 * On an MMIO miss only the translated IPA is exposed to the VMM.
 */
int sh_access_guest(const struct sh_vm *vm, struct sh_cpu *cpu, enum sh_access access,
		    __u64 va, __u64 *ipa, void *buf, unsigned int size);
int sh_undefined(struct sh_cpu *cpu);
int sh_illegal_state(struct sh_cpu *cpu);
int sh_pc_alignment(struct sh_cpu *cpu);
int sh_sp_alignment(struct sh_cpu *cpu);
int sh_breakpoint(struct sh_cpu *cpu, __u16 comment);
int sh_fp_trap(struct sh_cpu *cpu);
int sh_wfx_trap(struct sh_cpu *cpu, bool wfe);
int sh_sys64_trap(struct sh_cpu *cpu, __u32 insn);
void sh_take_svc(struct sh_cpu *cpu, __u16 imm);
int sh_memory_abort(struct sh_cpu *cpu, enum sh_access access, __u64 va,
		    __u64 pc, unsigned int fsc);
int sh_set_events(struct sh_cpu *cpu, const struct kvm_vcpu_events *events);
void sh_take_interrupt(const struct sh_vm *vm, struct sh_cpu *cpu);
void sh_timer_init(struct sh_cpu *cpu);
__u64 sh_timer_levels(const struct sh_cpu *cpu);
__u64 sh_timer_deadline_ns(const struct sh_cpu *cpu, __u64 ns, __u64 end);
__u64 sh_counter_limit(const struct sh_cpu *cpu, __u64 *base);
__u64 sh_idle_deadline_ns(const struct sh_cpu *cpu, const struct kvm_run *run);
void sh_timer_event_poll(struct sh_cpu *cpu);
void sh_timer_set_cntkctl(struct sh_cpu *cpu, __u64 value);
int sh_timer_reg(const struct sh_vm *vm, struct sh_cpu *cpu, __u64 id,
		 bool write, __u64 *value, bool guest);
bool sh_fixed_sysreg(const struct sh_cpu *cpu, __u64 id, __u64 *value);
long sh_device_query(unsigned int cmd, unsigned long arg, unsigned long page_size);
int sh_vm_init(struct sh_vm *vm, unsigned long type);
int sh_configure_dirty(struct sh_vm *vm, const struct kvm_userspace_memory_region *mem);
int sh_get_dirty(struct sh_vm *vm, const struct kvm_dirty_log *log);
int sh_clear_dirty(struct sh_vm *vm, const struct kvm_clear_dirty_log *log);
void sh_drop_dirty(struct sh_vm *vm);
int sh_ioeventfd(struct sh_vm *vm, const struct kvm_ioeventfd *args);
bool sh_notify(const struct sh_vm *vm, __u64 addr, unsigned int size, __u64 value);
void sh_clear_events(struct sh_vm *vm);
int sh_claim_vcpu(struct sh_vm *vm, unsigned long id, struct sh_cpu *cpu);
void sh_reset_cpu(struct sh_cpu *cpu);
int sh_irq_line(struct sh_vm *vm, const struct kvm_irq_level *line);
void sh_wake_cpu(const struct sh_vm *vm, unsigned int id);
long sh_vm_ioctl(struct sh_vm *vm, unsigned int cmd, unsigned long arg);
long sh_vcpu_ioctl(const struct sh_vm *vm, struct sh_cpu *cpu,
		   struct kvm_run *run, unsigned int cmd, unsigned long arg);
int sh_run(const struct sh_vm *vm, struct sh_cpu *cpu, struct kvm_run *run);

#endif
