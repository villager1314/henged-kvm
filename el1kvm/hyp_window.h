/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SH_HYP_WINDOW_H
#define SH_HYP_WINDOW_H

#include <linux/types.h>

struct kvm_regs;

/* Exchange with the native gate, not the Linux KVM hyp ABI. All roots,
 * fast-path inputs and executable copies must be prepared by trusted code.
 * The caller owns the physical CPU, the pinned view and FP/IRQ context
 * until the gate has detached the view. No UAPI object is consumed here. */
struct sh_exchange {
	u64 root, upper, sp, state, esr, far, fpen, fast, align;
#ifdef SH_TIMING
	u64 ticks;
#endif
};

/* Locally observed vector (SH_VECTOR_*), not a synthesized EL2 exit. */
int sh_el1_enter(struct kvm_regs *regs, struct sh_exchange *x);

/* Snapshot of a synchronous window exit after host state is restored.
 * FAR has the validity indicated by the syndrome. These are physical
 * window observations, not yet a guest S1 fault or a KVM S2 exit. */
struct sh_hyp_sync_exit {
	u64 pc, esr, far;
};

/* Produce the private executable copy. It must not be mapped until the
 * caller has authorized its backing and synchronized the I-cache. */
void sh_hyp_scan_words(u32 *dst, const u32 *src, unsigned int count,
		       bool lower, bool native_zva);

#endif
