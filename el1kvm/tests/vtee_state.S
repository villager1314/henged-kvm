/* SPDX-License-Identifier: GPL-2.0-only */
/* Guest data only. EL1h, IRQ masked, timer initially disabled. */
#ifdef VTEE_BOOT
/* Standalone QEMU virt image. Keep the vector and user instruction bytes
 * identical to the direct KVM probe, using ordinary RAM for the result. */
.text
	msr daifset, #15
	adr x0, .Lvectors
	msr vbar_el1, x0
	msr cntv_ctl_el0, xzr
	msr cntkctl_el1, xzr
	mov x4, xzr
	mov x5, #256
	adr x6, .Lread
	mov x7, #32
	mov x8, #0x5151
	mov x9, #0x56780000
	movk x9, #0x1234, lsl #32
	mov x10, #0x40300000
	add x11, x10, #4096
	mov x12, #64
	msr elr_el1, x6
	msr spsr_el1, xzr
	isb
	eret
.balign 2048
.Lvectors:
#else
.section .rodata.vtee_state,"a",%progbits
.balign 4
#endif
.global state_start, state_read, state_high, state_low, state_end
state_start:
	mrs x3, tpidr_el1
	mrs x4, cntkctl_el1
	mrs x5, cntv_cval_el0
	msr tpidr_el1, x0
	msr cntkctl_el1, x1
	msr cntv_cval_el0, x2
	mrs x11, tpidr_el1
state_read:
	ldr x6, [x10]
	/* The VMM completes the read, stops the CPU and replaces all three values. */
	mrs x7, tpidr_el1
	mrs x8, cntkctl_el1
	mrs x9, cntv_cval_el0
	msr tpidr_el1, x6
	msr cntv_cval_el0, xzr
	msr cntv_ctl_el0, x12
state_high:
	msr cntv_ctl_el0, x13
state_low:
	str x6, [x10]
state_end:

/* With DAIF.I initially set, a high CPU line must not preempt the first
 * store. Once unmasked the next store distinguishes injection from fallthrough. */
.global irq_start, irq_unmask, irq_next, irq_vector, image_end
irq_start:
	mrs x0, daif
	str x0, [x10]
irq_unmask:
	msr daifclr, #2
irq_next:
	str x1, [x10]
	.org state_start + 0x280
irq_vector:
	str x2, [x10]

/* Same guest PC, dynamic access rule. Denied MRS must retry, while SVC
 * returns past itself. Only the guest handler changes permission and CVAL. */
.global user_read, sync_vector, sync_done
user_read:
.Lread:
	mrs x4, cntv_cval_el0
	svc #0x31
	str xzr, [x10]             // unexpected fallthrough
	.org state_start + 0x400
sync_vector:
	cbz x12, sync_fail         // no more room in the trace page
	sub x12, x12, #1
	mrs x0, esr_el1
	mrs x1, elr_el1
	mrs x2, spsr_el1
	mrs x3, cntkctl_el1
	stp x0, x1, [x11], #16
	stp x2, x3, [x11], #16
	str x4, [x11], #8
	cbnz x3, sync_revoke
	msr cntv_cval_el0, x9
	add x9, x9, #1
	msr cntkctl_el1, x5        // EL0VTEN
	eret                       // retry ELR, without advancing it
sync_revoke:
	msr cntkctl_el1, xzr
	mov x4, xzr
	msr elr_el1, x6            // replay the identical access, now denied again
	subs x7, x7, #1
	b.eq .Ldone
	eret
sync_fail:
	str xzr, [x10]
sync_done:
.Ldone:
	str x8, [x10]
#ifndef VTEE_BOOT
/* Independent direct-ioctl probe. Use a separate VBAR, no intervening
 * guest exception or WFE between the selected entry and the test pair. */
.global event_both, event_eret, event_sevl, event_wfe, event_trap, event_gate
.balign 4
event_gate:
	mrs x3, tpidr_el0          // internal gate return, not a guest ERET
	b event_wfe
event_both:
	sevl
event_eret:
	eret
event_sevl:
	sevl
event_wfe:
	wfe
	wfe
	str xzr, [x10]              // neither WFE trapped
	.org state_start + 0xc00     // VBAR = BASE + 0x800; synchronous from EL0
event_trap:
	str xzr, [x10]
#endif
image_end:
#ifdef VTEE_BOOT
	str x12, [x10, #8]
	dsb sy
	mov x0, #0x84000000
	add x0, x0, #8
	hvc #0
	b .
#endif
.section .note.GNU-stack,"",%progbits
