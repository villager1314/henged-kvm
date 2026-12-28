/* SPDX-License-Identifier: GPL-2.0 */
/* Linked into the guest init as read-only data for the software vCPU. */
#if SH_NATIVE && defined(SH_DEVICE)
#include <asm/unistd.h>
.arch armv8-a+simd
.pushsection .text.sh_checked_run,"ax",%progbits
.balign 4
.global sh_checked_run
.type sh_checked_run, %function
/* x0: fd, x1: ioctl, x2: output mask. No library or compiler FP temporaries
 * between arming the host state and reading it back on syscall return. */
sh_checked_run:
	mov x16, x2
	mov x2, xzr
	mrs x9, tpidr_el0
	mrs x10, fpcr
	mrs x11, fpsr
	mov x12, #0x400000 /* FPCR rounding mode, bit 22 */
	msr fpcr, x12
	mov x13, #0x10     /* FPSR inexact flag */
	msr fpsr, x13
	movi v31.16b, #0x5a
	mov x8, #__NR_ioctl
	svc #0
	mrs x3, tpidr_el0
	cmp x3, x9
	cset w4, ne
	mrs x3, fpcr
	cmp x3, x12
	cset w5, ne
	orr w4, w4, w5, lsl #1
	mrs x3, fpsr
	cmp x3, x13
	cset w5, ne
	orr w4, w4, w5, lsl #2
	mov x14, #0x5a5a
	movk x14, #0x5a5a, lsl #16
	movk x14, #0x5a5a, lsl #32
	movk x14, #0x5a5a, lsl #48
	umov x3, v31.d[0]
	cmp x3, x14
	cset w5, ne
	orr w4, w4, w5, lsl #3
	umov x3, v31.d[1]
	cmp x3, x14
	cset w5, ne
	orr w4, w4, w5, lsl #4
	msr fpcr, x10
	msr fpsr, x11
	str w4, [x16]
	ret
.size sh_checked_run, . - sh_checked_run
.popsection
#endif
.section .rodata.payload,"a",%progbits
.balign 4
.global payload
.type payload, %object
payload:
	add w0, w0, #7
	str w0, [x1, #4]         /* KVM_IOEVENTFD, data match 12 */
	ldr w2, [x1, #8]         /* MMIO reply 0x1234 */
	add w2, w2, #1
	str w2, [x3, #4]         /* dirty RAM page 1 */
	str w2, [x1, #12]        /* MMIO write 0x1235 */
	wfi                      /* masked IRQ resumes the software vCPU */
	movz w0, #0x8400, lsl #16
	add w0, w0, #8
	hvc #0                   /* PSCI SYSTEM_OFF */
.size payload, . - payload
#if SH_NATIVE
.global dirty_loop
dirty_loop:
1:	str x3, [x0]
	str x3, [x1]             /* second GPA for the same host page */
	str x3, [x2]             /* different page, same slot as X0 */
	str x3, [x4]             /* MMIO, resume at the branch */
	b 1b

.global replacement
.type replacement, %object
replacement:
	movz w4, #0x5a7e         /* never written by the original page */
	movz w0, #0x8400, lsl #16
	add w0, w0, #8
	hvc #0
.size replacement, . - replacement

/* Driver and subroutine live on separate pages. Three GPAs name the
 * subroutine, including an alias which has never been fetched. */
.global ic_driver, ic_driver_end, ic_functions
ic_driver:
	mov x18, x1
	cmp x1, x0
	.rept 16
	ic ivau, x1
	ic ivau, x0
	ic ivau, x18
	ic ivau, x1
	.endr
	/* This IC page has VPN bit 1 set, overlapping SH_TLBI_VALID. */
	lsr x12, x1, #12
	tlbi vaae1, x12
	tlbi vaae1, x12
	ic ivau, x1
	ic ivau, x1
	b.ls 1f
	cmp x18, x1
	b.ne 1f
	dsb ish
	isb
	blr x2
	mov w6, w9
	blr x3
	add w6, w6, w9
	str w6, [x5]             /* VMM replaces the live instruction in place */
	dc cvau, x4
	dsb ish
	ic ivau, x4              /* invalidate via a third GPA */
	dsb ish
	isb
	blr x2
	mov w7, w9
	blr x3
	add w7, w7, w9
	str w7, [x5]             /* second in-place update */
	ic iallu
	dsb ish
	isb
	blr x2
	mov w8, w9
	blr x3
	add w8, w8, w9
	str w10, [x4]            /* guest store through the non-executable alias */
	dc cvau, x4
	dsb ish
	ic ivau, x4
	dsb ish
	isb
	blr x2
	mov w11, w9
	blr x3
	add w11, w11, w9
1:
	movz w0, #0x8400, lsl #16
	add w0, w0, #8
	hvc #0
ic_driver_end:
ic_functions:
	mov w9, #11
	ret
	mov w9, #22
	mov w9, #33
	mov w9, #44

.balign 64
.global high_driver, high_driver_end
high_driver:
	bti c
	msr tpidr_el1, x4
	blr x2
	mrs x7, tpidr_el1
	str x7, [x1]
	tlbi vaae1is, x3
	dsb ish
	isb
	ldr x8, [x1]
	movz w0, #0x8400, lsl #16
	add w0, w0, #8
	hvc #0
	.balign 64
	add x4, x4, #1
	msr tpidr_el1, x4
	mrs x0, sp_el0
	mov x9, x0
	msr sp_el0, x5
	mrs x18, sp_el0
	mrs xzr, tpidr_el1
	.rept 270
	mrs x10, tpidr_el1
	.endr
	ret
high_driver_end:

/* Two live data aliases surround the empty interval [2,4). X3 is a
 * writable alias of the guest L3 table. Break both mappings, invalidate
 * through each boundary and install a different backing page. */
.global tlbi_driver, tlbi_driver_end
tlbi_driver:
	ldr x8, [x2, #4096]
	str x8, [x2, #16384]
	/* Leave both live aliases behind in the first context. Switch
	 * TTBR0 while continuing to execute through TTBR1. The TLBI
	 * range seen from the second context must stop at both aliases. */
	msr ttbr0_el1, x6
	isb
	str xzr, [x3, #8]
	str xzr, [x3, #32]
	dsb ishst
	cmp x1, x1
	add x0, x1, #1
	add x30, x1, #2
	tlbi vae1is, x1           /* first empty page, with ASID */
	tlbi vale1, x0            /* last empty page */
	tlbi vale1is, x30         /* exclusive end must revoke the writable PTE */
	sub x18, x1, #1
	tlbi vae1is, x1
	tlbi vae1, x18            /* below the start, revoke a read-only PTE */
	dsb ish
	str x4, [x3, #8]
	str x4, [x3, #32]
	dsb ishst
	msr ttbr0_el1, xzr
	isb
	ldr x9, [x2, #16384]
	ldr x10, [x2, #4096]
	/* The refills ended the hint. A second invalidation must refault. */
	tlbi vae1, x18
	dsb ish
	isb
	ldr x11, [x2, #4096]
	ubfx x7, x1, #0, #44
	tlbi vaae1, x7
	tlbi vaale1is, x7
	tlbi vaale1, x7
	/* Firmware reads SCTLR inside its invalidation loop. Exercise both
	 * fast paths together, including the MRS counter limit. */
	.rept 270
	mrs x16, sctlr_el1
	tlbi vaae1is, x7
	.endr
	tlbi vaae1, xzr
	tlbi vaae1, xzr
	mov x12, #511
	tlbi vaae1, x12
	add x12, x12, #1
	tlbi vaae1, x12          /* next 2 MiB region */
	cset x13, eq
	mov x14, x0
	mov x15, x1
	tlbi vmalle1is           /* always requires the full path */
	dsb ish
	isb
	movz w0, #0x8400, lsl #16
	add w0, w0, #8
	hvc #0
tlbi_driver_end:

/* Distinct destinations for each operand. Check the saved link, NZCV,
 * and BLR X30 taking its target from the OLD value of the link. */
.global branch_driver, branch_driver_end
branch_driver:
.macro check_flags
	b.ne .Lbranch_fail
	b.mi .Lbranch_fail
	b.cc .Lbranch_fail
	b.vs .Lbranch_fail
.endm
.irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30
	mov x30, #37
	cmp xzr, xzr
	adr x\n, 1f
	br x\n
	b .Lbranch_fail
1:
	check_flags
.if \n == 30
	adr x0, 1b
	cmp x30, x0
.else
	cmp x30, #37
.endif
	b.ne .Lbranch_fail
	adr x\n, 2f
	ret x\n
	b .Lbranch_fail
2:
	check_flags
.if \n == 30
	adr x0, 2b
	cmp x30, x0
.else
	cmp x30, #37
.endif
	b.ne .Lbranch_fail
	adr x\n, 4f
	blr x\n
3:
	b .Lbranch_fail
4:
	check_flags
	adr x0, 3b
	cmp x30, x0
	b.ne .Lbranch_fail
.endr
	mov x5, #93
	b .Lbranch_stop
.Lbranch_fail:
	mov x5, #0
.Lbranch_stop:
	movz w0, #0x8400, lsl #16
	add w0, w0, #8
	hvc #0
branch_driver_end:

.global branch_zero, branch_zero_ops
branch_zero:
	adr x6, .
	mov x5, #17
	movz w0, #0x8400, lsl #16
	add w0, w0, #8
	hvc #0
branch_zero_ops:
	br xzr
	ret xzr
	blr xzr

#ifdef SH_DEVICE
/* One indirect branch per iteration. The direct BL+B pair is a control.
 * Use a common driver for both builds, independent of the vector layout. */
.global branch_loops, branch_loops_end, loop_direct, loop_ret
.global loop_br3, loop_br29, loop_blr3, loop_blr29
.balign 64
branch_loops:
loop_direct:
	bl 2f
1:
	subs x4, x4, #1
	b.ne loop_direct
	b .Lloop_done
2:
	b 1b
.balign 64
loop_ret:
	bl 2f
1:
	subs x4, x4, #1
	b.ne loop_ret
	b .Lloop_done
2:
	ret
.irp n, 3,29
.balign 64
loop_br\n:
	adr x\n, 2f
1:
	br x\n
	b .Lloop_done
2:
	subs x4, x4, #1
	b.ne 1b
	b .Lloop_done
.balign 64
loop_blr\n:
	adr x\n, 2f
1:
	blr x\n
	b .Lloop_done
2:
	subs x4, x4, #1
	b.ne 1b
	b .Lloop_done
.endr
/* Equal counts, fixed operands and identical loop tails. The harness
 * patches the MRS operand. IC and TLBI target a data page. */
.irp n, 0,1,18,30
.balign 64
.global loop_ic\n, loop_tlbi\n
loop_ic\n:
	ic ivau, x\n
	subs x4, x4, #1
	b.ne loop_ic\n
	b .Lloop_done
.balign 64
loop_tlbi\n:
	tlbi vaae1, x\n
	subs x4, x4, #1
	b.ne loop_tlbi\n
	b .Lloop_done
.endr
.balign 64
.global loop_cpacr
loop_cpacr:
	mrs x8, cpacr_el1
	subs x4, x4, #1
	b.ne loop_cpacr
	mov x9, x1  /* PSCI SYSTEM_OFF clears X1-X3. Preserve the X1 sample. */
.Lloop_done:
	movz w0, #0x8400, lsl #16
	add w0, w0, #8
	hvc #0
branch_loops_end:
#endif

/* Emulate an EL0 ID query in guest EL1. Give X9 a result distinct
 * from both its initial value and the vCPU's own ID register. */
.global el0_query, el0_query_end
el0_query:
	mrs x9, id_aa64pfr1_el1
	str w9, [x2]
	.org el0_query + 0x400
	mrs x10, esr_el1
	mrs x11, elr_el1
	mrs x12, spsr_el1
	mov x13, x9
	mov x9, #0x93
	add x14, x11, #4
	msr elr_el1, x14
	eret
el0_query_end:

.global absent_sysreg, absent_sysreg_end
absent_sysreg:
	mrs x9, id_aa64mmfr0_el1
	mrs x9, s3_0_c15_c15_7
	msr s3_0_c15_c15_7, x9
	str w9, [x2]
	.org absent_sysreg + 0x200
	mrs x10, esr_el1
	mrs x11, elr_el1
	mrs x12, spsr_el1
	add x13, x13, #1
	add x14, x11, #4
	msr elr_el1, x14
	eret
absent_sysreg_end:

.global el0_ld1, el0_ld1_end
el0_ld1:
	.arch_extension simd
	ld1 {v18.2d-v21.2d}, [x10]       /* Ubuntu userland, 0x4c402d52 */
	st1 {v18.2d-v21.2d}, [x11], #64
	ld1 {v31.8b, v0.8b, v1.8b}, [x10], x12
	st1 {v31.16b, v0.16b, v1.16b}, [x11], #48
	ld1 {v2.16b-v3.16b}, [x10], #32
	st1 {v2.16b-v3.16b}, [x11], x12
	ld1 {v4.1d}, [x10]
	st1 {v4.16b}, [x11]
	str x10, [x2]
el0_ld1_end:
	.arch_extension nosimd

.global el0_zero, el0_zero_end
el0_zero:
	cmp xzr, xzr
	mrs x0, tpidr_el0
	msr tpidr_el0, x8
	mrs x7, tpidr_el0
	paciasp
	mrs x5, dczid_el0
	mrs xzr, dczid_el0
	autiasp
	cset x6, eq
	tbnz x5, #4, 1f
	dc zva, x4
1:
	str w5, [x2]
el0_zero_end:

.global restricted_ops
restricted_ops:
	mrs x4, sp_el0
	mrs x4, tpidr_el1
	mrs x4, daif
	mrs x4, sctlr_el1
	dc zva, x4                /* SCTLR.DZE is clear on reset */
	tlbi vaae1, x4
	mrs x4, cntvct_el0

/* A single read must leave the MRS path available. Then exercise the
 * special output registers and the 32-read limit. X3 carries the last
 * value across iterations, including any host timeslice boundary. */
.global counter_driver, counter_driver_end
counter_driver:
	mrs x5, cntvct_el0
	mrs x9, sctlr_el1
	mrs x3, cntvct_el0
	mov x6, x3
1:
	cmp xzr, xzr
	mrs x0, cntvct_el0
	mrs x1, cntvct_el0
	mrs x30, cntvct_el0
	mrs xzr, cntvct_el0
	b.ne 2f
	cmp x0, x3
	b.lo 2f
	cmp x1, x0
	b.lo 2f
	cmp x30, x1
	b.lo 2f
	mov x3, x30
	subs x4, x4, #1
	b.ne 1b
	mrs x7, sctlr_el1
	mrs x8, cntpct_el0
2:
	movz w0, #0x8400, lsl #16
	add w0, w0, #8
	hvc #0
counter_driver_end:

/* The permission check must apply independently of the fetched page. */
.arch armv8-a+simd
.global policy_fp, policy_fp_end, policy_fp_toggle, policy_fp_toggle_end, policy_fp_probe
policy_fp_probe:
	movi v31.16b, #0x55
	mrs x4, fpcr
	msr fpsr, x4
	ldr q1, [x4]
policy_fp:
	msr fpcr, x5
	msr fpsr, x6
.irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
	movi v\n\().16b, #(0x51 + \n)
.endr
	str x2, [x3]
	mrs x7, fpcr
	mrs x8, fpsr
	umov x9, v0.d[0]
	umov x10, v31.d[1]
	str x2, [x3]
policy_fp_end:
policy_fp_toggle:
	msr cpacr_el1, x11
	isb
	msr fpcr, x5
	msr fpsr, x6
	movi v0.16b, #0x31
	movi v31.16b, #0x42
	msr cpacr_el1, xzr
	isb
	str x2, [x3]
	mrs x12, cpacr_el1
	msr cpacr_el1, x11
	isb
	mrs x7, fpcr
	mrs x8, fpsr
	umov x9, v0.d[0]
	umov x10, v31.d[1]
	str x2, [x3]
policy_fp_toggle_end:

.global policy_sys, policy_sys_end, policy_user, policy_user_end
policy_sys:
	mrs x4, CurrentEL
	mrs x5, SPSel
	mov x6, sp
	msr SPSel, #0
	mrs x7, SPSel
	mov x8, sp
	add sp, sp, #16
	msr SPSel, x5
	mov x9, sp
	mrs x10, sp_el0
	msr SPSel, xzr
	mov x11, sp
	msr SPSel, #1
	mrs x12, SPSel
	mrs x13, aidr_el1
	msr afsr0_el1, x14
	msr afsr1_el1, x15
	msr amair_el1, x16
	mrs x17, afsr0_el1
	mrs x18, afsr1_el1
	mrs x19, amair_el1
	str x2, [x3]
policy_sys_end:
policy_user:
	mrs x4, daif
	msr daif, xzr
	mrs x5, daif
	msr daifset, #6
	mrs x6, daif
	msr daifclr, #2
	mrs x7, daif
	str x2, [x3]
policy_user_end:

/* The live AT probe returns all four PAR values and then sleeps. */
.global policy_at, policy_at_end
policy_at:
	at s1e1r, x1
	isb
	mrs x4, par_el1
	at s1e1w, x1
	isb
	mrs x5, par_el1
	at s1e0r, x1
	isb
	mrs x6, par_el1
	at s1e0w, x1
	isb
	mrs x7, par_el1
	dc isw, xzr
	dc csw, x8
	dc cisw, x9
	dsb sy
	wfi
policy_at_end:

/* Permission/translation retry probes. X9 points to the guest's leaf
 * descriptor, X10 is its repaired value, X11 is the TLBI operand, X12
 * is a log, and X13 is a readable alias of the backing data word. */
.global retry_load, retry_load_end, retry_store, retry_store_end
.global retry_warm_store, retry_warm_fault, retry_warm_store_end
.global retry_abort_vector, retry_abort_vector_end
retry_load:
	ldr x4, [x1, #8]!
	add x6, x6, #1
	wfi
retry_load_end:
retry_store:
	str x4, [x1, #8]!
	add x6, x6, #1
	wfi
retry_store_end:
retry_warm_store:
	ldr x5, [x1, #8]
retry_warm_fault:
	str x4, [x1, #8]!
	add x6, x6, #1
	wfi
retry_warm_store_end:
retry_abort_vector:
	ldr x14, [x12]
	cbnz x14, 1f           /* A second fault must not overwrite the log. */
	mov x14, #1
	str x14, [x12]
	mrs x14, esr_el1
	mrs x15, far_el1
	stp x14, x15, [x12, #8]
	mrs x14, elr_el1
	mrs x15, spsr_el1
	stp x14, x15, [x12, #24]
	stp x1, x4, [x12, #40]
	ldr x14, [x9]
	ldr x15, [x13]
	stp x14, x15, [x12, #56]
	str x10, [x9]
	dsb ishst
	tlbi vaae1is, x11
	dsb ish
	isb
	eret                    /* Keep the saved ELR; retry the original word. */
1:
	wfi
	b 1b
retry_abort_vector_end:

/* Break-before-make an AttrIndx change without switching the guest VA or
 * IPA. X1 is the target, X9 points to its PTE, X10 is the replacement,
 * and X11 is the target's TLBI operand. */
.global memtype_bbm, memtype_bbm_access, memtype_bbm_end
memtype_bbm:
	ldr x5, [x1]
	str xzr, [x9]
	dsb ishst
	tlbi vaae1is, x11
	dsb ish
	isb
	str x10, [x9]
	dsb ishst
	isb
memtype_bbm_access:
	ldur x6, [x1, #2]
	wfi
memtype_bbm_end:

.global policy_ldtr, policy_ldtr_end
policy_ldtr:
	ldtrb w4, [x4]
	ldtrsb w5, [x5]
	ldtrh w6, [x6]
	ldtrsh w7, [x7]
	ldtr w8, [x8]
	ldtr x9, [x9]
	ldtrsb x10, [x10]
	ldtrsh x11, [x11]
	ldtrsw x12, [x12]
	str x2, [x3]
policy_ldtr_end:

/* Arm either timer in guest time, then poll until the VMM sees its line. */
.global deadline_driver, deadline_driver_end, deadline_poll
deadline_driver:
	mov x0, #12000
	mov x1, #1
	cbnz x2, 1f
	msr cntv_tval_el0, x0
	msr cntv_ctl_el0, x1
	b deadline_poll
1:
	msr cntp_tval_el0, x0
	msr cntp_ctl_el0, x1
deadline_poll:
	mrs x3, cntvct_el0
	b deadline_poll
deadline_driver_end:

/* These MRS instructions have the same guest PC and bytes in both stack
 * modes. Read back the code as data as well as checking register results. */
.global sys_driver, sys_driver_end
sys_driver:
	cmp xzr, xzr
	mrs x0, sctlr_el1
	mov x7, x0
	mrs xzr, sctlr_el1
	msr sctlr_el1, x6
	isb
	mrs x18, sctlr_el1
	mrs xzr, dczid_el0
	mov x30, #-1
1:
	mrs x30, dczid_el0
	ldr w9, 1b
	cset x10, eq
	movz w0, #0x8400, lsl #16
	add w0, w0, #8
	hvc #0
sys_driver_end:

/* Probe every DAIF operand, including the registers used by the gate.
 * Emit more than 128 operations so the fast counter must roll over or
 * a physical interrupt must have saved the intermediate mask. */
.balign 4
.global mask_driver, mask_driver_end, mask_resume
mask_driver:
	mrs x2, daif
	cmp x2, #0x3c0
	b.ne .Lmask_fail
	msr daifclr, #15
	mrs x0, daif
	b.ne .Lmask_fail
	cbnz x0, .Lmask_fail
	msr daifset, #5
	mrs x1, daif
	cmp x1, #0x140
	b.ne .Lmask_fail
.irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30
	mov x\n, #(0xfc3f | ((\n & 15) << 6))
	msr daif, x\n
	mrs x\n, daif
	cmp x\n, #((\n & 15) << 6)
	b.ne .Lmask_fail
.endr
	msr daif, xzr
	mrs xzr, daif
	mrs x0, daif
	cbnz x0, .Lmask_fail
	mov x1, #0xcafe
	.rept 70
	msr daifset, #15
	msr daifclr, #5
	.endr
	b.ne .Lmask_fail
	mrs x0, daif
	cmp x0, #0x280
	b.ne .Lmask_fail
	mov x4, #0x1111
	wfi
	msr daifclr, #2
mask_resume:
	mov x4, #0xdead             /* pending IRQ must preempt this */
.Lmask_fail:
	mov x5, #1
	b .Lmask_stop
	.org mask_driver + 0x800 + 0x280
	mrs x6, elr_el1
	mrs x7, spsr_el1
	mrs x8, daif
	mov x5, #0
.Lmask_stop:
	movz w0, #0x8400, lsl #16
	add w0, w0, #8
	hvc #0
mask_driver_end:

.global el0_daif_driver, el0_daif_driver_end
el0_daif_driver:
	mrs x4, daif
	msr daifset, #2
	mrs x5, daif
	msr daif, x2
	mrs x6, daif
	msr daifclr, #2
	mrs x7, daif
	str x7, [x3]
el0_daif_driver_end:
#endif
.section .note.GNU-stack,"",%progbits
