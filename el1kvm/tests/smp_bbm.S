/* SPDX-License-Identifier: GPL-2.0 */
/* Load at 0x40200000 on QEMU virt. The only remapped addresses are guest RAM. */
.text
.macro set_results
	mov x19, #0x40300000
	add x17, x19, #8               /* acknowledged phase */
	add x18, x19, #16              /* CPU1 ready */
.endm
	set_results
	mov x9, #0x40400000
	mov x10, #0x1111
	str x10, [x9]
	add x9, x9, #0x1ff, lsl #12
	mov x10, #0x1112
	str x10, [x9]
	mov x9, #0x40600000
	mov x10, #0x2221
	str x10, [x9]
	add x9, x9, #0x1ff, lsl #12
	mov x10, #0x2222
	str x10, [x9]
	dsb ishst
	mov w0, #0xc4000000
	add w0, w0, #3                 /* PSCI CPU_ON */
	mov x1, #1
	adr x2, .Lreader
	mov x3, #0
	hvc #0
	mov x27, #1
	cbnz x0, .Lfail
	bl .Lmmu
1:	ldar x9, [x18]
	cbz x9, 1b
	adr x21, .Lalias
	mov x20, #1
.Lbreak:
	/* Give the remote polling loop time on the old mapping before
	 * breaking it. No clock or minimum overlap is part of the oracle. */
	mov x15, #65536
1:	subs x15, x15, #1
	b.ne 1b
	str xzr, [x21]
	dsb ishst
#if BBM_TLBI == 0
	tlbi vmalle1is
#else
	/* Cover the entire former L2 span at all lookup levels. */
	mov x9, #0x60000
#if BBM_TLBI == 2
	movk x9, #0x42, lsl #48
#endif
	mov x10, #512
2:
#if BBM_TLBI == 2
	tlbi vae1is, x9
#else
	tlbi vaae1is, x9
#endif
	add x9, x9, #1
	subs x10, x10, #1
	b.ne 2b
#endif
	dsb ish
	isb
	stlr x20, [x19]
	bl .Lwait_ack
	/* CPU1 has observed translation faults before make. */
	tbnz x20, #1, .Lblock
	ldr x9, .Ltable_desc
	b .Lmake
.Lblock:
	ldr x9, .Lblock_desc
.Lmake:
	str x9, [x21]
	dsb ishst
	add x20, x20, #1
	stlr x20, [x19]
	bl .Lwait_ack
	/* The remote store must update exactly the new backing. Inspect
	 * both physical targets through separate identity translations. */
	mov x15, #0x40400000
	mov x16, #0x40600000
	tst x20, #2
	csel x9, x16, x15, ne
	csel x10, x15, x16, ne
	mov x27, #7
	ldr x11, [x9, #8]
	ldr x12, [x10, #8]
	bl .Lcheck_writes
	add x9, x9, #0x1ff, lsl #12
	add x10, x10, #0x1ff, lsl #12
	ldr x11, [x9, #8]
	ldr x12, [x10, #8]
	bl .Lcheck_writes
	cmp x20, #(2 * ROUNDS)
	b.eq .Ldone
	add x20, x20, #1
	b .Lbreak
.Lcheck_writes:
	sub x13, x20, #2                 /* last token written to the other backing */
	cmp x11, x20
	b.ne .Lfail
	cmp x12, x13
	b.ne .Lfail
	ret
.Lwait_ack:
	ldar x9, [x17]
	cmp x9, x20
	b.ne .Lwait_ack
	ret

.Lreader:
	set_results
	bl .Lmmu
	mov x22, #0x60000000
	add x23, x22, #0x1ff, lsl #12
	mov x25, #0                     /* last phase */
	mov x26, #0                     /* translation faults */
	mov x28, #0                     /* sample pairs before observing phase */
	bl .Lsample
	mov x9, #0x1111
	mov x27, #2
	cmp x11, x9
	b.ne .Lfail
	add x9, x9, #1
	cmp x12, x9
	b.ne .Lfail
	mov x9, #1
	stlr x9, [x18]
.Lpoll:
	/* Keep accessing both ends of the mapping while the writer works.
	 * Only use samples taken after observing the phase for assertions. */
	bl .Lsample
	add x28, x28, #1
	ldar x20, [x19]
	cmp x20, x25
	b.eq .Lpoll
	mov x27, #3
	add x9, x25, #1
	cmp x20, x9
	b.ne .Lfail
	isb
	mov x24, x26
	bl .Lsample
	bl .Lwrite_probe
	tbz x20, #0, .Lcheck_make
	mov x27, #4
	orr x9, x11, x12
	cbnz x9, .Lfail
	add x9, x24, #4
	cmp x26, x9
	b.ne .Lfail
	b .Lack
.Lcheck_make:
	mov x27, #5
	cmp x26, x24
	b.ne .Lfail
	mov x9, #0x1111
	tbz x20, #1, 1f
	mov x9, #0x2221
1:	cmp x11, x9
	b.ne .Lfail
	add x9, x9, #1
	cmp x12, x9
	b.ne .Lfail
.Lack:
	mov x25, x20
	stp x26, x28, [x19, #32]
	stlr x25, [x17]
	cmp x25, #(2 * ROUNDS)
	b.ne .Lpoll
	b .Lpark
.Lsample:
	mov x11, #0
	mov x12, #0
.Lfirst:
	ldr x11, [x22]
.Llast:
	ldr x12, [x23]
	ret
.Lwrite_probe:
.Lstore_first:
	str x20, [x22, #8]
.Lstore_last:
	str x20, [x23, #8]
	ret
.Lfault:
	mrs x13, elr_el1
	adr x14, .Lfirst
	cmp x13, x14
	b.eq .Lload_fault
	adr x14, .Llast
	cmp x13, x14
	b.eq .Lload_fault
	adr x14, .Lstore_first
	cmp x13, x14
	b.eq .Lstore_fault
	adr x14, .Lstore_last
	cmp x13, x14
	b.ne .Lunexpected
.Lstore_fault:
	ldr x14, .Lexpected_esr
	orr x14, x14, #0x40             /* WnR */
	b .Lcheck_fault
.Lload_fault:
	ldr x14, .Lexpected_esr
.Lcheck_fault:
	mrs x15, esr_el1
	cmp x15, x14
	b.ne .Lunexpected
	add x26, x26, #1
	add x13, x13, #4
	msr elr_el1, x13
	eret
.Lunexpected:
	mov x27, #6
	mrs x13, esr_el1
	mrs x14, far_el1
	stp x13, x14, [x19, #72]
.Lfail:
	str x27, [x19, #24]
	stp x11, x12, [x19, #48]
	str x20, [x19, #64]
.Ldone:
	dsb ishst
	mov w0, #0x84000000
	add w0, w0, #8                 /* PSCI SYSTEM_OFF */
	hvc #0
.Lpark:
	wfi
	b .Lpark
.Lmmu:
	msr daifset, #0xf
	adr x9, .Lvectors
	msr vbar_el1, x9
	adr x9, .Lroot
	movk x9, #0x42, lsl #48          /* nonzero ASID for nG alias entries */
	msr ttbr0_el1, x9
	ldr x9, .Ltcr
	msr tcr_el1, x9
	mov x9, #255
	msr mair_el1, x9
	isb
	mrs x9, sctlr_el1
	orr x9, x9, #1
	msr sctlr_el1, x9
	isb
	ret
.balign 8
.Ltcr:
	.quad 0x280993519
.Ltable_desc:
	.quad 0x40203003
.Lblock_desc:
	.quad 0x40400f01
.Lexpected_esr:
	.quad 0x96000006               /* same-EL data abort, L2 translation */
.org 0x800
.Lvectors:
	.rept 16
	b .Lfault
	.balign 128
	.endr
.org 0x1000
.Lroot:
	.quad 0, 0x40202003             /* L1[1] covers 0x40000000..0x7fffffff */
.org 0x2008
	.quad 0x40200701                /* identity code, tables and results */
	.quad 0x40400701, 0x40600701    /* identity backing A/B for verification */
.org 0x2800
.Lalias:
	.quad 0x40400f01                /* L2[256] maps 0x60000000, nG */
.org 0x3000
	.quad 0x40600f03                /* L3[0], nG */
.org 0x3ff8
	.quad 0x407fff03                /* L3[511], nG */
