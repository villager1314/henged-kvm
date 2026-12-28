/* SPDX-License-Identifier: GPL-2.0 */
/* ARM64 virt test image. Only touches private guest RAM and PSCI SYSTEM_OFF. */
.text
	msr daifset, #0xf
	mov x19, #0x40300000
	adr x9, .Lvectors
	msr vbar_el1, x9
	adr x9, .Lroot
	msr ttbr0_el1, x9
	mov x9, #1
	lsl x9, x9, #40                /* outside the configured root address size */
	msr ttbr1_el1, x9
	ldr x9, .Ltcr
	msr tcr_el1, x9
	mov x9, #0xff
	msr mair_el1, x9
	isb
	mrs x9, sctlr_el1
	orr x9, x9, #1
	msr sctlr_el1, x9
	isb

	ldr x1, .Lupper
	bic x2, x1, #(1 << 54)         /* TTBR1 selected; address outside its range */
	at s1e1r, x1
	isb
	mrs x9, par_el1
	at s1e1r, x2
	isb
	mrs x10, par_el1
	stp x9, x10, [x19]
.Lroot_load:
	ldr x0, [x1]
.Lgap_load:
	ldr x0, [x2]
	adr x9, .Luser
	ldr x10, .Lalias_offset
	add x1, x9, x10
	msr elr_el1, x1
	msr spsr_el1, xzr
	eret

.Lcurrent:
	mrs x13, elr_el1
	mrs x14, esr_el1
	mrs x9, far_el1
	adr x15, .Lroot_load
	cmp x13, x15
	b.ne 1f
	cmp x9, x1
	b.ne .Lfail
	str x14, [x19, #16]
	b .Lresume
1:	adr x15, .Lgap_load
	cmp x13, x15
	b.ne .Lfail
	cmp x9, x2
	b.ne .Lfail
	str x14, [x19, #24]
	b .Lresume
.Llower:
	mrs x13, elr_el1
	mrs x14, esr_el1
	lsr x15, x14, #26
	cmp x15, #0x15                 /* SVC64 */
	b.eq .Lcomplete
	str x14, [x19, #32]            /* record any lower-EL abort, even on fetch */
	cmp x15, #0x24                 /* lower-EL data abort */
	b.ne .Lfail
	mrs x9, far_el1
	cmp x9, x1
	b.ne .Lfail
.Lresume:
	add x13, x13, #4
	msr elr_el1, x13
	eret
.Lcomplete:
	stp x14, x20, [x19, #40]
	mov x9, #1
	str x9, [x19, #56]
	b .Loff
.Lfail:
	mov x9, #2
	str x9, [x19, #56]
.Loff:
	dsb ishst
	mov w0, #0x84000000
	add w0, w0, #8
	hvc #0
1:	wfi
	b 1b
.balign 8
.Ltcr:
	.quad 0x280193519             /* both 39-bit TTBR ranges; 40-bit output */
.Lupper:
	.quad 0xffffff8040300000
.Lalias_offset:
	.quad 0x60000000 - 0x40200000
.org 0x300
.Luser:
	mov x20, #0x1515
	ldr x0, [x1]                   /* same execute-only page, data must fault */
	svc #0x32
	b .
.org 0x800
.Lvectors:
	b .Lcurrent
.org 0xa00
	b .Lcurrent
.org 0xc00
	b .Llower
.org 0x1000
.Lroot:
	.quad 0, 0x40202003
.org 0x2008
	.quad 0x40200701                /* EL1 identity code, tables, results */
.org 0x2800
	.quad 0x0020000040200781        /* alias: AP=10, UXN=0, PXN=1 */
