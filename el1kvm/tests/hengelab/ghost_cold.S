/* SPDX-License-Identifier: GPL-2.0-only
 * Cold reader for the ghost_pt.S fixture. Ordinary VM RAM at 0x50000000;
 * no scatter index, compatibility service or original translation roots.
 */
.text
.global _start
_start:
	msr daifset, #15
	mov x19, #0x40300000
	mov sp, x19
	adr x9, vectors
	msr vbar_el1, x9
	add x20, x19, #1, lsl #12
	add x21, x19, #2, lsl #12
	add x22, x19, #3, lsl #12   // Restored L3, loaded by QEMU.
	add x9, x21, #3
	str x9, [x20, #8]
	mov x9, #0x40200000
	add x9, x9, #0x701
	str x9, [x21, #8]           // Code and results, identity mapped.
	add x9, x22, #3
	str x9, [x21, #24]          // 2 MiB aperture starting at 0x40600000.
	msr ttbr0_el1, x20
	ldr x9, =0x00000002b5193519
	msr tcr_el1, x9
	mov x9, #255
	msr mair_el1, x9
	dsb sy
	isb
	mrs x9, sctlr_el1
	orr x9, x9, #1
	orr x9, x9, #4
	msr sctlr_el1, x9
	isb
	mov x1, #0x40600000
	add x2, x19, #4, lsl #12
	mov x3, #512
1:
	at s1e1r, x1
	isb
	mrs x4, par_el1
	at s1e1w, x1
	isb
	mrs x5, par_el1
	mov x6, #0
	tbnz x4, #0, 2f
	ldr x6, [x1]
2:
	stp x4, x5, [x2], #16
	str x6, [x2], #8
	add x1, x1, #4096
	subs x3, x3, #1
	b.ne 1b
	// Slot 4 is writable; slots 258 and 261 are its read-only aliases.
	mov x1, #0x40600000
	mov x4, #0x1234
	str x4, [x1, #16384]
	add x2, x1, #258, lsl #12
	ldr x5, [x2]
	add x2, x1, #261, lsl #12
	ldr x6, [x2]
	stp x5, x6, [x19, #8]
	mov x9, #0xace
	str x9, [x19]
shutdown:
	dsb sy
	mov x0, #0x84000000
	add x0, x0, #8
	hvc #0
	b .
	.ltorg
.balign 2048
vectors:
	.rept 16
	b unexpected
	.balign 128
	.endr
unexpected:
	mrs x9, esr_el1
	mrs x10, elr_el1
	mrs x11, far_el1
	str x9, [x19]
	stp x10, x11, [x19, #8]
	b shutdown
