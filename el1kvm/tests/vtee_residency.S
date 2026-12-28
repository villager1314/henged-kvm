/* SPDX-License-Identifier: GPL-2.0-only */
/* Same code layout and same virtual PC for both modes of each register.
 * x2 is a power-of-two period minus one. The first read must see the VMM
 * value, then every read checks the latest guest write, not just the last. */
.section .rodata.vtee_cost,"a",%progbits
.balign 64
.global probe_start, probe_end
probe_start:
.macro probe label, reg
.balign 64
.global \label
\label:
1:
	mrs x4, \reg
	cmp x4, x1
	b.ne 3f
	subs x0, x0, #1
	b.eq 2f
	tst x0, x2
	b.ne 1b
	add x1, x1, #4
	msr \reg, x1
	b 1b
2:
	str x4, [x3]
3:
	str x4, [x3, #8]
.endm
probe probe_tls, tpidr_el1
probe probe_elr, elr_el1
probe_end:
.section .note.GNU-stack,"",%progbits
