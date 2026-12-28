/* SPDX-License-Identifier: GPL-2.0 */
/* One shared code page, different state on each CPU. Three local MSRs
 * and four gate reads per iteration. Check writes immediately and use
 * a different device offset on any mismatch. */
.section .rodata,"a"
.balign 4
.global local_start, local_end
local_start:
	mrs x4, mpidr_el1
	cmp x4, x2
	b.ne 1f
	msr tpidr_el0, x1
	mrs x4, tpidr_el0
	cmp x4, x1
	b.ne 1f
	msr contextidr_el1, x1
	mrs x4, contextidr_el1
	cmp x4, x1
	b.ne 1f
	msr tpidr_el1, x1
	mrs x4, tpidr_el1
	cmp x4, x1
	b.ne 1f
	add x1, x1, #1
	subs x0, x0, #1
	b.ne local_start
	str x1, [x3]
1:
	str x4, [x3, #8]
local_end:

/* Read per-vCPU comparators, the fixed frequency and the physical counter.
 * No guest writes, timer delivery or CNTVCT gate hints in the timed loop. */
.global timer_start, timer_end
timer_start:
	mov x7, xzr
	add x6, x1, #1
2:
	mrs x4, cntv_cval_el0
	cmp x4, x1
	b.ne 3f
	mrs x4, cntp_cval_el0
	cmp x4, x6
	b.ne 3f
	mrs x4, cntfrq_el0
	cmp x4, x2
	b.ne 3f
	mrs x4, cntpct_el0
	cmp x4, x7
	b.lo 3f
	mov x7, x4
	subs x0, x0, #1
	b.ne 2b
	str x1, [x3]
3:
	str x4, [x3, #8]
timer_end:

/* Same guest bytes and same read-side rules in both residency arms. */
.global daif_start, daif_end
daif_start:
	msr daifclr, #2
	mrs x4, daif
	cmp x4, #0x340
	b.ne 4f
	msr daifset, #2
	mrs x4, daif
	cmp x4, #0x3c0
	b.ne 4f
	add x1, x1, #1
	subs x0, x0, #1
	b.ne daif_start
	str x1, [x3]
4:
	str x4, [x3, #8]
daif_end:
