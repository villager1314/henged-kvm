/* SPDX-License-Identifier: GPL-2.0-only
 * Self-contained stage-1 experiment. All addresses below are
 * in the test VM, never host physical addresses. One L3 page at 40303000.
 * The logical PTE window is deliberately unmapped. Its two test accessors
 * call the codec, use the VM's own vector or are redirected by the fixture.
 */
.text
.global _start
_start:
	msr daifset, #15
	mov x9, #0x40300000
	mov sp, x9
	mov x19, #0x40300000             // results, followed by L1, L2, L3
	add x20, x19, #1, lsl #12
	add x21, x19, #2, lsl #12
	add x22, x19, #3, lsl #12
	// A per-frame resource index, NOT a second array of PTEs. The input
	// is 256 u16 offsets into 512 pages. Zero in the reverse index means
	// unassigned. Reject ambiguous/out-of-slot maps before publishing L1.
	mov x28, #0
	add x17, x19, #4, lsl #12
	add x18, x19, #5, lsl #12
	mov x2, #0
.Lindex:
	ldrh w9, [x17, x2, lsl #1]
	mov x27, #91
	cmp w9, #512
	b.hs fail
	mov x27, #92
	ldrh w10, [x18, x9, lsl #1]
	cbnz w10, fail
	add w2, w2, #1
	strh w2, [x18, x9, lsl #1]
	cmp w2, #256
	b.ne .Lindex
	add x9, x21, #3
	str x9, [x20, #8]
	mov x9, #0x40200000             // private code, tables and results
	add x9, x9, #0x701
	str x9, [x21, #8]
	add x9, x22, #3
	str x9, [x21, #24]               // 40600000: real L3 test aperture
	mov x7, #0
.Lenable:
	mov x23, #0x40600000
	mov x24, #0x40800000             // 40800000: logical PTE window
	mov x25, #0x50000000             // logical contiguous page numbers
	mov x26, #0x41000000             // sparse backing inside QEMU RAM
	adr x9, vectors
	msr vbar_el1, x9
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
#ifdef PAIR
	cbnz x7, .Lrace
#endif
	mov x27, #1
	mov x28, #0
	mov x2, #0
1:	add x0, x24, x2, lsl #3
	add x3, x25, x2, lsl #12
	add x3, x3, #0x703
	mov x1, x3
#ifndef EXPLICIT
	mov x8, #0x234
	cmp x2, x2
#endif
	bl put
	bl get
#ifndef EXPLICIT
	b.ne fail
	cmp x8, #0x234
	b.ne fail
#endif
	cmp x1, x3
	b.ne fail
	add x2, x2, #1
	cmp x2, #256
	b.ne 1b
	dsb ishst
	isb
	mov x27, #2
	mov x2, #0
2:	add x4, x23, x2, lsl #12
	add x5, x2, #0x600
	str x5, [x4]
	ldr x6, [x4]
	cmp x5, x6
	b.ne fail
	add x2, x2, #1
	cmp x2, #256
	b.ne 2b

	// A second VA referring to the same logical frame is legal.
	mov x27, #3
	add x0, x24, #2048
	add x1, x25, #0x703
	bl put
	dsb ishst
	isb
	add x4, x23, #256, lsl #12
	ldr x6, [x4]
	cmp x6, #0x600
	b.ne fail
	// Break before make: VA 0 changes from frame 0 to read-only frame 1.
	mov x27, #4
	mov x0, x24
	mov x1, #0
	bl put
	dsb ishst
	lsr x9, x23, #12
	tlbi vaae1is, x9
	dsb ish
	isb
	at s1e1r, x23
	isb
	mrs x10, par_el1
	tbz x10, #0, fail
	add x3, x25, #4096
	add x3, x3, #0x783
	mov x1, x3
	bl put
	dsb ishst
	isb
	bl get
	cmp x1, x3
	b.ne fail
	ldr x6, [x23]
	cmp x6, #0x601
	b.ne fail
	ldr x6, [x4]
	cmp x6, #0x600
	b.ne fail
	at s1e1w, x23
	isb
	mrs x10, par_el1
	tbz x10, #0, fail
	// Invalid software entries are opaque, not page addresses.
	mov x27, #5
	add x0, x24, #2056
	ldr x3, =0xdead0000abcd0000
	mov x1, x3
	bl put
	bl get
	cmp x1, x3
	b.ne fail
	// A valid descriptor outside the synthetic slot must be rejected.
	add x1, x25, #256, lsl #12
	add x1, x1, #0x703
	bl encode
	cbz x8, fail
	bl get
	cmp x1, x3
	b.ne fail
	// Same PC, same opcode, ordinary RAM. Must not apply the PTE codec.
	mov x27, #6
	add x0, x19, #48
	add x3, x25, #0x703
	mov x1, x3
	bl put
	mov x1, #0
	bl get
	cmp x1, x3
	b.ne fail
	ldr x9, [x19, #48]
	cmp x9, x3
	b.ne fail
	// Explicit half-write service on a never translated slot. An opaque
	// high half must not disappear if setting Valid would be illegal.
	mov x27, #7
	add x0, x24, #2072
	mov w2, #0xdead
	mov w3, #4
	bl merge32
	cbnz x8, fail
	add w2, w25, #7, lsl #12
	add w2, w2, #0x703
	mov w3, #0
	bl merge32
	cbz x8, fail
	ldr x10, [x22, #2072]
	mov x11, #0xdead00000000
	cmp x10, x11
	b.ne fail
	mov w2, #0
	mov w3, #4
	bl merge32
	cbnz x8, fail
	add w2, w25, #7, lsl #12
	add w2, w2, #0x703
	mov w3, #0
	bl merge32
	cbnz x8, fail
	bl decode
	cmp x1, x2
	b.ne fail
	// Invalidating only the low half must leave a logical, not scatter, PFN.
	sub w2, w2, #1
	bl merge32
	cbnz x8, fail
	ldr x10, [x22, #2072]
	cmp x10, x2
	b.ne fail
	// Independent Python oracle supplies operations, never expected results.
	// Slot 262 is never translated. Report every logical and encoded state.
	mov x27, #12
	add x20, x19, #6, lsl #12
	mov x21, #256
	add x0, x24, #2096
.Loperations:
	ldr x9, [x20]
	ldp x2, x3, [x20, #8]
	cbnz x9, .Lcas_op
	bl merge32
	bl decode
	b .Lrecord_op
.Lcas_op:
	bl cas64
.Lrecord_op:
	stp x8, x1, [x20, #24]
	ldr x9, [x22, #2096]
	str x9, [x20, #40]
	add x20, x20, #48
	subs x21, x21, #1
	b.ne .Loperations
#ifdef PAIR
	mov x27, #8
	mov x9, #2                        // first stable resource-map generation
	str x9, [x19, #240]
	dsb ish
	mov x1, #1
	adr x2, .Lsecondary
	mov x3, #0
	mov x0, #0xc4000000
	add x0, x0, #3
	hvc #0                           // PSCI CPU_ON
	cbnz x0, fail
	mov x7, #0
	b .Lrace
.Lsecondary:
	msr daifset, #15
	mov x19, #0x40300000
	sub x9, x19, #4096
	mov sp, x9
	add x20, x19, #1, lsl #12
	add x22, x19, #3, lsl #12
	add x17, x19, #4, lsl #12
	add x18, x19, #5, lsl #12
	mov x28, #0
	mov x7, #1
	b .Lenable

	// Both CPUs attempt an invalid -> valid transition, with different
	// logical pages. The loser must see the winning *complete* descriptor.
.Lrace:
	mov x27, #9
	add x0, x24, #2064
	add x1, x25, #2, lsl #12
	add x1, x1, x7, lsl #12
	add x1, x1, #0x703
	bl pack
	cbnz x8, fail
	add x5, x22, #2064
	// Warm both CPUs' writable mappings before racing on the fresh leaf.
	add x11, x22, #2112
	str xzr, [x11, x7, lsl #3]
	add x6, x19, #128
	add x11, x6, x7, lsl #3
	mov x12, #1
	stlr x12, [x11]
	eor x11, x11, #8
8:	ldar x12, [x11]
	cbz x12, 8b
	// Vary arrival order deterministically across layouts, not correctness.
	ldrh w11, [x17]
	and x11, x11, #1
	cmp x11, x7
	b.ne 9f
	mov x11, #4096
.Lskew:
	subs x11, x11, #1
	b.ne .Lskew
9:	ldaxr x12, [x5]
	cbnz x12, .Llost
	stlxr w13, x10, [x5]
	cbnz w13, 9b
	mov x12, #1
	b .Lrecord
.Llost:
	clrex
	mov x12, #0
.Lrecord:
	add x11, x19, #64
	str x12, [x11, x7, lsl #3]
	bl decode
	add x11, x19, #80
	str x1, [x11, x7, lsl #3]
	// Two independent half writers must not lose the peer's update.
	// Both halves remain invalid software data throughout the race.
	add x0, x24, #2080
	lsl w3, w7, #2
	mov x14, #0                      // merge32 retries per CPU
	mov w2, w7
	add x11, x19, #192
	add x11, x11, x7, lsl #3
	mov x12, #1
	stlr x12, [x11]
	eor x11, x11, #8
.Lmerge_barrier:
	ldar x12, [x11]
	cbz x12, .Lmerge_barrier
.Lhalves:
	add w2, w2, #2
	bl merge32
	cbnz x8, fail
	cmp w2, #2, lsl #12
	b.lo .Lhalves
	add x11, x19, #208
	str x14, [x11, x7, lsl #3]
	add x0, x24, #2064
	add x5, x22, #2064
	add x4, x23, #258, lsl #12
	add x6, x19, #160
	cbz x7, .Lreplace
	dsb ish
	isb
	ldr x3, [x4]                    // prime CPU1's translation
	str x3, [x19, #96]
	mov x9, #1
	stlr x9, [x6]
10:	ldar x9, [x6]
	cmp x9, #2
	b.ne 10b
	isb
	at s1e1r, x4
	isb
	mrs x9, par_el1
	str x9, [x19, #104]
	mov x9, #3
	stlr x9, [x6]
11:	ldar x9, [x6]
	cmp x9, #4
	b.ne 11b
	isb
	ldr x3, [x4]
	str x3, [x19, #112]
	at s1e1w, x4
	isb
	mrs x9, par_el1
	str x9, [x19, #120]
	b .Lreuse_reader
.Lreplace:
	ldar x9, [x6]
	cmp x9, #1
	b.ne .Lreplace
	str xzr, [x5]
	dsb ishst
	lsr x9, x4, #12
	tlbi vaae1is, x9
	dsb ish
	isb
	mov x9, #2
	stlr x9, [x6]
13:	ldar x9, [x6]
	cmp x9, #3
	b.ne 13b
	add x1, x25, #4, lsl #12
	add x1, x1, #0x783
	bl encode
	cbnz x8, fail
	dsb ishst
	mov x9, #4
	stlr x9, [x6]
	b .Lreuse_writer
.Lreuse_done:
#endif
	mov x27, #0
fail:
	stp x27, x28, [x19]
	mov x9, #0xace
	str x9, [x19, #16]
	mov x0, #0x84000000
	add x0, x0, #8
	hvc #0
	b .

// Only these two scalar instructions are part of the fault-path contract.
put:
#ifdef EXPLICIT
	sub x9, x0, x24
	cmp x9, #4096
	b.hs ordinary_put
	tst x9, #7
	b.ne fail
	mov x16, x30
	bl encode
	cbnz x8, fail
	br x16
#else
	str x1, [x0]
	ret
#endif
get:
#ifdef EXPLICIT
	sub x9, x0, x24
	cmp x9, #4096
	b.hs ordinary_get
	tst x9, #7
	b.ne fail
	b decode
#else
	ldr x1, [x0]
	ret
#endif

ordinary_put:
	str x1, [x0]
	ret
ordinary_get:
	ldr x1, [x0]
	ret

// Out-of-line replacements for this test's two fixed instructions only.
// Preserve all codec scratch registers, NZCV and LR. No host text is modified.
.macro compat name, op, resume
\name:
	sub sp, sp, #64
	stp x8, x9, [sp]
	stp x10, x11, [sp, #16]
	stp x12, x13, [sp, #32]
	mrs x9, nzcv
	stp x9, x30, [sp, #48]
	sub x10, x0, x24
	cmp x10, #4096
	b.hs .Lordinary\@
	tst x10, #7
	b.ne fail
	bl \op
	.ifc \op,encode
	cbnz x8, fail
	.endif
	b .Lreturn\@
.Lordinary\@:
	bl ordinary_\resume
.Lreturn\@:
	ldp x9, x30, [sp, #48]
	msr nzcv, x9
	ldp x12, x13, [sp, #32]
	ldp x10, x11, [sp, #16]
	ldp x8, x9, [sp]
	add sp, sp, #64
	b \resume + 4
.endm
compat compat_put, encode, put
compat compat_get, decode, get

// x0 = aligned logical slot, w2 = replacement half, w3 = byte offset.
// Decode before merging and publish only if the source word is unchanged.
// This does not recognize arbitrary Linux STR Wt instructions or do TLBI.
merge32:
	mov x8, #1
	sub x4, x0, x24
	cmp x4, #4096
	b.hs .Lmerge_return
	tst x4, #7
	b.ne .Lmerge_return
	tst w3, #0xfffffffb
	b.ne .Lmerge_return
	add x4, x22, x4
	mov x16, x30
.Lmerge_retry:
	ldar x5, [x4]
	mov x1, x5
	bl unpack
	cbnz w3, .Lmerge_high
	bfi x1, x2, #0, #32
	b .Lmerged
.Lmerge_high:
	bfi x1, x2, #32, #32
.Lmerged:
	bl pack
	cbnz x8, .Lmerge_done
	// Never replace one valid descriptor with another through this API.
	and x6, x5, x10
	tbz x6, #0, .Lmerge_publish
	mov x8, #1
	b .Lmerge_done
.Lmerge_publish:
	ldaxr x6, [x4]
	cmp x6, x5
	b.ne .Lmerge_changed
	stlxr w6, x10, [x4]
	cbnz w6, .Lmerge_again
.Lmerge_done:
	br x16
.Lmerge_changed:
	clrex
.Lmerge_again:
	add x14, x14, #1
	b .Lmerge_retry
.Lmerge_return:
	ret

// Explicit logical CAS. x2 expected, x3 desired, x1 observed. x8 is
// 0 on success, 1 on unsupported transition, 2 on compare mismatch.
// Resource indices are frozen for this test; no TLBI is implied.
cas64:
	mov x8, #1
	sub x4, x0, x24
	cmp x4, #4096
	b.hs .Lcas_ret
	tst x4, #7
	b.ne .Lcas_ret
	add x4, x22, x4
	mov x16, x30
.Lcas_retry:
	ldar x5, [x4]
	mov x1, x5
	bl unpack
	mov x8, #2
	cmp x1, x2
	b.ne .Lcas_done
	mov x8, #1
	and x6, x1, x3
	tbnz x6, #0, .Lcas_done
	mov x1, x3
	bl pack
	mov x1, x2
	cbnz x8, .Lcas_done
	ldaxr x6, [x4]
	cmp x6, x5
	b.ne .Lcas_changed
	stlxr w6, x10, [x4]
	cbnz w6, .Lcas_retry
.Lcas_done:
	br x16
.Lcas_changed:
	clrex
	b .Lcas_retry
.Lcas_ret:
	ret

// pack returns an encoded value without publishing it (also used by CAS).
encode:
	str x30, [sp, #-16]!
	bl pack
	ldr x30, [sp], #16
	cbnz x8, 1f
	str x10, [x22, x9]
1:	ret
pack:
	sub x9, x0, x24
	mov x8, #1
	mov x10, x1
	tbz x1, #0, 3f
	sub x11, x1, x25
	lsr x12, x11, #20
	cbnz x12, 4f
	and x12, x11, #4095
	bic x13, x12, #0x80
	cmp x13, #0x703
	b.ne 4f
	lsr x11, x11, #12
	ldrh w11, [x17, x11, lsl #1]
	add x10, x26, x11, lsl #12
	orr x10, x10, x12
3:	mov x8, #0
4:	ret

decode:
	sub x9, x0, x24
	ldr x1, [x22, x9]
unpack:
	tbz x1, #0, 5f
	sub x11, x1, x26
	lsr x12, x11, #21
	cbnz x12, fail
	lsr x11, x11, #12
	ldrh w11, [x18, x11, lsl #1]
	cbz w11, fail
	sub x11, x11, #1
	and x1, x1, #4095
	add x1, x1, x25
	add x1, x1, x11, lsl #12
5:	ret

.balign 2048
vectors:
.rept 16
	b fault
	.balign 128
.endr
fault:
	sub sp, sp, #80
	stp x8, x9, [sp]
	stp x10, x11, [sp, #16]
	stp x12, x13, [sp, #32]
	stp x14, x15, [sp, #48]
	stp x16, x30, [sp, #64]
	mrs x14, esr_el1
	mrs x15, elr_el1
	stp x14, x15, [x19, #24]
	lsr x9, x14, #26
	cmp x9, #0x25                    // same-EL data abort
	b.ne unexpected
	and x9, x14, #63
	cmp x9, #6                       // translation fault at L2
	b.ne unexpected
	mrs x9, far_el1
	cmp x9, x0
	b.ne unexpected
	sub x9, x9, x24
	cmp x9, #4096
	b.hs unexpected
	tst x9, #7
	b.ne unexpected
	tbz x14, #6, 6f
	adr x9, put
	cmp x9, x15
	b.ne unexpected
	bl encode
	cbnz x8, unexpected
	b 7f
6:	adr x9, get
	cmp x9, x15
	b.ne unexpected
	bl decode
7:	add x28, x28, #1              // reserved test instrumentation register
	add x15, x15, #4
	msr elr_el1, x15
	ldp x16, x30, [sp, #64]
	ldp x14, x15, [sp, #48]
	ldp x12, x13, [sp, #32]
	ldp x10, x11, [sp, #16]
	ldp x8, x9, [sp]
	add sp, sp, #80
	eret
unexpected:
	add x27, x27, #100
	b fail

#ifdef PAIR
#include "ghost_reuse.inc"
#endif
