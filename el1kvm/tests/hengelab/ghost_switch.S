/* SPDX-License-Identifier: GPL-2.0-only
 * Two cooperating vCPUs. All PAs are IPAs in this 64 MiB test VM.
 * S: logical L3 + derived execution L3. G: encoded primary L3 only.
 * Only the 2 MiB test aperture changes; bootstrap and stacks stay separate.
 */
#if 0 /* Archived guest S/G switch prototype, not a shadow test image. */
.text
.global _start
_start:
	mov x7, #0
	b init
secondary:
	mov x7, #1
init:
	msr daifset, #15
	mov x19, #0x40300000
	sub x9, x19, x7, lsl #12
	mov sp, x9
	adr x9, vectors
	msr vbar_el1, x9
	add x20, x19, #1, lsl #12       // L1
	add x21, x19, #2, lsl #12       // L2
	add x22, x19, #3, lsl #12       // authoritative bank
	add x17, x19, #4, lsl #12       // current resource table
	add x18, x19, #5, lsl #12       // transient inverse, rebuilt on demand
	add x23, x19, #6, lsl #12       // S execution bank
	add x24, x19, #7, lsl #12       // configuration + original allocation
	add x25, x19, #8, lsl #12       // per-round records
	mov x26, #0x41000000             // scattered RAM
	mov x27, #0x50000000             // logical addresses, never host addresses
	mov x28, #0x40600000             // aperture
	add x15, x19, #64               // request and acknowledgement
	add x16, x15, #8
	cbnz x7, enable
	add x9, x21, #3
	str x9, [x20, #8]
	mov x9, #0x40200000
	add x9, x9, #0x701
	str x9, [x21, #8]
	dsb sy
enable:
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
	mov x8, #0                       // round
	cbnz x7, peer_ready
	ldr x9, [x24, #8]
	sub x9, x9, #1
	cmp x9, #128
	b.hs fail
	mov x9, #0
1:	add x10, x27, x9, lsl #12
	add x10, x10, #0x703
	str x10, [x22, x9, lsl #3]
	add x9, x9, #1
	cmp x9, #256
	b.lo 1b
	mov x1, #1
	adr x2, secondary
	mov x3, #0
	mov x0, #0xc4000000
	add x0, x0, #3
	hvc #0
	cbnz x0, fail
	add x10, x19, #80
1:	ldar x9, [x10]
	cbz x9, 1b
	mov x6, #0                       // S=0, G=1
	mov x5, #0                       // injective resource layout?
	mov x13, #255                    // no prior binding
	add x1, x24, #1024               // optional 512-bit disambiguation map
	mrs x9, cntfrq_el0
	str x9, [x19, #32]
	// Reader touches no aperture byte until requested and stops before ACK.
round:
	isb
	mrs x9, cntvct_el0
	str x9, [x25]
	add x9, x24, #528
	ldrb w0, [x9, x8]                // resource event, not a backend request
	cmp x0, x13
	b.eq stable
	mov x13, x0
	mov x2, x6                       // already G? no warmup on G -> G
	mov x4, #1
	// An upcoming rebind requires retiring the previous interpretation.
	bl detach
	cbz x6, update_resources
	// Simulate loss of the online inverse. Use only the OLD forward map.
	bl rebuild_inverse
	cmp x14, #3
	b.hi fail
	mov x7, #0
	mov x9, #0
1:	ldr x10, [x22, x9, lsl #3]
	tbz x10, #0, 2f
	sub x11, x10, x26
	lsr x12, x11, #21
	cbnz x12, fail
	lsr x11, x11, #12
	ldrh w11, [x18, x11, lsl #1]
	cbz x11, fail
	sub x11, x11, #1
	// Consume the OLD disambiguation bits before changing the binding.
	cbz x14, 3f
	cmp x14, #2
	b.lo pair_decode
	// For 3 or 4 pages the rank is implicit in the order of valid aliases.
	cmp x11, #4
	b.ne 3f
	cmp x7, #512
	b.hs fail
	lsr x12, x7, #6
	ldr x12, [x1, x12, lsl #3]
	lsr x12, x12, x7
	and x12, x12, #3
	cmp x12, x14
	b.hi fail
	add x11, x11, x12
	add x7, x7, #2
	b 3f
pair_decode:
	lsr x12, x9, #6
	ldr x12, [x1, x12, lsl #3]
	lsr x12, x12, x9
	tbz x12, #0, 3f
	cmp x14, #1
	b.ne fail
	cmp x11, #4
	b.ne fail
	add x11, x11, #1
3:	and x10, x10, #4095
	add x10, x10, x27
	add x10, x10, x11, lsl #12
	str x10, [x22, x9, lsl #3]
2:	add x9, x9, #1
	cmp x9, #512
	b.lo 1b
	mov x6, #0
update_resources:
	// Bits [1:0]: unique/pair/triple/quad. Bit 2 swaps 4/5;
	// bit 3 withdraws service; bit 4 adds a fifth member to a quad.
	add x9, x24, #16
	mov x10, #0
1:	ldrh w11, [x9, x10, lsl #1]
	strh w11, [x17, x10, lsl #1]
	add x10, x10, #1
	cmp x10, #256
	b.lo 1b
	ldrh w9, [x17, #8]
	ldrh w10, [x17, #10]
	tbz x13, #2, 2f
	mov x11, x10
	mov x10, x9
	mov x9, x11
2:	and x11, x13, #3
	cbz x11, 3f
	mov x10, x9
	cmp x11, #2
	b.lo 3f
	strh w9, [x17, #12]
	b.eq 3f
	strh w9, [x17, #14]
	tbz x13, #4, 3f
	strh w9, [x17, #16]
3:	strh w9, [x17, #8]
	strh w10, [x17, #10]
	bl rebuild_inverse
	b select
stable:
	tbnz x13, #3, work
	cbnz x6, work
	cbz x5, work
	add x4, x4, #1
	ldr x9, [x24]
	cmp x4, x9
	b.lo work
	mov x2, #0
	bl detach
select:
	mov x6, #0
	tbnz x13, #3, materialize
	ldr x9, [x24]                    // 129 S only, 4 delayed, 1 eager, 0 compact, 2 ranked
	cmp x9, #2
	b.ne 1f
	cmp x14, #3
	cset x6, ls
	b materialize
1:	cbnz x5, eligible
	cbnz x9, materialize
	cmp x14, #1                      // only one known pair is representable
	b.ne materialize
eligible:
	cmp x4, x9
	cset x6, hs
	orr x6, x6, x2
materialize:
	mov x7, #0
	stp xzr, xzr, [x1]
	stp xzr, xzr, [x1, #16]
	stp xzr, xzr, [x1, #32]
	stp xzr, xzr, [x1, #48]
	cmp x6, #0
	csel x3, x22, x23, ne
	mov x9, #0
1:	ldr x10, [x22, x9, lsl #3]
	tbz x10, #0, 2f
	bl encode_word
2:	ldr x11, [x3, x9, lsl #3]
	cmp x10, x11
	b.eq 3f
	str x10, [x3, x9, lsl #3]
3:	add x9, x9, #1
	cmp x9, #512
	b.lo 1b
	cbz x6, publish
	// Destroy the old S bank rather than keep it as a warm mirror.
	mov x9, #0
1:	ldr x10, [x23, x9, lsl #3]
	cbz x10, 2f
	str xzr, [x23, x9, lsl #3]
2:	add x9, x9, #1
	cmp x9, #512
	b.lo 1b
publish:
	add x9, x3, #3
	dsb ishst
	str x9, [x21, #24]
	dsb ishst
	isb
work:
	isb
	mrs x9, cntvct_el0
	str x9, [x25, #8]
	stp x6, x5, [x25, #24]
	ldr x9, [x21, #24]
	str x9, [x25, #40]
	// Append one new alias and one opaque invalid word per round. Older
	// aliases survive transitions. S maintains both banks, G only one.
	ubfx x9, x8, #1, #1
	add x9, x9, #4
	add x10, x27, x9, lsl #12
	add x10, x10, #0x703
	tbz x8, #0, 1f
	orr x10, x10, #128
1:	add x9, x8, #256
	cbnz x6, 2f
	str x10, [x22, x9, lsl #3]
2:	bl encode_word
	str x10, [x3, x9, lsl #3]
	add x9, x8, #384
	mov x10, #0xdead000000000000
	orr x10, x10, x8, lsl #1
	str x10, [x22, x9, lsl #3]
	cbnz x6, 3f
	str x10, [x23, x9, lsl #3]
3:	dsb ishst
	isb
	// Change data via writable slots. On a shared backing, the latter wins.
	add x9, x28, #4, lsl #12
	add x10, x8, #0x400
	str x10, [x9, #8]
	add x10, x8, #0x500
	str x10, [x9, #4104]
	add x9, x8, #1
	stlr x9, [x15]
1:	ldar x10, [x16]
	cmp x10, x9
	b.ne 1b
	isb
	mrs x9, cntvct_el0
	str x9, [x25, #16]
	add x25, x25, #128
	add x8, x8, #1
	ldr x9, [x24, #8]
	cmp x8, x9
	b.lo round
	mov x9, #0xace
	stp x9, x8, [x19]
	b shutdown

// No live reader of this aperture. Break before replacing the L2 parent.
detach:
	str xzr, [x21, #24]
	dsb ishst
	tlbi vmalle1is
	dsb ish
	isb
	ret
rebuild_inverse:
	mov x9, #0
1:	str xzr, [x18, x9, lsl #3]
	add x9, x9, #1
	cmp x9, #128
	b.lo 1b
	mov x5, #1
	mov x14, #0                      // 0 unique; 1..3 extra members; 4 unsupported
	mov x9, #0
2:	ldrh w10, [x17, x9, lsl #1]
	cmp x10, #512
	b.hs fail
	ldrh w11, [x18, x10, lsl #1]
	cbz x11, 3f
	mov x5, #0
	add x12, x14, #5
	cmp x9, x12
	ccmp x11, #5, #0, eq
	ccmp x14, #3, #2, eq
	b.hs 5f
	add x14, x14, #1
	b 6f
5:	mov x14, #4
6:
	add x9, x9, #1
	b 4f
3:	add x9, x9, #1
	strh w9, [x18, x10, lsl #1]
4:	cmp x9, #256
	b.lo 2b
	ret
encode_word:
	sub x11, x10, x27
	lsr x12, x11, #20
	cbnz x12, fail
	lsr x11, x11, #12
	cbz x6, 1f
	cmp x14, #2
	b.lo pair_encode
	// Only 4 base entries + <=128 appended aliases can need these bits.
	sub x2, x11, #4
	cmp x2, x14
	b.hi 1f
	cmp x7, #512
	b.hs fail
	lsr x0, x7, #6
	ldr x12, [x1, x0, lsl #3]
	lsl x2, x2, x7
	orr x12, x12, x2
	str x12, [x1, x0, lsl #3]
	add x7, x7, #2
	b 1f
pair_encode:
	cmp x14, #1
	ccmp x11, #5, #0, eq
	b.ne 1f
	lsr x0, x9, #6
	ldr x12, [x1, x0, lsl #3]
	mov x2, #1
	lsl x2, x2, x9
	orr x12, x12, x2
	str x12, [x1, x0, lsl #3]
1:	ldrh w11, [x17, x11, lsl #1]
	and x10, x10, #4095
	add x10, x10, x26
	add x10, x10, x11, lsl #12
	ret

peer_ready:
	add x10, x19, #80
	stlr x7, [x10]
reader:
	add x9, x8, #1
1:	ldar x10, [x15]
	cmp x10, x9
	b.ne 1b
	isb
	add x0, x28, #256, lsl #12
	add x0, x0, x8, lsl #12
	at s1e1r, x0
	isb
	mrs x10, par_el1
	at s1e1w, x0
	isb
	mrs x11, par_el1
	stp x10, x11, [x25, #48]
	ldp x10, x11, [x0]
	stp x10, x11, [x25, #64]
	add x1, x28, #4, lsl #12
	ldr x10, [x1, #8]
	ldr x11, [x1, #4104]
	stp x10, x11, [x25, #80]
	// Revisit the first pair of distinct aliases after every rebind.
	add x1, x28, #256, lsl #12
	ldr x10, [x1, #8]
	mov x11, #0
	cmp x8, #2
	b.lo 2f
	ldr x11, [x1, #8200]
2:	stp x10, x11, [x25, #96]
	add x1, x22, #3072
	ldr x10, [x1, x8, lsl #3]
	str x10, [x25, #112]
	add x1, x23, #2048
	ldr x10, [x1, x8, lsl #3]
	str x10, [x25, #120]
	dsb ish
	stlr x9, [x16]
	add x25, x25, #128
	add x8, x8, #1
	ldr x9, [x24, #8]
	cmp x8, x9
	b.lo reader
park:
	wfi
	b park
fail:
	mov x9, #0xbad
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
#else
#error "Ghost S/G switch prototype is archived"
#endif
