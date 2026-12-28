/* SPDX-License-Identifier: GPL-2.0-only
 * CPU1 prepares a leaf before CPU0 revokes. Commit and exchange share a
 * try-lock; the handshake forces both busy and stale commit attempts.
 * Two exchanges of frames 4 and 5 restore the
 * original address (ABA). Never free or expose a real host page here.
 * x6: handshake, x5: phase base (5 then 9), x20: shared map generation.
 */
.macro reuse_wait n
	add x10, x5, #\n
.Lwait\@:
	ldar x9, [x6]
	cmp x9, x10
	b.ne .Lwait\@
.endm
.macro reuse_signal n
	add x9, x5, #\n
	stlr x9, [x6]
.endm

// x16 = lock, x9/x10 scratch. Do not sleep or spin on a busy writer.
.macro claim busy
.Lclaim\@:
	ldaxr x9, [x16]
	cbnz x9, .Lbusy\@
	mov x9, #1
	stxr w10, x9, [x16]
	cbnz w10, .Lclaim\@
	b .Lowned\@
.Lbusy\@:
	clrex
	b \busy
.Lowned\@:
.endm

.Lreuse_writer:
	add x16, x19, #464
	mov x27, #10
	add x20, x19, #240
	mov x5, #5
.Lexchange:
	reuse_wait 0
	claim fail
	ldr x9, [x20]
	adds x10, x9, #2
	b.cs fail                         // do not permit generation wrap
	add x9, x9, #1
	stlr x9, [x20]                    // odd: not available for use
	// Revoke every active alias in this fixture, not just its first VA.
	// Only validated leaves are present; opaque invalid entries are skipped.
	mov x2, #0
	mov x3, #0
.Lfind_alias:
	ldr x1, [x22, x2, lsl #3]
	tbz x1, #0, .Lnext_alias
	bl unpack
	sub x9, x1, x25
	lsr x9, x9, #12
	sub x9, x9, #4
	cmp x9, #1
	b.hi .Lnext_alias
	str xzr, [x22, x2, lsl #3]
	dsb ishst
	lsr x10, x23, #12
	add x10, x10, x2
	tlbi vaae1is, x10
	add x3, x3, #1
.Lnext_alias:
	add x2, x2, #1
	cmp x2, #512
	b.ne .Lfind_alias
	cmp x3, #3
	b.ne fail
	dsb ish
	isb
	reuse_signal 1
	reuse_wait 2                      // remote probes finished
	ldrh w9, [x17, #8]
	ldrh w10, [x17, #10]
	strh w10, [x17, #8]
	strh w9, [x17, #10]
	mov w11, #5
	strh w11, [x18, x10, lsl #1]
	mov w11, #6
	strh w11, [x18, x9, lsl #1]
	add x0, x24, #32
	add x1, x25, #4, lsl #12
	add x1, x1, #0x703
	bl encode
	cbnz x8, fail
	add x0, x24, #40
	add x1, x1, #4096
	bl encode
	cbnz x8, fail
	add x0, x24, #2064
	sub x1, x1, #4096
	orr x1, x1, #0x80
	bl encode
	cbnz x8, fail
	dsb ishst
	ldr x9, [x20]
	add x9, x9, #1
	stlr x9, [x20]                    // even: both indices and leaves ready
	stlr xzr, [x16]
	reuse_signal 3
	add x5, x5, #4
	cmp x5, #13
	b.lo .Lexchange
	reuse_wait 0
	b .Lreuse_done

// Prepare under the lock, release it before a potentially long delay.
// x29 holds the exact candidate; a commit cannot silently repack it.
.Lprepare:
	mov x8, #1
	claim .Ltoken_busy
	ldar x21, [x20]
	tbnz x21, #0, fail
	ldrh w15, [x17, #8]
	add x0, x24, #2088
	add x1, x25, #4, lsl #12
	add x1, x1, #0x783
	str x30, [sp, #-16]!
	bl pack
	ldr x30, [sp], #16
	cbnz x8, fail
	mov x29, x10
	b .Ltoken_ret
.Ltry_token:
	mov x8, #1                        // update in progress
	claim .Ltoken_busy
	ldar x9, [x20]
	tbnz x9, #0, .Ltoken_ret
	mov x8, #2                        // stale generation (including ABA)
	cmp x9, x21
	b.ne .Ltoken_ret
	mov x8, #3                        // inconsistent backing
	ldrh w10, [x17, #8]
	cmp x10, x15
	b.ne .Ltoken_ret
	add x10, x26, x10, lsl #12
	add x10, x10, #0x783
	cmp x10, x29
	b.ne .Ltoken_ret
	ldr x9, [x22, #2088]
	cbnz x9, fail
	str x29, [x22, #2088]
	dsb ishst
	mov x8, #0
.Ltoken_ret:
	stlr xzr, [x16]
.Ltoken_busy:
	ret

.Lreuse_reader:
	mov x27, #11
	mov x5, #5
	add x20, x19, #240
	add x16, x19, #464
	bl .Lprepare
	cbnz x8, fail
	str x15, [x19, #248]
	stp x21, x29, [x19, #472]
	add x14, x19, #256
	add x2, x23, #4, lsl #12
	add x3, x23, #5, lsl #12
	ldr x9, [x2]
	ldr x10, [x3]
.Lprobe:
	reuse_signal 0
	reuse_wait 1
	isb
.macro check_missing va, off
	at s1e1r, \va
	isb
	mrs x9, par_el1
	str x9, [x14, #\off]
.endm
	check_missing x2, 0
	check_missing x3, 8
	check_missing x4, 16
	bl .Ltry_token
	str x8, [x14, #24]
	cmp x8, #1
	b.ne fail
	reuse_signal 2
	reuse_wait 3
	isb
	ldar x9, [x20]
	str x9, [x14, #32]
	ldr x9, [x2]
	ldr x10, [x3]
	ldr x11, [x4]
	stp x9, x10, [x14, #40]
	str x11, [x14, #56]
	ldrh w9, [x17, #8]
	str x9, [x14, #64]
	bl .Ltry_token
	str x8, [x14, #72]
	cmp x8, #2
	b.ne fail
	ldr x9, [x22, #2088]
	cbnz x9, fail
	add x0, x24, #2064
	bl decode
	str x1, [x14, #80]
	at s1e1w, x4
	isb
	mrs x9, par_el1
	str x9, [x14, #88]
	add x14, x14, #96
	add x5, x5, #4
	cmp x5, #13
	b.lo .Lprobe
	// Retry from a fresh snapshot, not merely a new generation number.
	bl .Lprepare
	cbnz x8, fail
	stp x21, x29, [x19, #488]
	eor x15, x15, #1
	bl .Ltry_token
	str x8, [x19, #456]
	cmp x8, #3
	b.ne fail
	ldr x9, [x22, #2088]
	cbnz x9, fail
	eor x15, x15, #1
	bl .Ltry_token
	cbnz x8, fail
	dsb ishst
	isb
	add x9, x23, #261, lsl #12
	ldr x9, [x9]
	str x9, [x19, #448]
	reuse_signal 0
.Lpark_reuse:
	wfi
	b .Lpark_reuse
