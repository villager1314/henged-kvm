/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SH_A64_REWRITE_H
#define SH_A64_REWRITE_H
#include "execute.h"
#include "markers.h"
#include "a64_policy.h"

static inline __u32 sh_private_brk(unsigned int base, unsigned int operand)
{
	return 0xd4200000U | ((base + operand) << 5);
}

/* Complete rewrite policy. This function is shared with
 * the offline tests. Its inputs are exactly the immutable word and the two
 * properties checked on clone reuse. Never bake a dynamic permission into
 * an instruction, even when the permission held on the first fetch. */
static inline __u32 sh_rewrite_full(__u32 w, bool lower, bool native_zva)
{
	unsigned int rt = w & 31, op = w & ~31U;

	switch (sh_a64_decode(w)) {
	case SH_A64_SCALAR:
	case SH_A64_DIRECT:
	case SH_A64_MEMORY:
	case SH_A64_FP:
	case SH_A64_FP_MEMORY:
	case SH_A64_WRITEBACK:
	case SH_A64_PAIR_LOAD:
	case SH_A64_PAIR_WB_LOAD:
	case SH_A64_PAIR_WB_STORE:
	case SH_A64_FP_PAIR_LOAD:
	case SH_A64_EXCL_STORE:
	case SH_A64_EXCL_PAIR_STORE:
		/* Private translations, no executable RAM aliases, and CPACR
		 * enforcing the current vCPU's FP permission on every entry. */
		return w;
	case SH_A64_CRC32:
		return SH_MARKER; /* Do not depend on the physical CPU's CRC extension. */
	case SH_A64_INDIRECT:
		return sh_private_brk(w & (1U << 21) ? SH_BLR_BASE : SH_BR_BASE, (w >> 5) & 31);
	case SH_A64_HINT:
		/* Keep CSDB. Never run a host extension in the base HINT space.
		 * WFx and SEV/SEVL are handled in the software vCPU. */
		return w == 0xd503229fU ? w : 0xd503201fU;
	case SH_A64_BARRIER:
		/* Canonical ISB and full-system fallback for reserved domains.
		 * HCR.BSU=IS upgrades non-shareable DMB/DSB to inner shareable. */
		if ((w & 0xff) == 0xdf)
			return 0xd5033fdfU;
		if ((w & 0xff) == 0x5f) /* CLREX is not a barrier. */
			return w;
		if (!(w & 0x300))
			return w | 0xf00U;
		return (w & 0xc00U) == 0x400U ? w | 0x800U : w;
	case SH_A64_SYSTEM:
		if (lower)
			return SH_MARKER;
		/* The clone is synchronized to PoU at install, stores retire
		 * aliases. IC and TLBI still perform software invalidations. */
		if (sh_dc_maint(w))
			return 0xd503201fU;
		if (op == 0xd50b7520U)
			return sh_private_brk(SH_IC_BASE, rt);
		if (sh_tlbi_va(w))
			return sh_private_brk(SH_TLBI_BASE, rt);
		if (native_zva && op == 0xd50b7420U)
			return w;
		return SH_MARKER;
	case SH_A64_SYSREG:
		if ((w & 0xffdfffe0U) == 0xd51b4200U ||  /* NZCV */
		    (w & 0xffdfffc0U) == 0xd51b4400U)    /* FPCR, FPSR */
			return w;
		if (op == (lower ? 0xd53bd040U : 0xd538d080U))
			return sh_private_brk(SH_TLS_READ, rt);
		/* The gate checks the current window's UMA/privilege rule.
		 * Do not bake the EL0 access decision into the clone. */
		if (op == 0xd53b4220U)
			return sh_private_brk(SH_DAIF_READ, rt);
		if (op == 0xd51b4220U)
			return sh_private_brk(SH_DAIF_WRITE, rt);
		if (lower)
			return SH_MARKER;
		switch (op) {
		case 0xd5384240U: /* CurrentEL */
			return 0xd2800000U | (4U << 5) | rt;
		case 0xd53b00e0U: /* EL1 DCZID_EL0 */
			return 0xd2800000U | (SH_DCZID << 5) | rt;
		case 0xd53be040U:
			return sh_private_brk(SH_CNTVCT_READ, rt);
		case 0xd5381000U:
			return sh_private_brk(SH_SCTLR_READ, rt);
		case 0xd5384100U:
			return sh_private_brk(SH_SP_READ, rt);
		case 0xd5381040U: /* CPACR_EL1 */
			return sh_private_brk(SH_CPACR_READ, rt);
		case 0xd53800a0U: /* MPIDR_EL1 */
			return sh_private_brk(SH_MPIDR_READ, rt);
		case 0xd53bd040U: /* TPIDR_EL0 read from EL1 */
			return sh_private_brk(SH_USER_TLS_READ, rt);
		case 0xd53bd060U: /* TPIDRRO_EL0 */
			return sh_private_brk(SH_RO_TLS_READ, rt);
		case 0xd538d020U: /* CONTEXTIDR_EL1 */
			return sh_private_brk(SH_CONTEXT_READ, rt);
		}
		return SH_MARKER;
	case SH_A64_PSTATE:
		if ((w & 0xfffff0dfU) == 0xd50340dfU)
			return sh_private_brk(SH_DAIF_IMM, ((w >> 8) & 15) | ((w & 32) >> 1));
		return SH_MARKER;
	default:
		/* Includes LDTR/STTR, guest BRK (even private immediates),
		 * unsupported extensions, and every unallocated encoding. */
		return SH_MARKER;
	}
}

/* A zero guard rejects the entire prefix. A native guard is a subset of
 * one approved rule, with no operand-dependent checks. Bit 21 sends every
 * other prefix to the full decoder. The only shortcut on a miss produces
 * the same private marker as the INDIRECT action, never a native branch. */
static inline __u32 sh_rewrite(__u32 w, bool lower, bool native_zva)
{
	__u32 guard = sh_a64_guard[w >> 21];

	if (!(guard & ((w & 0x1fffffU) | 0x200000U)))
		return guard & 0x80000000U ? w : SH_MARKER;
	if ((w & 0xffdffc1fU) == 0xd61f0000U || (w & 0xfffffc1fU) == 0xd65f0000U)
		return sh_private_brk(w & (1U << 21) ? SH_BLR_BASE : SH_BR_BASE, (w >> 5) & 31);
	return sh_rewrite_full(w, lower, native_zva);
}

static inline void sh_scan_words(__u32 * __restrict dst, const __u32 * __restrict src,
				unsigned int count, bool lower, bool native_zva)
{
	unsigned int i;

	for (i = 0; i < count; ++i)
		dst[i] = sh_rewrite(src[i], lower, native_zva);
}
#endif
