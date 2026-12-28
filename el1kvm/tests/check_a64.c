// SPDX-License-Identifier: GPL-2.0-only
/* Exercise the exact C scanner. The test oracle uses a flat list of patterns
 * and a separate description of system fields and private immediates. */
#include <stdio.h>
#include <stdlib.h>
#include "../a64_rewrite.h"
#include "../vtee_route.h"
#include "../a64_cache.h"

struct rule {
	unsigned int mask, value;
	enum sh_a64_action action;
};
#include "a64_cases.inc"

static void expect(unsigned int w, unsigned int actual, unsigned int expected, const char *what)
{
	if (actual != expected) {
		fprintf(stderr, "%s at %08x got %08x expected %08x\n", what, w, actual, expected);
		exit(1);
	}
}

static enum sh_a64_action flat(unsigned int word)
{
	for (size_t i = 0; i < ARRAY_SIZE(rules); ++i)
		if ((word & rules[i].mask) == rules[i].value)
			return rules[i].action;
	return SH_A64_UNDEF;
}

static unsigned int marker(unsigned int imm, unsigned int reg)
{
	return 0xd4200000U | (imm << 5) | (reg << 5);
}

static unsigned int system_word(unsigned int w, int lower, int zva)
{
	unsigned int op = w >> 5, t = w % 32;
	unsigned int a = (w >> 16) & 7, n = (w >> 12) & 15, m = (w >> 8) & 15, b = op & 7;

	if (op == 0xd53b4200U >> 5 || op == 0xd51b4200U >> 5 || /* NZCV */
	    op == 0xd53b4400U >> 5 || op == 0xd51b4400U >> 5 ||
	    op == 0xd53b4420U >> 5 || op == 0xd51b4420U >> 5)
		return w;
	if (op == 0xd53b4220U >> 5)
		return marker(SH_DAIF_READ, t);
	if (op == 0xd51b4220U >> 5)
		return marker(SH_DAIF_WRITE, t);
	if (lower)
		return op == 0xd53bd040U >> 5 ? marker(SH_TLS_READ, t) : SH_MARKER;
	if ((w >> 19) == (0xd5080000U >> 19)) {
		if (!a && n == 8 && (m == 3 || m == 7) && (b % 2))
			return marker(SH_TLBI_BASE, t);
		if (n == 7 && b == 1) {
			if ((a == 3 && (m == 10 || m == 11 || m == 14)) || (!a && m == 6))
				return 0xd503201fU;
			if (a == 3 && m == 5)
				return marker(SH_IC_BASE, t);
			if (a == 3 && m == 4 && zva)
				return w;
		}
	}
	switch (op << 5) {
	case 0xd538d080: return marker(SH_TLS_READ, t);
	case 0xd5384240: case 0xd53b00e0: return 0xd2800080 | t;
	case 0xd53be040: return marker(SH_CNTVCT_READ, t);
	case 0xd5381000: return marker(SH_SCTLR_READ, t);
	case 0xd5384100: return marker(SH_SP_READ, t);
	case 0xd5381040: return marker(SH_CPACR_READ, t);
	case 0xd53800a0: return marker(SH_MPIDR_READ, t);
	case 0xd53bd040: return marker(SH_USER_TLS_READ, t);
	case 0xd53bd060: return marker(SH_RO_TLS_READ, t);
	case 0xd538d020: return marker(SH_CONTEXT_READ, t);
	default: return SH_MARKER;
	}
}

static unsigned int reference(unsigned int w, enum sh_a64_action action, int lower, int zva)
{
	switch (action) {
	case SH_A64_SCALAR: case SH_A64_DIRECT: case SH_A64_MEMORY:
	case SH_A64_FP: case SH_A64_FP_MEMORY: case SH_A64_WRITEBACK: case SH_A64_PAIR_LOAD:
	case SH_A64_PAIR_WB_LOAD: case SH_A64_PAIR_WB_STORE: case SH_A64_FP_PAIR_LOAD:
	case SH_A64_EXCL_STORE: case SH_A64_EXCL_PAIR_STORE:
		return w;
	case SH_A64_INDIRECT:
		return marker(w >> 16 == 0xd63f ? SH_BLR_BASE : SH_BR_BASE, (w >> 5) % 32);
	case SH_A64_HINT:
		return (w >> 5) % 128 == 20 ? 0xd503229f : 0xd503201f;
	case SH_A64_BARRIER:
		if ((w & 255) == 0xdf)
			return 0xd5033fdf;
		if ((w & 255) == 0x5f)
			return w;
		if (((w >> 8) & 3) == 0)
			return w | 0xf00;
		return ((w >> 10) & 3) == 1 ? w + 0x800 : w;
	case SH_A64_PSTATE:
		if (w >> 12 == 0xd5034 && ((w >> 5) % 8) >= 6)
			return marker(SH_DAIF_IMM, ((w >> 8) % 16) + (((w >> 5) % 2) * 16));
		return SH_MARKER;
	case SH_A64_SYSTEM: case SH_A64_SYSREG:
		return system_word(w, lower, zva);
	default:
		return SH_MARKER;
	}
}

static unsigned long long checks;
static struct sh_decode_cache cache;
static unsigned int decodes;

enum sh_a64_action sh_hyp_decode(unsigned int word)
{
	decodes++;
	return sh_a64_decode(word);
}

static void check_cache(void)
{
	struct sh_decode_cache a = { 0 }, b = { 0 };
	unsigned int mrs = 0xd5380012U; /* MRS X18, MIDR_EL1 */

	expect(mrs, sh_decode_slot(mrs), sh_decode_slot(0), "collision fixture");
	expect(0, sh_cached_decode(&a, 0), SH_A64_UNDEF, "cold zero");
	expect(0, sh_cached_decode(&a, 0), SH_A64_UNDEF, "cached UNDEF");
	expect(0, decodes, 1, "zero miss then hit");
	expect(mrs, sh_cached_decode(&a, mrs), SH_A64_SYSREG, "replace UNDEF");
	expect(mrs, sh_cached_decode(&b, mrs), SH_A64_SYSREG, "independent vCPU");
	expect(0, sh_cached_decode(&a, 0), SH_A64_UNDEF, "replace SYSREG");
	expect(mrs, sh_cached_decode(&b, mrs), SH_A64_SYSREG, "second vCPU retained");
	expect(mrs, decodes, 4, "collision misses");
#ifdef SH_TIMING
	expect(mrs, a.hits + b.hits, 2, "timing hits");
	expect(mrs, a.misses + b.misses, decodes, "timing misses");
#endif
	puts("PASS A64 decode cache: cold zero, UNDEF, full-word collision and private vCPU state");
}

static void verify(unsigned int w, enum sh_a64_action a)
{
	unsigned int t = w % 32, base = (w >> 5) % 32, t2 = (w >> 10) % 32, status = (w >> 16) % 32;
	bool wb = a == SH_A64_WRITEBACK || a == SH_A64_PAIR_WB_LOAD || a == SH_A64_PAIR_WB_STORE;
	bool pair = a == SH_A64_PAIR_LOAD || a == SH_A64_PAIR_WB_LOAD || a == SH_A64_FP_PAIR_LOAD;
	bool excl = a == SH_A64_EXCL_STORE || a == SH_A64_EXCL_PAIR_STORE;

	expect(w, sh_a64_pattern(w), a, "pattern");
	if ((pair && t == t2) || (wb && base < 31 && (t == base || (a != SH_A64_WRITEBACK && t2 == base))) ||
	    (excl && (status == t || (base < 31 && status == base) || (a == SH_A64_EXCL_PAIR_STORE && status == t2))))
		a = SH_A64_UNDEF;
	expect(w, sh_a64_decode(w), a, "operands");
	expect(w, sh_cached_decode(&cache, w), a, "cache lookup");
	expect(w, sh_cached_decode(&cache, w), a, "cache hit");
	for (int lower = 0; lower < 2; ++lower)
		for (int zva = 0; zva < 2; ++zva)
			expect(w, sh_rewrite(w, lower, zva), reference(w, a, lower, zva), "rewrite");
	checks++;
}

int main(int argc, char **argv)
{
	unsigned int seed = 0xa64;

	check_cache();
	/* Enumerate decoder ABI order independently of the routing switch.
	 * The default must also reject values outside the generated profile. */
	const enum sh_vtee_route routes[] = {
		SH_VTEE_REJECT, SH_VTEE_REJECT, SH_VTEE_REJECT, SH_VTEE_REJECT,
		SH_VTEE_REJECT, SH_VTEE_REJECT, SH_VTEE_REJECT, SH_VTEE_REJECT,
		SH_VTEE_REJECT, SH_VTEE_REJECT, SH_VTEE_REJECT, SH_VTEE_REJECT,
		SH_VTEE_REJECT, SH_VTEE_TRANSFER, SH_VTEE_BRANCH, SH_VTEE_REJECT,
		SH_VTEE_REJECT, SH_VTEE_WAIT_EVENT, SH_VTEE_EXCEPTION, SH_VTEE_PLATFORM,
		SH_VTEE_EXCEPTION, SH_VTEE_EXCEPTION, SH_VTEE_REGISTERS, SH_VTEE_MAINTENANCE,
		SH_VTEE_REGISTERS, SH_VTEE_PLATFORM, SH_VTEE_WAIT_EVENT, SH_VTEE_INTEGER,
	};
	_Static_assert(ARRAY_SIZE(routes) == ARRAY_SIZE(volume), "every decode action needs a route test");
	for (size_t i = 0; i < ARRAY_SIZE(routes); i++)
		expect(i, sh_vtee_marker_route(i), routes[i], "vTEE detached marker route");
	expect(255, sh_vtee_marker_route(255), SH_VTEE_REJECT, "unknown marker route");
	puts("PASS vTEE marker routes for every decoder action and unknown action");

	for (size_t i = 0; i < ARRAY_SIZE(rules); ++i) {
		struct rule r = rules[i];
		unsigned int w = r.value;

		verify(w, r.action);
		verify(w | ~r.mask, r.action);
		for (unsigned int j = 0; j < 32; ++j) {
			unsigned int neighbor = w ^ (1U << j);

			verify(neighbor, flat(neighbor));
			seed = seed * 1664525U + 1013904223U;
			verify(w | (seed & ~r.mask), r.action);
		}
		/* The register fields are independent of offsets. */
		if (r.action >= SH_A64_WRITEBACK && r.action <= SH_A64_EXCL_PAIR_STORE) {
			unsigned int fields = ~r.mask & 0x3ff;

			if (r.action != SH_A64_WRITEBACK && r.action != SH_A64_EXCL_STORE)
				fields |= 0x7c00;
			if (r.action == SH_A64_EXCL_STORE || r.action == SH_A64_EXCL_PAIR_STORE)
				fields |= 0x1f0000;
			expect(w, fields & r.mask, 0, "free register fields");
			for (unsigned int x = fields; x; x = (x - 1) & fields)
				verify(w | x, r.action);
		} else if (r.action >= SH_A64_INDIRECT) {
			for (unsigned int x = ~r.mask; x; x = (x - 1) & ~r.mask)
				verify(w | x, r.action);
		}
	}
	for (size_t i = 0; i < ARRAY_SIZE(disabled); ++i)
		verify(disabled[i], flat(disabled[i]));
	for (unsigned int i = 0; i < 128; ++i)
		verify(0xd503201f | i << 5, i == 2 || i == 3 ? SH_A64_WAIT :
		       i == 4 || i == 5 ? SH_A64_EVENT : SH_A64_HINT);
	printf("PASS %zu rules, %llu scanner inputs, 4 EL/ZVA variants, all register overlaps and system fields\n",
	       ARRAY_SIZE(rules), checks);
	if (argc == 2 && !strcmp(argv[1], "--exhaustive")) {
		unsigned long long seen[ARRAY_SIZE(volume)] = { 0 };

		/* The fast path is independent of EL and ZVA. Compare the
		 * actual page loop against the original full policy, word by
		 * word. All EL/ZVA-dependent system fields are tested above. */
		unsigned int input[1024], output[1024];

		for (unsigned long long base = 0; base < 1ULL << 32; base += ARRAY_SIZE(input)) {
			for (size_t i = 0; i < ARRAY_SIZE(input); i++)
				input[i] = base + i;
			sh_scan_words(output, input, ARRAY_SIZE(input), false, true);
			for (size_t i = 0; i < ARRAY_SIZE(input); i++) {
				unsigned int w = input[i];

				seen[sh_a64_decode(w)]++;
				expect(w, output[i], sh_rewrite_full(w, false, true), "page scan");
			}
		}
		for (size_t i = 0; i < ARRAY_SIZE(volume); ++i) {
			if (seen[i] != volume[i]) {
				fprintf(stderr, "action %zu got %llu expected %llu\n", i, seen[i], volume[i]);
				return 1;
			}
		}
		printf("PASS all 4294967296 C decode results counted and page rewrites matched, %llu UNDEF after operand checks\n", seen[0]);
	}
	return 0;
}
