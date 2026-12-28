// SPDX-License-Identifier: GPL-2.0-only
#include <linux/build_bug.h>
#include <linux/stddef.h>
#include "el1.h"
#include "a64_rewrite.h"

static_assert(offsetof(struct sh_exchange, root) == SH_TTBR);
static_assert(offsetof(struct sh_exchange, upper) == SH_UPPER);
static_assert(offsetof(struct sh_exchange, sp) == SH_SP);
static_assert(offsetof(struct sh_exchange, state) == SH_STATE);
static_assert(offsetof(struct sh_exchange, esr) == SH_ESR);
static_assert(offsetof(struct sh_exchange, far) == SH_FAR);
static_assert(offsetof(struct sh_exchange, fpen) == SH_FPEN);
static_assert(offsetof(struct sh_exchange, fast) == SH_FAST);
static_assert(offsetof(struct sh_exchange, align) == SH_GUEST_ALIGN);
#ifdef SH_TIMING
static_assert(offsetof(struct sh_exchange, ticks) == SH_TICKS);
#endif

enum sh_a64_action sh_hyp_decode(u32 word)
{
	return sh_a64_decode(word);
}

void sh_hyp_scan_words(u32 *dst, const u32 *src, unsigned int count,
		       bool lower, bool native_zva)
{
	sh_scan_words(dst, src, count, lower, native_zva);
}
