/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SH_A64_CACHE_H
#define SH_A64_CACHE_H

#include "a64_table.h"

/* Pure classification of the entire immutable instruction, including operand
 * constraints. No PC, backing, permissions or register values are memoized.
 * Only the vCPU's KVM_RUN owner accesses this zero-initialized cache. */
#define SH_DECODE_BITS 6
struct sh_decode_cache {
	struct {
		unsigned int word, action_plus_one;
	} slots[1U << SH_DECODE_BITS];
#ifdef SH_TIMING
	unsigned long long hits, misses;
#endif
};

enum sh_a64_action sh_hyp_decode(unsigned int word);

static inline unsigned int sh_decode_slot(unsigned int word)
{
	/* Mix system fields and Rt instead of indexing by the register alone. */
	return (word * 0x9e3779b1U) >> (32 - SH_DECODE_BITS);
}

static inline enum sh_a64_action sh_cached_decode(struct sh_decode_cache *cache, unsigned int word)
{
	unsigned int i = sh_decode_slot(word);
	unsigned int tag = cache->slots[i].action_plus_one;
	enum sh_a64_action action;

	/* Zero is empty; UNDEF and the all-zero word are both cacheable. */
	if (tag && cache->slots[i].word == word) {
#ifdef SH_TIMING
		cache->hits++;
#endif
		return (enum sh_a64_action)(tag - 1);
	}
	action = sh_hyp_decode(word);
	cache->slots[i].word = word;
	cache->slots[i].action_plus_one = (unsigned int)action + 1;
#ifdef SH_TIMING
	cache->misses++;
#endif
	return action;
}
#endif
