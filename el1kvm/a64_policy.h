/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SH_A64_POLICY_H
#define SH_A64_POLICY_H

#include "a64_table.h"

/* Zero is the default action, including for all unmatched encodings. */
static inline enum sh_a64_action sh_a64_pattern(unsigned int w)
{
	unsigned int tag = sh_a64_root[w >> 22];

	while (tag >= 32)
		tag = sh_a64_nodes[(tag >> 5) - 1][(w >> (tag & 31)) & 15];
	return (enum sh_a64_action)tag;
}

/* Use the UNDEFINED alternative for constrained unpredictable overlaps.
 * Rn == 31 denotes SP, distinct from a data operand encoded as XZR.
 * Vector pairs have their own register bank, independent of the GPR base. */
static inline enum sh_a64_action sh_a64_decode(unsigned int w)
{
	enum sh_a64_action action = sh_a64_pattern(w);
	unsigned int rt = w & 31, rn = (w >> 5) & 31;
	unsigned int rt2 = (w >> 10) & 31, rs = (w >> 16) & 31;

	switch (action) {
	case SH_A64_WRITEBACK:
		if (rn != 31 && rn == rt)
			return SH_A64_UNDEF;
		break;
	case SH_A64_PAIR_LOAD:
	case SH_A64_FP_PAIR_LOAD:
		if (rt == rt2)
			return SH_A64_UNDEF;
		break;
	case SH_A64_PAIR_WB_LOAD:
	case SH_A64_PAIR_WB_STORE:
		if ((action == SH_A64_PAIR_WB_LOAD && rt == rt2) ||
		    (rn != 31 && (rn == rt || rn == rt2)))
			return SH_A64_UNDEF;
		break;
	case SH_A64_EXCL_STORE:
	case SH_A64_EXCL_PAIR_STORE:
		if (rs == rt || (rn != 31 && rs == rn) ||
		    (action == SH_A64_EXCL_PAIR_STORE && rs == rt2))
			return SH_A64_UNDEF;
		break;
	default:
		break;
	}
	return action;
}
#endif
