/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SH_VTEE_ROUTE_H
#define SH_VTEE_ROUTE_H

#include "a64_policy.h"

/* Entry after detaching the gate. A route names the owner of completion,
 * not a grant or a promise of fast handling. Native instructions cannot
 * retire through this path; an unexpected marker fails closed. */
enum sh_vtee_route {
	SH_VTEE_REJECT = 0,
	SH_VTEE_TRANSFER,
	SH_VTEE_BRANCH,
	SH_VTEE_INTEGER,
	SH_VTEE_REGISTERS,
	SH_VTEE_MAINTENANCE,
	SH_VTEE_EXCEPTION,
	SH_VTEE_WAIT_EVENT,
	SH_VTEE_PLATFORM,
};

static inline enum sh_vtee_route sh_vtee_marker_route(enum sh_a64_action action)
{
	switch (action) {
	case SH_A64_USER:
		return SH_VTEE_TRANSFER;
	case SH_A64_INDIRECT:
		return SH_VTEE_BRANCH;
	case SH_A64_CRC32:
		return SH_VTEE_INTEGER;
	case SH_A64_SYSREG:
	case SH_A64_PSTATE:
		return SH_VTEE_REGISTERS;
	case SH_A64_SYSTEM:
		return SH_VTEE_MAINTENANCE;
	case SH_A64_ERET:
	case SH_A64_BRK:
	case SH_A64_SVC:
		return SH_VTEE_EXCEPTION;
	case SH_A64_WAIT:
	case SH_A64_EVENT:
		return SH_VTEE_WAIT_EVENT;
	case SH_A64_HVC:
	case SH_A64_SMC:
		return SH_VTEE_PLATFORM;
	default:
		return SH_VTEE_REJECT;
	}
}
#endif
