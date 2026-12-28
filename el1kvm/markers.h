/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SH_MARKERS_H
#define SH_MARKERS_H

/* Shared by the scanner, the transition page and the offline tests. */
#define SH_BR_BASE       0x600
#define SH_BLR_BASE      0x620
#define SH_IC_BASE       0x640
#define SH_DAIF_READ     0x660
#define SH_DAIF_WRITE    0x680
#define SH_DAIF_IMM      0x6a0
#define SH_TLBI_BASE     0x6c0
#define SH_CNTVCT_READ   0x6e0
/* 0x700..0x7ff form eight adjacent 32-register read families. */
#define SH_TLS_READ      0x700
#define SH_SP_READ       0x720
#define SH_SCTLR_READ    0x740
#define SH_CPACR_READ    0x760
#define SH_MPIDR_READ    0x780
#define SH_USER_TLS_READ 0x7a0
#define SH_RO_TLS_READ   0x7c0
#define SH_CONTEXT_READ  0x7e0
#define SH_LAST_MARKER   (SH_CONTEXT_READ + 31)
#define SH_MARKER   0xd42a6900U /* BRK with private immediate */
#endif
