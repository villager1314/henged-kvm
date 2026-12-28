// SPDX-License-Identifier: GPL-2.0
/* Offline differential report for a restricted direct-permission profile.
 * Compile as one translation unit so the real static helpers are exercised. */
#include <stdio.h>
#include "../memory.c"

/* Bit sets for privileged read/write and unprivileged read/write. */
enum { PR = 1, PW = 2, UR = 4, UW = 8 };
static unsigned int expected(unsigned int ap, unsigned int apt, unsigned int xn,
                             unsigned int xnt, bool wxn, bool lower)
{
    static const unsigned int leaf[] = { PR|PW, PR|PW|UR|UW, PR, PR|UR };
    static const unsigned int parent[] = { PR|PW|UR|UW, PR|PW, PR|UR, PR };
    unsigned int rw = leaf[ap] & parent[apt];
    bool r = rw & (lower ? UR : PR), w = rw & (lower ? UW : PW);
    bool x = !((xn | xnt) & (lower ? 2 : 1)) && (lower || !(rw & UW));
    return (r << 1) | (w << 2) | (x && !(wxn && w));
}

int main(void)
{
    static struct sh_cpu cpu;
    unsigned int delta[2][3] = {0}, extra = 0, cases = 0;
    static const enum sh_access access[] = { SH_FETCH, SH_LOAD, SH_STORE };
    for (unsigned int i = 0; i < 1024; i++) {
        unsigned int ap = i & 3, apt = (i >> 2) & 3;
        unsigned int xn = (i >> 4) & 3, xnt = (i >> 6) & 3;
        bool wxn = i & 256, lower = i & 512;
        unsigned int want = expected(ap, apt, xn, xnt, wxn, lower);
        __u64 desc = 3ULL | (1ULL << 10) | ((__u64)ap << 6) | ((__u64)xn << 53);
        __u64 table = ((__u64)apt << 61) | ((__u64)xnt << 59);
        cpu.core.regs.pstate = lower ? PSR_MODE_EL0t : PSR_MODE_EL1h;
        cpu.sys.sctlr = wxn ? (1ULL << 19) : 0;
        for (unsigned int j = 0; j < 3; j++) {
            bool got = sh_access_allowed(&cpu, access[j], desc, table, false);
            bool ref = (want >> j) & 1;
            delta[lower][j] += got != ref;
            extra += got && !ref;
            cases++;
        }
    }
    printf("cases=%u extra_allow=%u\n", cases, extra);
    for (int i = 0; i < 2; i++)
        printf("EL%d differences: fetch=%u load=%u store=%u\n", 1-i,
               delta[i][0], delta[i][1], delta[i][2]);
    /* An observed difference is not a pass. */
    return delta[0][0] || delta[0][1] || delta[0][2] ||
           delta[1][0] || delta[1][1] || delta[1][2];
}
