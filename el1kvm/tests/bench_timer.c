// SPDX-License-Identifier: GPL-2.0-only
/* Build with timer.c as a separate translation unit, no LTO.
 * Offline timer helper costs only; this is not a KVM_RUN benchmark. */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include "uaccess.h"
#include "../uapi.h"

static __u64 now(clockid_t id)
{
	struct timespec t;

	if (clock_gettime(id, &t))
		abort();
	return t.tv_sec * 1000000000ULL + t.tv_nsec;
}

__u64 sh_test_time_ns(void)
{
	return now(CLOCK_MONOTONIC);
}

int main(void)
{
	const unsigned int n = 500000;
	const __u64 start = 1234567890000000ULL;
	struct sh_clock clock = { 0 };
	struct sh_cpu cpu = { .clock = &clock };
	__u64 begin, value = 0, sum = 0;

	cpu.core.regs.pstate = PSR_MODE_EL1h;
	cpu.vtimer.ctl = 1;
	cpu.vtimer.cval = start / 125 * 3 + 36000;
	begin = now(CLOCK_THREAD_CPUTIME_ID);
	for (unsigned int i = 0; i < n; ++i)
		sum += sh_timer_deadline_ns(&cpu, start + i, start + i + 2000000);
	if (sum != n * (start + 1500000)) {
		fprintf(stderr, "unexpected deadline sum %llu, first %llu\n", sum,
			sh_timer_deadline_ns(&cpu, start, start + 2000000));
		return 1;
	}
	printf("deadline %.3f\n", (now(CLOCK_THREAD_CPUTIME_ID) - begin) / (double)n);
	cpu.vtimer.cval = ~0ULL;
	begin = now(CLOCK_THREAD_CPUTIME_ID);
	for (unsigned int i = 0; i < n; ++i)
		if (sh_timer_levels(&cpu))
			return 2;
	printf("levels %.3f\n", (now(CLOCK_THREAD_CPUTIME_ID) - begin) / (double)n);
	begin = now(CLOCK_THREAD_CPUTIME_ID);
	for (unsigned int i = 0; i < n; ++i) {
		value = i;
		if (sh_timer_reg(NULL, &cpu, KVM_REG_ARM_TIMER_CVAL, true, &value, false) ||
		    sh_timer_reg(NULL, &cpu, KVM_REG_ARM_TIMER_CVAL, false, &value, false) || value != i)
			return 3;
	}
	printf("cval %.3f\n", (now(CLOCK_THREAD_CPUTIME_ID) - begin) / (2.0 * n));
	begin = now(CLOCK_THREAD_CPUTIME_ID);
	for (unsigned int i = 0; i < n; ++i)
		if (sh_timer_reg(NULL, &cpu, ARM64_SYS_REG(3, 3, 14, 0, 2), false, &value, true))
			return 4;
	printf("cntvct %.3f\n", (now(CLOCK_THREAD_CPUTIME_ID) - begin) / (double)n);
	return 0;
}
