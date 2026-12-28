// SPDX-License-Identifier: GPL-2.0-only
/* Offline classification cost only. No KVM_RUN, I/O or guest time. */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include "../a64_policy.h"
#include "../a64_cache.h"

#define N 4096U
#define LOOPS 256U
#define SAMPLES 7U

static unsigned int words[N];
static struct sh_decode_cache cache;

__attribute__((noinline)) enum sh_a64_action sh_hyp_decode(unsigned int word)
{
	return sh_a64_decode(word);
}

static unsigned long long ns(void)
{
	struct timespec t;

	if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t))
		abort();
	return t.tv_sec * 1000000000ULL + t.tv_nsec;
}

static int compare(const void *a, const void *b)
{
	double x = *(const double *)a, y = *(const double *)b;

	return (x > y) - (x < y);
}

static void measure(const char *label)
{
	double times[2][SAMPLES];
	unsigned int expected = 0, hot = 0;

	for (unsigned int i = 0; i < N; ++i) {
		unsigned int word = words[i], slot = sh_decode_slot(word);
		enum sh_a64_action action = sh_hyp_decode(word);

		expected += action;
		hot += cache.slots[slot].action_plus_one && cache.slots[slot].word == word;
		if (sh_cached_decode(&cache, word) != action)
			abort();
	}
	for (unsigned int i = 0; i < 2 * SAMPLES; ++i) {
		unsigned int cached = (i ^ (i >> 1)) & 1, sum = 0;
		unsigned long long start = ns();

		for (unsigned int j = 0; j < LOOPS; ++j)
			for (unsigned int k = 0; k < N; ++k)
				sum += cached ? sh_cached_decode(&cache, words[k]) : sh_hyp_decode(words[k]);
		times[cached][i / 2] = (ns() - start) / (double)(N * LOOPS);
		if (sum != expected * LOOPS)
			abort();
	}
	for (unsigned int i = 0; i < 2; ++i)
		qsort(times[i], SAMPLES, sizeof(double), compare);
	printf("%s first-pass hits %.1f%%, uncached %.2f cached %.2f ns/word (median)\n",
	       label, 100.0 * hot / N, times[0][SAMPLES / 2], times[1][SAMPLES / 2]);
}

int main(void)
{
	static const unsigned int hot[] = {
		0xd5382000, 0xd5182001, 0xd53be042, 0xd53be023,
		0xd5384024, 0xd5184025, 0xd5384006, 0xd5184007,
		0xd53be328, 0xd51be329, 0xd518d08a, 0xd51bd04b,
		0xd69f03e0, 0xd50b742c, 0xd503205f, 0xd4000001,
	};
	unsigned int seed = 12345;

	for (unsigned int i = 0; i < N; ++i)
		words[i] = hot[i % (sizeof(hot) / sizeof(hot[0]))];
	measure("16 recurring words");
	for (unsigned int i = 0; i < N; ++i) {
		seed = seed * 1664525U + 1013904223U;
		words[i] = 0xd5380000U | (seed >> 13);
	}
	measure("MRS churn");
	for (unsigned int i = 1; i < N; i += 2)
		words[i] = words[i - 1];
	measure("paired MRS lookups");
	return 0;
}
