// SPDX-License-Identifier: GPL-2.0
/* Freestanding PID 1. No firmware, shell or libc required. */
#include <asm/unistd.h>
#include <linux/reboot.h>

typedef unsigned long u64;
struct ts { long sec, ns; };
static long call(long nr, long a, long b, long c)
{
	register long x0 asm("x0") = a, x1 asm("x1") = b, x2 asm("x2") = c;
	register long x3 asm("x3") = 0, x4 asm("x4") = 0, x8 asm("x8") = nr;
	asm volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8) : "memory", "cc");
	return x0;
}
#define SYS(n,a,b,c) call(__NR_##n, (long)(a), (long)(b), (long)(c))
#define SAY(s) SYS(write, 1, s, sizeof(s)-1)
#define CHECK(x) do { if (!(x)) { SAY("LAB FAIL " #x "\n"); return 1; } } while (0)

static void number(u64 v)
{
	char buf[24], *p = buf + sizeof(buf);
	*--p = '\n';
	do { *--p = '0' + v % 10; v /= 10; } while (v);
	SYS(write, 1, p, buf + sizeof(buf) - p);
}

static u64 now(void)
{
	struct ts t;
	if (SYS(clock_gettime, 1, &t, 0))
		return 0;
	return t.sec * 1000000000UL + t.ns;
}

static u64 counter(void)
{
	u64 v;
	asm volatile("isb; mrs %0, cntvct_el0" : "=r"(v) :: "memory");
	return v;
}

static int join(long pid)
{
	int status = -1;
	return pid > 0 && SYS(wait4, pid, &status, 0) == pid && !status;
}

static int test(void)
{
	u64 mask = 0, start, end, last, next, ticks, freq;
	long pids[8];
	struct ts delay = { 0, 1000000 };
	CHECK(SYS(getpid, 0, 0, 0) == 1);
	CHECK(SYS(sched_getaffinity, 0, sizeof(mask), &mask) > 0 && mask && mask <= 255);
	SAY("LAB mask="); number(mask);
	asm volatile("mrs %0, cntfrq_el0" : "=r"(freq));
	CHECK(freq == 24000000);
	start = now();
	for (int i = 0; i < 2048; i++)
		CHECK(SYS(getpid, 0, 0, 0) == 1);
	end = now(); CHECK(start && end > start);
	SAY("LAB getpid2048_ns="); number(end - start);
	start = now(); last = ticks = counter();
	for (int i = 0; i < 8192; i++) {
		next = counter(); CHECK(next >= last); last = next;
	}
	end = now(); CHECK(start && end > start && last > ticks);
	SAY("LAB cntvct8192_ns="); number(end - start);
	start = now();
	for (int i = 0; i < 8; i++)
		CHECK(!SYS(nanosleep, &delay, 0, 0));
	end = now(); CHECK(start && end >= start + 8000000);
	SAY("LAB sleep8x1ms_ns="); number(end - start);
	start = now();
	for (int i = 0; i < 8; i++) {
		u64 bit = 1UL << i;
		if (!(mask & bit)) continue;
		pids[i] = SYS(clone, 17, 0, 0);
		CHECK(pids[i] >= 0);
		if (!pids[i]) {
			unsigned int cpu = 99;
			int bad = SYS(sched_setaffinity, 0, sizeof(bit), &bit) != 0;
			for (int j = 0; j < 128; j++)
				bad |= SYS(getcpu, &cpu, 0, 0) != 0 || cpu != (unsigned)i;
			SYS(exit_group, bad, 0, 0);
			__builtin_unreachable();
		}
	}
	for (int i = 0; i < 8; i++)
		if (mask & (1UL << i)) CHECK(join(pids[i]));
	end = now(); CHECK(start && end > start);
	SAY("LAB fork_affinity_ns="); number(end - start);
#ifdef LAB_RECYCLE
	/* More address spaces than the advertised eight-bit ASID namespace.
	 * Keep a parent-owned page live; each child must break COW without
	 * corrupting its parent or seeing the previous child's private value. */
	static volatile u64 cookie __attribute__((aligned(4096)));
	start = now();
	for (u64 i = 1; i <= 288; ++i) {
		cookie = i;
		long child = SYS(clone, 17, 0, 0);
		if (!child) {
			int bad = cookie != i;
			cookie = ~i;
			bad |= cookie != ~i || SYS(getpid, 0, 0, 0) <= 1;
			SYS(exit_group, bad, 0, 0);
			__builtin_unreachable();
		}
		CHECK(join(child) && cookie == i);
	}
	end = now(); CHECK(start && end > start);
	SAY("LAB recycle288_ns="); number(end - start);
#endif
#ifdef LAB_BUSYBOX
	static const char *const args[] = { "/bin/busybox", "sh", "-c",
		"set -e; /bin/busybox uname -m; echo HengeLab >/tmp/check; read x </tmp/check; test \"$x\" = HengeLab", 0 };
	static const char *const env[] = { "PATH=/bin", 0 };
	long pid = SYS(clone, 17, 0, 0);
	if (!pid) {
		SYS(execve, args[0], args, env);
		SYS(exit_group, 127, 0, 0);
		__builtin_unreachable();
	}
	CHECK(join(pid)); SAY("LAB BusyBox OK\n");
#endif
	return 0;
}

void _start(void)
{
	if (!test()) SAY("LAB PASS\n");
	SYS(reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2, LINUX_REBOOT_CMD_POWER_OFF);
	__builtin_trap();
}
