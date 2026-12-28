// SPDX-License-Identifier: GPL-2.0
/* Freestanding /dev/kvm checks. Only the test initramfs builds the PID 1 code. */
#include <stddef.h>
#include <asm/unistd.h>
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/kvm.h>
#include <linux/mman.h>
#include <linux/reboot.h>
#include <linux/utsname.h>
#include <linux/stat.h>
#ifndef SH_DEVICE
#include <generated/utsrelease.h>
#else
#include <linux/perf_event.h>
#endif

#if SH_NATIVE
#include "../crc32_cases.h"
#endif

#define PAGE 4096UL
#define RAM 0x400000UL
#define DEVICE 0x10000000UL
#define CORE(member) (KVM_REG_ARM64 | KVM_REG_ARM_CORE | KVM_REG_SIZE_U64 | \
		      KVM_REG_ARM_CORE_REG(member))

static long sys6(long nr, long a, long b, long c, long d, long e, long f)
{
	register long x0 asm("x0") = a, x1 asm("x1") = b, x2 asm("x2") = c;
	register long x3 asm("x3") = d, x4 asm("x4") = e, x5 asm("x5") = f;
	register long x8 asm("x8") = nr;

	asm volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4),
		     "r"(x5), "r"(x8) : "memory", "cc");
	return x0;
}
#define SYS(name, a, b, c) sys6(__NR_##name, (long)(a), (long)(b), (long)(c), 0, 0, 0)
#define IO(fd, cmd, ptr) SYS(ioctl, fd, cmd, ptr)
#define OPEN(name, mode) SYS(openat, AT_FDCWD, name, mode)
#define CLOSE(fd) CHECK(SYS(close, fd, 0, 0), 0)

static int equal(const char *a, const char *b)
{
	while (*a && *a == *b)
		a++, b++;
	return *a == *b;
}

static void print(const char *s)
{
	unsigned long n = 0;

	while (s[n])
		n++;
	SYS(write, 1, s, n);
}

static void number(long n)
{
	char buf[24], *s = buf + sizeof(buf);
	unsigned long v = n < 0 ? 0UL - n : (unsigned long)n;

	*--s = 0;
	do {
		*--s = '0' + v % 10;
		v /= 10;
	} while (v);
	if (n < 0)
		*--s = '-';
	print(s);
}

static __attribute__((noreturn)) void finish(void)
{
#ifndef SH_DEVICE
	SYS(reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2, LINUX_REBOOT_CMD_POWER_OFF);
#endif
	SYS(exit_group, 1, 0, 0);
	__builtin_unreachable();
}

static __attribute__((noreturn)) void fail(int line, const char *expr, long got)
{
	print("FAIL el1kvm Linux test line ");
	number(line);
	print("  ");
	print(expr);
	print(" returned ");
	number(got);
	print("\n");
	finish();
}
#define CHECK(expr, expected) do { long result_ = (long)(expr); \
	if (result_ != (long)(expected)) fail(__LINE__, #expr, result_); } while (0)
#define FD(expr) ({ long fd_ = (expr); if (fd_ < 0) fail(__LINE__, #expr, fd_); (int)fd_; })

static void set_reg(int fd, __u64 id, __u64 value)
{
	struct kvm_one_reg reg = { .id = id, .addr = (unsigned long)&value };

	CHECK(IO(fd, KVM_SET_ONE_REG, &reg), 0);
}

static __u64 get_reg(int fd, __u64 id)
{
	__u64 value;
	struct kvm_one_reg reg = { .id = id, .addr = (unsigned long)&value };

	CHECK(IO(fd, KVM_GET_ONE_REG, &reg), 0);
	return value;
}

static long pread_at(int fd, void *p, unsigned long size, unsigned long offset)
{
	return sys6(__NR_pread64, fd, (long)p, size, offset, 0, 0);
}

static __u64 read_metric(int fd, const char *name, int optional)
{
	struct kvm_stats_header h;
	struct kvm_stats_desc desc;
	char key[64];
	__u64 value;

	CHECK(pread_at(fd, &h, sizeof(h), 0), sizeof(h));
	CHECK(h.name_size && h.name_size <= sizeof(key) && h.num_desc <= 128, 1);
	for (unsigned int i = 0; i < h.num_desc; i++) {
		unsigned long offset = h.desc_offset + i * (sizeof(desc) + h.name_size);

		CHECK(pread_at(fd, &desc, sizeof(desc), offset), sizeof(desc));
		CHECK(pread_at(fd, key, h.name_size, offset + sizeof(desc)), h.name_size);
		CHECK(key[h.name_size - 1], 0);
		if (!equal(key, name))
			continue;
		CHECK(desc.size, 1);
		CHECK(pread_at(fd, &value, sizeof(value), h.data_offset + desc.offset), sizeof(value));
		return value;
	}
	if (optional)
		return ~0ULL;
	fail(__LINE__, name, -ENOENT);
}

static __u64 metric(int fd, const char *name)
{
	return read_metric(fd, name, 0);
}

static void check_owner(int vm, int cpu)
{
	long pid = SYS(clone, 17 /* SIGCHLD */, 0, 0);
	int status;

	if (!pid) {
		int ok = IO(vm, KVM_CHECK_EXTENSION, KVM_CAP_ONE_REG) == -EIO &&
			 IO(cpu, KVM_RUN, 0) == -EIO;

		SYS(exit_group, !ok, 0, 0);
		__builtin_unreachable();
	}
	CHECK(pid > 0, 1);
	CHECK(SYS(wait4, pid, &status, 0), pid);
	CHECK(status, 0);
}

#ifdef SH_DEVICE
/* Use common ARM64 KVM ioctls only. Emit observations, not backend-specific
 * assertions, so the same guest can be compared on an EL2 host. */
static void parity_value(const char *key, long value)
{
	print(" ");
	print(key);
	print("=");
	number(value);
}

__attribute__((noreturn)) void instruction_parity(void)
{
	const unsigned long size = 65536;
	const __u64 vbar = ARM64_SYS_REG(3, 0, 12, 0, 0);
	const __u64 esr = ARM64_SYS_REG(3, 0, 5, 2, 0);
	const __u64 far = ARM64_SYS_REG(3, 0, 6, 0, 0);
	const __u64 spsr = CORE(spsr[KVM_SPSR_EL1]);
	const __u64 elr = CORE(elr_el1);
	const __u32 terminal = 0xf90000a0; /* STR X0, [X5] -> MMIO */
	static const struct {
		const char *name;
		__u32 word;
		unsigned int mode, delta;
	} cases[] = {
		{ "hvc", 0xd41fffe2, 5, 0 },
		{ "smc", 0xd4000023, 5, 0 },
		{ "eret-valid", 0xd69f03e0, 5, 0 },
		{ "eret-invalid-mode", 0xd69f03e0, 9, 0 },
		{ "eret-unaligned", 0xd69f03e0, 5, 2 },
		{ "eret-unaligned-el1t", 0xd69f03e0, 4, 2 },
		{ "eret-unaligned-el0", 0xd69f03e0, 0, 2 },
		{ "eret-invalid-unaligned", 0xd69f03e0, 9, 2 },
	};
	int dev = FD(OPEN("/dev/kvm", O_RDWR | O_CLOEXEC));
	long map_size = IO(dev, KVM_GET_VCPU_MMAP_SIZE, 0);

	CHECK(IO(dev, KVM_GET_API_VERSION, 0), 12);
	CHECK(IO(dev, KVM_CHECK_EXTENSION, KVM_CAP_ARM_PSCI_0_2) > 0, 1);
	CHECK(map_size >= (long)sizeof(struct kvm_run), 1);
	for (unsigned int i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
		struct kvm_vcpu_init init = { 0 };
		int vm = FD(IO(dev, KVM_CREATE_VM, 0));
		int cpu = FD(IO(vm, KVM_CREATE_VCPU, 0));
		struct kvm_run *run = (void *)sys6(__NR_mmap, 0, map_size, PROT_READ | PROT_WRITE,
						 MAP_SHARED, cpu, 0);
		__u32 *ram = (void *)sys6(__NR_mmap, 0, size, PROT_READ | PROT_WRITE,
					 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		struct kvm_userspace_memory_region region = {
			.slot = 0, .guest_phys_addr = RAM, .memory_size = size,
			.userspace_addr = (unsigned long)ram,
		};
		long ret;

		CHECK((long)run > 0 && (long)ram > 0, 1);
		CHECK(IO(vm, KVM_ARM_PREFERRED_TARGET, &init), 0);
		init.features[0] |= 1U << KVM_ARM_VCPU_PSCI_0_2;
		CHECK(IO(cpu, KVM_ARM_VCPU_INIT, &init), 0);
		CHECK(IO(vm, KVM_SET_USER_MEMORY_REGION, &region), 0);
		ram[0] = cases[i].word;
		ram[1] = terminal;
		ram[0x100 / 4] = terminal;
		for (unsigned int off = 0x800; off < 0x1000; off += 0x80)
			ram[off / 4] = terminal;
		set_reg(cpu, CORE(regs.pc), RAM);
		set_reg(cpu, CORE(regs.pstate), 0xa00003c5);
		set_reg(cpu, CORE(regs.regs[0]), 0x80000000);
		set_reg(cpu, CORE(regs.regs[1]), 7);
		set_reg(cpu, CORE(regs.regs[5]), DEVICE);
		set_reg(cpu, vbar, RAM + 0x800);
		set_reg(cpu, esr, 0);
		set_reg(cpu, far, 0);
		set_reg(cpu, spsr, 0x40000200 | cases[i].mode);
		set_reg(cpu, elr, RAM + 0x100 + cases[i].delta);
		/* These probes never wait; EAGAIN can only be a host retry.
		 * Bound retries and log the last result if progress stops. */
		for (unsigned int retry = 0; retry < 16; retry++) {
			ret = IO(cpu, KVM_RUN, 0);
			if (ret != -EINTR && ret != -EAGAIN)
				break;
		}

		print("instruction-parity ");
		print(cases[i].name);
		parity_value("run", ret);
		if (!ret) {
			parity_value("exit", run->exit_reason);
			if (run->exit_reason == KVM_EXIT_MMIO) {
				parity_value("mmio_addr", run->mmio.phys_addr);
				parity_value("mmio_write", run->mmio.is_write);
			}
		}
		parity_value("pc", get_reg(cpu, CORE(regs.pc)));
		parity_value("pstate", get_reg(cpu, CORE(regs.pstate)));
		parity_value("x0", get_reg(cpu, CORE(regs.regs[0])));
		parity_value("x1", get_reg(cpu, CORE(regs.regs[1])));
		parity_value("esr", get_reg(cpu, esr));
		parity_value("far", get_reg(cpu, far));
		parity_value("elr", get_reg(cpu, elr));
		parity_value("spsr", get_reg(cpu, spsr));
		print("\n");
		CHECK(SYS(munmap, run, map_size, 0), 0);
		CHECK(SYS(munmap, ram, size, 0), 0);
		CLOSE(cpu);
		CLOSE(vm);
	}
	CLOSE(dev);
	SYS(exit_group, 0, 0, 0);
	__builtin_unreachable();
}
#endif

/* Only retry an expired EL1 time slice. WFI is a separate, checked exit. */
static unsigned int slices;

static long run_until_exit(int cpu, int stats)
{
	long ret;

	for (;;) {
#if SH_NATIVE && defined(SH_DEVICE)
		extern long sh_checked_run(int fd, unsigned long cmd, unsigned int *bad);
		unsigned int bad = ~0U;

		ret = sh_checked_run(cpu, KVM_RUN, &bad);
		CHECK(bad, 0); /* Host TLS, FPCR/FPSR and both halves of Q31. */
#else
		ret = IO(cpu, KVM_RUN, 0);
#endif
#if SH_NATIVE
		if (ret == -EAGAIN && metric(stats, "el1_timeslices") == slices + 1) {
			print("KVM_RUN slice ended at offset ");
			number(get_reg(cpu, CORE(regs.pc)) - RAM);
			print(" entries ");
			number(metric(stats, "el1_entries"));
			print(" fetches ");
			number(metric(stats, "el1_fetch_faults"));
			print(" data faults ");
			number(metric(stats, "el1_data_faults"));
			print("\n");
			CHECK(++slices <= 16, 1);
			continue;
		}
#else
		(void)stats;
#endif
		return ret;
	}
}

static void exercise(void)
{
	extern const __u32 payload[10];
	__u32 *ram = (void *)sys6(__NR_mmap, 0, 2 * PAGE, PROT_READ | PROT_WRITE,
				  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	struct kvm_userspace_memory_region region = {
		.flags = KVM_MEM_LOG_DIRTY_PAGES, .guest_phys_addr = RAM,
		.userspace_addr = (unsigned long)ram, .memory_size = 2 * PAGE,
	};
	struct kvm_vcpu_init init;
	struct kvm_irq_level irq = { .irq = KVM_ARM_IRQ_CPU_IRQ, .level = 1 };
	__u64 bits, count;
	struct kvm_dirty_log log = { .dirty_bitmap = &bits };
	struct kvm_ioeventfd event = { .flags = KVM_IOEVENTFD_FLAG_DATAMATCH,
		.datamatch = 12, .addr = DEVICE + 4, .len = 4 };
	struct kvm_run *run;
	int dev, vm, cpu, stats;

	if ((long)ram < 0)
		fail(__LINE__, "RAM mmap", (long)ram);
	dev = FD(OPEN("/dev/kvm", O_RDWR | O_CLOEXEC));
	CHECK(IO(dev, KVM_GET_API_VERSION, 0), 12);
	CHECK(IO(dev, KVM_GET_VCPU_MMAP_SIZE, 0), PAGE);
	vm = FD(IO(dev, KVM_CREATE_VM, 0));
	CLOSE(dev);
	CHECK(IO(vm, KVM_ARM_PREFERRED_TARGET, &init), 0);
	init.features[0] = 1U << KVM_ARM_VCPU_PSCI_0_2;
	cpu = FD(IO(vm, KVM_CREATE_VCPU, 0));
	CHECK(IO(cpu, KVM_ARM_VCPU_INIT, &init), 0);
	stats = FD(IO(cpu, KVM_GET_STATS_FD, 0));
	run = (void *)sys6(__NR_mmap, 0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, cpu, 0);
	if ((long)run < 0)
		fail(__LINE__, "mmap", (long)run);
	check_owner(vm, cpu);
	for (unsigned int i = 0; i < sizeof(payload) / 4; i++)
		ram[i] = payload[i];
	CHECK(IO(vm, KVM_SET_USER_MEMORY_REGION, &region), 0);
	event.fd = FD(SYS(eventfd2, 0, O_NONBLOCK | O_CLOEXEC, 0));
	CHECK(IO(vm, KVM_IOEVENTFD, &event), 0);
	set_reg(cpu, CORE(regs.pc), RAM);
	set_reg(cpu, CORE(regs.regs[0]), 5);
	set_reg(cpu, CORE(regs.regs[1]), DEVICE);
	set_reg(cpu, CORE(regs.regs[3]), RAM + PAGE);
	CHECK(run_until_exit(cpu, stats), 0);
	CHECK(run->exit_reason, KVM_EXIT_MMIO);
	CHECK(run->mmio.phys_addr, DEVICE + 8);
	CHECK(run->mmio.len, 4);
	CHECK(run->mmio.is_write, 0);
	CHECK(SYS(read, event.fd, &count, sizeof(count)), sizeof(count));
	CHECK(count, 1);
	event.flags |= KVM_IOEVENTFD_FLAG_DEASSIGN;
	CHECK(IO(vm, KVM_IOEVENTFD, &event), 0);
	CLOSE(event.fd);
	run->mmio.data[0] = 0x34;
	run->mmio.data[1] = 0x12;
	run->immediate_exit = 1;
	CHECK(IO(cpu, KVM_RUN, 0), -EINTR);
	CHECK(get_reg(cpu, CORE(regs.regs[2])), 0x1234);
	CHECK(get_reg(cpu, CORE(regs.pc)), RAM + 12);
	run->immediate_exit = 0;
	CHECK(run_until_exit(cpu, stats), 0);
	CHECK(run->exit_reason, KVM_EXIT_MMIO);
	CHECK(run->mmio.phys_addr, DEVICE + 12);
	CHECK(run->mmio.is_write, 1);
	CHECK(run->mmio.len, 4);
	CHECK(run->mmio.data[0] | run->mmio.data[1] << 8, 0x1235);
	CHECK(ram[PAGE / 4 + 1], 0x1235);
	CHECK(IO(vm, KVM_GET_DIRTY_LOG, &log), 0);
	CHECK(bits, 2);
	CHECK(IO(vm, KVM_GET_DIRTY_LOG, &log), 0);
	CHECK(bits, 0);
	CHECK(run_until_exit(cpu, stats), -EAGAIN);
	CHECK(metric(stats, "wfi_exit_stat"), 1);
	CHECK(get_reg(cpu, CORE(regs.pc)), RAM + 28);
	/* The WFI page is pinned and executable. Replace the HVA without
	 * changing memslots, PC or any register, then resume on the new bytes. */
#if SH_NATIVE
	{
		extern const __u32 replacement[4];

		CHECK(metric(stats, "el1_host_invalidations"), 0);
		CHECK(sys6(__NR_mmap, (long)ram, PAGE, PROT_READ | PROT_WRITE,
			   MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0), ram);
		for (unsigned int i = 0; i < sizeof(replacement) / 4; i++)
			ram[7 + i] = replacement[i];
	}
#endif
	CHECK(IO(vm, KVM_IRQ_LINE, &irq), 0);
	CLOSE(vm);
	CHECK(run_until_exit(cpu, stats), 0);
	CHECK(run->exit_reason, KVM_EXIT_SYSTEM_EVENT);
	CHECK(run->system_event.type, KVM_SYSTEM_EVENT_SHUTDOWN);
#if SH_NATIVE
	CHECK(get_reg(cpu, CORE(regs.regs[4])), 0x5a7e);
	CHECK(metric(stats, "el1_host_invalidations"), 1);
	print("PASS el1kvm live code remap at unchanged HVA, GPA and PC\n");
#endif
	CLOSE(cpu);
	CHECK(run->system_event.type, KVM_SYSTEM_EVENT_SHUTDOWN);
	CHECK(SYS(munmap, run, PAGE, 0), 0);
#if SH_NATIVE
	CHECK(metric(stats, "el1_entries") > 0, 1);
	CHECK(metric(stats, "el1_code_pages"), 2);
	CHECK(metric(stats, "el1_sys_traps"), 2);
#else
	CHECK(metric(stats, "instructions"), 10);
#endif
	CHECK(metric(stats, "run_calls"), 5 + slices);
	CHECK(metric(stats, "mmio_exit_kernel"), 1);
	CHECK(metric(stats, "mmio_exit_user"), 2);
	CHECK(metric(stats, "system_events"), 1);
	CLOSE(stats);
	CHECK(SYS(munmap, ram, 2 * PAGE, 0), 0);
	print("PASS el1kvm real ioctl, mmap, mm ownership, IOEVENTFD, MMIO, dirty RAM, WFI, PSCI and stats\n");
}

#if SH_NATIVE
/* Hold two views warm across bitmap ioctls. A real MMIO exit advances
 * the loop without resetting either vCPU or invalidating its mappings. */
struct dirty_cpu {
	int fd, stats;
	struct kvm_run *run;
	__u64 fetch, maps, auto_fetch, auto_maps;
};

static void dirty_pair(struct dirty_cpu *cpus)
{
	for (int i = 0; i < 2; ++i) {
		struct dirty_cpu *c = &cpus[i];

		slices = metric(c->stats, "el1_timeslices");
		CHECK(run_until_exit(c->fd, c->stats), 0);
		CHECK(c->run->exit_reason, KVM_EXIT_MMIO);
		CHECK(c->run->mmio.phys_addr, DEVICE);
		CHECK(c->run->mmio.is_write, 1);
		CHECK(c->run->mmio.len, 8);
		CHECK(c->run->mmio.data[0], i + 1);
	}
}

static void dirty_bits(int vm, __u64 first, __u64 tail, __u64 alias)
{
	__u64 bits[2];
	struct kvm_dirty_log log = { .dirty_bitmap = bits };

	CHECK(IO(vm, KVM_GET_DIRTY_LOG, &log), 0);
	CHECK(bits[0], first);
	CHECK(bits[1], tail);
	log.slot = 1;
	CHECK(IO(vm, KVM_GET_DIRTY_LOG, &log), 0);
	CHECK(bits[0], alias);
}

static void exercise_dirty(void)
{
	extern const __u32 dirty_loop[5];
	struct dirty_cpu cpus[2];
	__u64 empty_tables;
	int stats;
	struct kvm_vcpu_init init;
	static struct kvm_enable_cap cap = { .cap = KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2,
		.args = { KVM_DIRTY_LOG_MANUAL_PROTECT_ENABLE | KVM_DIRTY_LOG_INITIALLY_SET } };
	__u64 mask[2] = { ~0ULL, ~0ULL };
	struct kvm_clear_dirty_log clear = { .num_pages = 67, .dirty_bitmap = mask };
	struct kvm_dirty_log bad = { 0 };
	__u32 *ram = (void *)sys6(__NR_mmap, 0, 67 * PAGE, PROT_READ | PROT_WRITE,
				 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	struct kvm_userspace_memory_region slot = { .guest_phys_addr = RAM,
		.userspace_addr = (unsigned long)ram, .memory_size = 67 * PAGE, .flags = KVM_MEM_LOG_DIRTY_PAGES };
	int dev = FD(OPEN("/dev/kvm", O_RDWR | O_CLOEXEC)), vm = FD(IO(dev, KVM_CREATE_VM, 0));

	CLOSE(dev);
	CHECK((long)ram >= 0, 1);
	for (int i = 0; i < 5; ++i)
		ram[i] = dirty_loop[i];
	CHECK(IO(vm, KVM_ENABLE_CAP, &cap), 0);
	CHECK(IO(vm, KVM_SET_USER_MEMORY_REGION, &slot), 0);
	slot.slot = 1;
	slot.guest_phys_addr = RAM + 128 * PAGE;
	slot.userspace_addr += 65 * PAGE;
	slot.memory_size = PAGE;
	CHECK(IO(vm, KVM_SET_USER_MEMORY_REGION, &slot), 0);
	dirty_bits(vm, ~0ULL, 7, 1);
	CHECK(IO(vm, KVM_CLEAR_DIRTY_LOG, &clear), 0);
	clear.slot = 1;
	clear.num_pages = 1;
	CHECK(IO(vm, KVM_CLEAR_DIRTY_LOG, &clear), 0);
	dirty_bits(vm, 0, 0, 0);
	CHECK(IO(vm, KVM_ARM_PREFERRED_TARGET, &init), 0);
	for (int i = 0; i < 2; ++i) {
		struct dirty_cpu *c = &cpus[i];
		int fd = FD(IO(vm, KVM_CREATE_VCPU, i));

		CHECK(IO(fd, KVM_ARM_VCPU_INIT, &init), 0);
		c->fd = fd;
		c->stats = FD(IO(fd, KVM_GET_STATS_FD, 0));
		c->run = (void *)sys6(__NR_mmap, 0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
		CHECK((long)c->run >= 0, 1);
		set_reg(fd, CORE(regs.pc), RAM);
		set_reg(fd, CORE(regs.regs[0]), RAM + 65 * PAGE);
		set_reg(fd, CORE(regs.regs[1]), slot.guest_phys_addr);
		set_reg(fd, CORE(regs.regs[2]), RAM + 66 * PAGE);
		set_reg(fd, CORE(regs.regs[3]), i + 1);
		set_reg(fd, CORE(regs.regs[4]), DEVICE);
	}
	stats = FD(IO(vm, KVM_GET_STATS_FD, 0));
	empty_tables = metric(stats, "el1_pt_pages");
	CHECK(empty_tables > 0, 1);
	CHECK(metric(stats, "el1_pinned_pages"), 0);
	CHECK(metric(stats, "el1_ghost_pages"), 0);
	dirty_pair(cpus);
	CHECK(ram[65 * PAGE / 4], 2);
	CHECK(ram[66 * PAGE / 4], 2);
	dirty_bits(vm, 0, 6, 1);
	dirty_bits(vm, 0, 6, 1);
	clear.slot = 0;
	clear.first_page = 64;
	clear.num_pages = 3;
	clear.dirty_bitmap = NULL;
	CHECK(IO(vm, KVM_CLEAR_DIRTY_LOG, &clear), -EFAULT);
	clear.dirty_bitmap = mask;
	mask[0] = ~7ULL; /* ignored tail bits */
	CHECK(IO(vm, KVM_CLEAR_DIRTY_LOG, &clear), 0);
	dirty_bits(vm, 0, 6, 1);
	dirty_pair(cpus);
	mask[0] |= 2; /* only page 65, including every writable alias */
	CHECK(IO(vm, KVM_CLEAR_DIRTY_LOG, &clear), 0);
	dirty_bits(vm, 0, 4, 1);
	dirty_pair(cpus);
	dirty_bits(vm, 0, 6, 1);
	cap.args[0] = 0;
	CHECK(IO(vm, KVM_ENABLE_CAP, &cap), 0);
	CHECK(IO(vm, KVM_GET_DIRTY_LOG, &bad), -EFAULT);
	for (int i = 0; i < 2; ++i) {
		cpus[i].fetch = metric(cpus[i].stats, "el1_fetch_faults");
		cpus[i].maps = metric(cpus[i].stats, "el1_ram_maps");
	}
	for (int pass = 0; pass < 16; pass++) {
		dirty_bits(vm, 0, 6, 1);
		dirty_bits(vm, 0, 0, 0);
		dirty_pair(cpus);
	}
	dirty_bits(vm, 0, 6, 1);
	for (int i = 0; i < 2; ++i) {
		struct dirty_cpu *c = &cpus[i];

		c->auto_fetch = metric(c->stats, "el1_fetch_faults") - c->fetch;
		c->auto_maps = metric(c->stats, "el1_ram_maps") - c->maps;
		print("CPU"); number(i);
		print(" manual fetch="); number(c->fetch);
		print(" maps="); number(c->maps);
		print(", 16 auto rounds +fetch="); number(c->auto_fetch);
		print(" +maps="); number(c->auto_maps); print("\n");
		CHECK(SYS(munmap, c->run, PAGE, 0), 0);
		CLOSE(c->stats);
		CLOSE(c->fd);
	}
	/* Two GPAs alias one page. Two vCPUs share one code pair. */
	CHECK(metric(stats, "el1_pinned_pages"), 3);
	CHECK(metric(stats, "el1_ghost_pages"), 2);
	CHECK(metric(stats, "el1_pt_pages") > empty_tables, 1);
	slot.memory_size = 0;
	CHECK(IO(vm, KVM_SET_USER_MEMORY_REGION, &slot), 0);
	CHECK(metric(stats, "el1_pinned_pages"), 0);
	CHECK(metric(stats, "el1_ghost_pages"), 0);
	CHECK(metric(stats, "el1_pt_pages"), empty_tables);
	CLOSE(stats);
	CLOSE(vm);
	CHECK(SYS(munmap, ram, 67 * PAGE, 0), 0);
	slices = 0;
	for (int i = 0; i < 2; ++i) {
		CHECK(cpus[i].fetch, 1);
		CHECK(cpus[i].maps, 3 + 2);
		CHECK(cpus[i].auto_fetch, 0);
		CHECK(cpus[i].auto_maps, 16 * 3);
	}
	print("PASS el1kvm selective dirty reprotection, aliases, partial tail, failed copies and retained code\n");
}

/* Prime with an independent register, overwrite it, then repeat with
 * only Rt naming the target. Other GPRs name unrelated VPNs outside
 * the cached TLBI interval. Check the entire register bank on exit. */
static void exercise_maintenance(int vm, int cpu, int stats, struct kvm_vcpu_init *init,
				 __u32 *ram, struct kvm_run *run)
{
	struct kvm_userspace_memory_region zero = {
		.slot = 3, .guest_phys_addr = 0, .memory_size = PAGE,
		.userspace_addr = (unsigned long)ram + 2 * PAGE,
	};

	CHECK(IO(vm, KVM_SET_USER_MEMORY_REGION, &zero), 0);
	for (unsigned int kind = 0; kind < 2; ++kind) {
		const char *hit = kind ? "el1_fast_tlbi" : "el1_fast_ic";
		const char *miss = kind ? "el1_sys_tlbi" : "el1_sys_ic";
		__u32 op = kind ? 0xd5088760 : 0xd50b7520; /* VAAE1 / IVAU */

		for (unsigned int rt = 0; rt <= 31; ++rt) {
			unsigned int prime = (rt + 7) % 31, device = (rt + 5) % 31;
			__u64 regs[31], target = rt == 31 ? 0 : RAM + 2 * PAGE;
			__u64 fast = metric(stats, hit), slow = metric(stats, miss);

			CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
			if (kind)
				target >>= 12;
			for (unsigned int i = 0; i < 31; ++i) {
				regs[i] = i == rt || i == prime ? target :
					i == device ? DEVICE : (i + 8ULL) << 21;
				set_reg(cpu, CORE(regs.regs[i]), regs[i]);
			}
			ram[0] = op | prime;
			ram[1] = 0xd2800000 | (0x7000 << 5) | prime; /* MOV Xprime,#0x7000 */
			regs[prime] = 0x7000;
			for (unsigned int i = 2; i < 34; ++i)
				ram[i] = op | rt;
			ram[34] = 0xf900001f | (device << 5); /* STR XZR,[Xdevice] */
			set_reg(cpu, CORE(regs.pc), RAM);
			set_reg(cpu, CORE(regs.pstate), 0xb00003c5U);
			CHECK(run_until_exit(cpu, stats), 0);
			CHECK(run->exit_reason, KVM_EXIT_MMIO);
			CHECK(run->mmio.phys_addr, DEVICE);
			CHECK(run->mmio.is_write, 1);
			CHECK(get_reg(cpu, CORE(regs.pc)), RAM + 34 * 4);
			CHECK(get_reg(cpu, CORE(regs.pstate)), 0xb00003c5U);
			for (unsigned int i = 0; i < 31; ++i)
				CHECK(get_reg(cpu, CORE(regs.regs[i])), regs[i]);
			fast = metric(stats, hit) - fast;
			slow = metric(stats, miss) - slow;
			CHECK(fast + slow, 33);
			CHECK(fast >= 28 && slow >= 1, 1); /* allow physical interrupts */
		}
	}
	CHECK(metric(stats, "emulation_failures"), 0);
	print("PASS el1kvm IC and TLBI X0-X30, XZR, all GPRs, NZCV, hits and misses\n");
}

static void exercise_ic(void)
{
	extern const __u32 ic_driver[], ic_driver_end[], ic_functions[5];
	__u32 *ram = (void *)sys6(__NR_mmap, 0, 3 * PAGE, PROT_READ | PROT_WRITE,
				  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	struct kvm_userspace_memory_region region = {
		.guest_phys_addr = RAM, .userspace_addr = (unsigned long)ram, .memory_size = 3 * PAGE,
	};
	struct kvm_vcpu_init init;
	struct kvm_run *run;
	int dev, vm, cpu, stats;

	CHECK((long)ram >= 0, 1);
	slices = 0;
	dev = FD(OPEN("/dev/kvm", O_RDWR | O_CLOEXEC));
	vm = FD(IO(dev, KVM_CREATE_VM, 0));
	CLOSE(dev);
	CHECK(IO(vm, KVM_ARM_PREFERRED_TARGET, &init), 0);
	init.features[0] = 1U << KVM_ARM_VCPU_PSCI_0_2;
	cpu = FD(IO(vm, KVM_CREATE_VCPU, 0));
	CHECK(IO(cpu, KVM_ARM_VCPU_INIT, &init), 0);
	stats = FD(IO(cpu, KVM_GET_STATS_FD, 0));
	run = (void *)sys6(__NR_mmap, 0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, cpu, 0);
	CHECK((long)run >= 0, 1);
	CHECK((unsigned long)ic_driver_end - (unsigned long)ic_driver <= PAGE, 1);
	for (unsigned int i = 0; i < ((unsigned long)ic_driver_end - (unsigned long)ic_driver) / 4; i++)
		ram[i] = ic_driver[i];
	ram[PAGE / 4] = ic_functions[0];
	ram[PAGE / 4 + 1] = ic_functions[1];
	CHECK(IO(vm, KVM_SET_USER_MEMORY_REGION, &region), 0);
	region.userspace_addr += PAGE;
	region.memory_size = PAGE;
	for (region.slot = 1; region.slot <= 2; region.slot++) {
		region.guest_phys_addr = RAM + (2 + region.slot) * PAGE;
		CHECK(IO(vm, KVM_SET_USER_MEMORY_REGION, &region), 0);
	}
	set_reg(cpu, CORE(regs.pc), RAM);
	set_reg(cpu, CORE(regs.regs[0]), RAM + 2 * PAGE);
	set_reg(cpu, CORE(regs.regs[1]), RAM + 2 * PAGE + 64);
	set_reg(cpu, CORE(regs.regs[2]), RAM + PAGE);
	set_reg(cpu, CORE(regs.regs[3]), RAM + 3 * PAGE);
	set_reg(cpu, CORE(regs.regs[4]), RAM + 4 * PAGE);
	set_reg(cpu, CORE(regs.regs[5]), DEVICE);
	set_reg(cpu, CORE(regs.regs[10]), ic_functions[4]);
	for (unsigned int i = 0; i < 2; i++) {
		CHECK(run_until_exit(cpu, stats), 0);
		CHECK(run->exit_reason, KVM_EXIT_MMIO);
		CHECK(run->mmio.phys_addr, DEVICE);
		CHECK(run->mmio.is_write, 1);
		CHECK(run->mmio.len, 4);
		CHECK(run->mmio.data[0], 22 * (i + 1));
		CHECK(get_reg(cpu, CORE(regs.regs[0])), RAM + 2 * PAGE);
		CHECK(get_reg(cpu, CORE(regs.regs[1])), RAM + 2 * PAGE + 64);
		ram[PAGE / 4] = ic_functions[2 + i];
	}
	CHECK(run_until_exit(cpu, stats), 0);
	CHECK(run->exit_reason, KVM_EXIT_SYSTEM_EVENT);
	CHECK(run->system_event.type, KVM_SYSTEM_EVENT_SHUTDOWN);
	CHECK(get_reg(cpu, CORE(regs.regs[8])), 66);
	CHECK(get_reg(cpu, CORE(regs.regs[11])), 88);
	CHECK(ram[PAGE / 4], ic_functions[4]);
	CHECK(metric(stats, "el1_ic_reloads"), 2);
	CHECK(metric(stats, "el1_code_writes"), 1);
	CHECK(metric(stats, "el1_fast_ic") > 0, 1);
	CHECK(metric(stats, "el1_fast_ic") + metric(stats, "el1_sys_ic"), 69);
	CHECK(metric(stats, "el1_fast_tlbi") + metric(stats, "el1_sys_tlbi"), 2);
	CHECK(metric(stats, "el1_sys_tlbi") >= 1, 1);
	CHECK(metric(stats, "el1_fast_indirect"), 16);
	CHECK(metric(stats, "el1_host_invalidations"), 0);
	exercise_maintenance(vm, cpu, stats, &init, ram, run);
	CHECK(SYS(munmap, run, PAGE, 0), 0);
	CLOSE(stats);
	CLOSE(cpu);
	CLOSE(vm);
	CHECK(SYS(munmap, ram, 3 * PAGE, 0), 0);
	print("PASS el1kvm IC IVAU / IALLU, in-place VMM writes and guest stores across three GPAs\n");
}

static int tlbi_sample(int cpu, int stats, int vmstats, struct kvm_vcpu_init *init, __u64 *ram, __u64 va)
{
	__u64 stores = read_metric(vmstats, "el1_gpt_str", 1);
	extern const __u32 tlbi_driver[], tlbi_driver_end[];
	unsigned long len = (unsigned long)tlbi_driver_end - (unsigned long)tlbi_driver;
	__u64 operand = 0xa55a000000000000ULL | (((va >> 12) + 2) & ((1ULL << 44) - 1));
	__u64 slow = metric(stats, "el1_sys_tlbi"), fast = metric(stats, "el1_fast_tlbi");
	__u64 data = metric(stats, "el1_data_faults");
	__u64 invalidations = metric(stats, "el1_host_invalidations");
	__u64 events = metric(stats, "system_events");
	__u64 mrs = metric(stats, "el1_fast_mrs"), slow_mrs = metric(stats, "el1_sys_mrs");

	CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
	CHECK(len < PAGE, 1);
	for (unsigned int i = 0; i < len / 4; ++i)
		((__u32 *)ram)[3 * PAGE / 4 + i] = tlbi_driver[i];
	ram[1025] = ram[1028] = RAM + 4 * PAGE + 0x703;
	ram[1029] = RAM + 2 * PAGE + 0x703;
	ram[2048] = 0x1111;
	ram[2560] = 0x2222;
	set_reg(cpu, ARM64_SYS_REG(3, 0, 10, 2, 0), 0xff);
	set_reg(cpu, ARM64_SYS_REG(3, 0, 2, 0, 1), RAM);
	set_reg(cpu, ARM64_SYS_REG(3, 0, 2, 0, 2), 0x32b5593519ULL);
	set_reg(cpu, ARM64_SYS_REG(3, 0, 1, 0, 0), 1);
	set_reg(cpu, CORE(regs.pc), va);
	set_reg(cpu, CORE(regs.regs[1]), operand);
	set_reg(cpu, CORE(regs.regs[2]), va);
	set_reg(cpu, CORE(regs.regs[3]), va + 5 * PAGE);
	set_reg(cpu, CORE(regs.regs[4]), RAM + 5 * PAGE + 0x703);
	set_reg(cpu, CORE(regs.regs[6]), RAM);
	CHECK(run_until_exit(cpu, stats), 0);
	CHECK(get_reg(cpu, CORE(regs.regs[8])), 0x1111);
	CHECK(get_reg(cpu, CORE(regs.regs[9])), 0x2222);
	CHECK(get_reg(cpu, CORE(regs.regs[10])), 0x2222);
	CHECK(get_reg(cpu, CORE(regs.regs[11])), 0x2222);
	CHECK(get_reg(cpu, CORE(regs.regs[13])), 1); /* NZCV */
	CHECK(get_reg(cpu, CORE(regs.regs[14])), operand + 1);
	CHECK(get_reg(cpu, CORE(regs.regs[15])), operand);
	CHECK(get_reg(cpu, CORE(regs.regs[16])), 1);
	CHECK(get_reg(cpu, CORE(regs.regs[30])), operand + 2);
	data = metric(stats, "el1_data_faults") - data;
	invalidations = metric(stats, "el1_host_invalidations") - invalidations;
	fast = metric(stats, "el1_fast_tlbi") - fast;
	slow = metric(stats, "el1_sys_tlbi") - slow;
	mrs = metric(stats, "el1_fast_mrs") - mrs;
	slow_mrs = metric(stats, "el1_sys_mrs") - slow_mrs;
	/* Allow physical interrupts to split a run. Sharing a counter would
	 * force every alternating pair down the slow path. */
	CHECK(fast > 135 && mrs > 135, 1);
	CHECK(fast + slow, 6 + 273 + 4 + 1);
	CHECK(mrs + slow_mrs, 270);
	CHECK(metric(stats, "el1_fast_ic"), 0);
	CHECK(metric(stats, "system_events") - events, 1);
	CHECK(metric(stats, "emulation_failures"), 0);
	/* A host invalidation can evict both aliases independently of TLBI.
	 * Keep all architectural checks above, but require a clean sample
	 * to establish the exact number of guest-induced refaults. */
	if (invalidations) {
		print("TLBI sample: host invalidations=");
		number(invalidations);
		print(" data faults=");
		number(data);
		print("\n");
		return 0;
	}
	/* tlbi_driver writes two descriptors twice. The checked path must
	 * fault four times instead of granting a writable page on fault one. */
	if (stores != ~0ULL) {
		CHECK(metric(vmstats, "el1_gpt_str") - stores, 4);
		CHECK(data, 9);
	} else {
		CHECK(data, 6);
	}
	return 1;
}

static void exercise_tlbi(int vm, int cpu, int stats, struct kvm_vcpu_init *init, __u64 *ram, __u64 va)
{
	int vmstats = FD(IO(vm, KVM_GET_STATS_FD, 0));

	if (!tlbi_sample(cpu, stats, vmstats, init, ram, va))
		CHECK(tlbi_sample(cpu, stats, vmstats, init, ram, va), 1);
	CLOSE(vmstats);
	print("PASS el1kvm TLBI across inactive roots, range bounds, guest PTE replacement, refault, NZCV and counts\n");
}

static void exercise_at(int cpu, int stats, struct kvm_vcpu_init *init, __u64 *ram, __u64 va)
{
	extern const __u32 policy_at[], policy_at_end[];
	const __u64 par = ARM64_SYS_REG(3, 0, 7, 4, 0);
	const __u64 wb = 0xff00000000404980ULL, ro = 0x81f;
	const __u64 dev = 0x0400000010000900ULL, nc = 0x4400000000404900ULL;
	const __u64 off = 0x10000900ULL;
	const __u64 user_va = (va & 0x00ffffffffffffffULL) | 0x9c00000000001078ULL;
	const struct {
		__u64 sctlr, addr, leaf, results[4];
	} cases[] = {
		{ 0, DEVICE + 8, 0, { off, off, off, off } },
		{ 0, 1ULL << 40, 0, { 0x801, 0x801, 0x801, 0x801 } },
		{ 5, va + PAGE, 0x404703, { wb, wb, ro, ro } },
		{ 5, va + PAGE, 0x4047c3, { wb, ro, wb, ro } },
		{ 5, user_va, 0x404743, { wb, wb, wb, wb } },
		{ 5, va + PAGE, 0x404383, { 0x817, 0x817, 0x817, 0x817 } },
		{ 5, va + PAGE, 0, { 0x80f, 0x80f, 0x80f, 0x80f } },
		{ 1, va + PAGE, 0x404743, { nc, nc, nc, nc } },
		{ 5, va + PAGE, DEVICE | 0x747, { dev, dev, dev, dev } },
	};
	const unsigned int count = sizeof(cases) / sizeof(*cases);
	unsigned long len = (unsigned long)policy_at_end - (unsigned long)policy_at;
	__u64 faults = metric(stats, "stage1_faults"), dc = metric(stats, "el1_sys_dc");
	__u64 data = metric(stats, "el1_data_faults"), old = ram[2048];

	CHECK(len > 0 && !(len % 4) && len < PAGE, 1);
	for (unsigned int i = 0; i < len / 4; ++i)
		((__u32 *)ram)[3 * PAGE / 4 + i] = policy_at[i];
	for (unsigned int i = 0; i < count; ++i) {
		__u64 pc = cases[i].sctlr ? va : RAM + 3 * PAGE;
		__u64 state = 0xa00003c4U | (i & 1);

		CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
		ram[1025] = cases[i].leaf;
		set_reg(cpu, ARM64_SYS_REG(3, 0, 2, 0, 1), RAM);
		set_reg(cpu, ARM64_SYS_REG(3, 0, 2, 0, 2), 0x72b5593519ULL);
		set_reg(cpu, ARM64_SYS_REG(3, 0, 1, 0, 0), cases[i].sctlr);
		set_reg(cpu, ARM64_SYS_REG(3, 0, 10, 2, 0), 0x04ff);
		set_reg(cpu, ARM64_SYS_REG(3, 0, 5, 2, 0), 0x1234);
		set_reg(cpu, ARM64_SYS_REG(3, 0, 6, 0, 0), 0x5678);
		set_reg(cpu, CORE(elr_el1), 0x7890);
		set_reg(cpu, CORE(spsr[KVM_SPSR_EL1]), 0x3c5);
		set_reg(cpu, CORE(regs.pstate), state);
		set_reg(cpu, CORE(regs.pc), pc);
		set_reg(cpu, CORE(regs.regs[1]), cases[i].addr);
		set_reg(cpu, CORE(regs.regs[8]), 0xc0001fc0U); /* last L1 set and way */
		set_reg(cpu, CORE(regs.regs[9]), 0x40000040U);
		set_reg(cpu, par, ~0ULL);
		CHECK(run_until_exit(cpu, stats), -EAGAIN);
		CHECK(get_reg(cpu, CORE(regs.pc)), pc + len);
		CHECK(get_reg(cpu, CORE(regs.pstate)), state);
		CHECK(get_reg(cpu, CORE(regs.regs[1])), cases[i].addr);
		for (unsigned int j = 0; j < 4; ++j)
			CHECK(get_reg(cpu, CORE(regs.regs[4 + j])), cases[i].results[j]);
		CHECK(get_reg(cpu, par), cases[i].results[3]);
		CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 5, 2, 0)), 0x1234);
		CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 6, 0, 0)), 0x5678);
		CHECK(get_reg(cpu, CORE(elr_el1)), 0x7890);
		CHECK(get_reg(cpu, CORE(spsr[KVM_SPSR_EL1])), 0x3c5);
		CHECK(ram[1025], cases[i].leaf);
		CHECK(ram[2048], old);
	}
	CHECK(metric(stats, "stage1_faults"), faults);
	CHECK(metric(stats, "el1_data_faults"), data);
	CHECK(metric(stats, "el1_sys_dc"), dc + 3 * count);
	CHECK(metric(stats, "emulation_failures"), 0);
	print("PASS el1kvm AT S1E0/1 R/W, PAR, MMU off, TTBR1, TBI, AP/AF, MMIO and synthetic DC ISW/CSW/CISW\n");
}

static void exercise_abort_matrix(int cpu, int stats, struct kvm_vcpu_init *init,
				  __u64 *ram, __u64 va)
{
	const __u64 data = RAM + 4 * PAGE, target = va + PAGE;
	const __u64 state = 0xa00003c5, initial = 0x0123456789abcdefULL, value = 0x9876543210fedcbaULL;
	const __u32 load = 0xf8408c24, store = 0xf8008c24; /* LDR/STR X4, [X1, #8]! */
	const __u32 io = 0xf9000424, branch = 0xd61f0020; /* STR X4, [X1, #8]; BR X1 */
	const __u32 wfi = 0xd503207f;
	static const __u32 no_fault = 0;
	const struct {
		__u32 word, syndrome;
		__u64 pte;
	} cases[] = {
		{ load,   0x96000007, 0 },
		{ store,  0x96000047, 0 },
		{ store,  0x9600004b, data | 0x383 }, /* AF=0 and RO: AF wins. */
		{ store,  0x9600004f, data | 0x783 }, /* AF=1, RO. */
		{ load,   no_fault,   data | 0x783 },
		{ store,  no_fault,   data | 0x703 },
		{ branch, 0x86000007, 0 },
		{ branch, 0x8600000f, data | 0x703 | (1ULL << 53) }, /* PXN. */
		{ branch, no_fault,   data | 0x783 },
		{ io,     0x9600004f, DEVICE | 0x787 }, /* Denied MMIO never exits to VMM. */
		{ io,     no_fault,   DEVICE | 0x707 },
	};
	__u32 *code = (__u32 *)((char *)ram + 3 * PAGE);
	struct kvm_run *run = (void *)sys6(__NR_mmap, 0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, cpu, 0);

	CHECK((long)run >= 0, 1);
	for (unsigned int i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
		__u32 word = cases[i].word, syndrome = cases[i].syndrome;
		int mmio = word == io && !syndrome, writeback = !syndrome && (word == load || word == store);

		CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
		ram[1025] = cases[i].pte;
		ram[2048] = wfi;
		ram[2049] = initial;
		code[0] = word;
		code[1] = code[0xa00 / 4] = wfi;
		set_reg(cpu, ARM64_SYS_REG(3, 0, 2, 0, 1), RAM);
		set_reg(cpu, ARM64_SYS_REG(3, 0, 2, 0, 2), 0x32b5593519ULL);
		set_reg(cpu, ARM64_SYS_REG(3, 0, 1, 0, 0), 5);
		set_reg(cpu, ARM64_SYS_REG(3, 0, 10, 2, 0), 0x04ff);
		set_reg(cpu, ARM64_SYS_REG(3, 0, 12, 0, 0), va + 0x800);
		set_reg(cpu, CORE(regs.pstate), state);
		set_reg(cpu, CORE(regs.pc), va);
		set_reg(cpu, CORE(regs.regs[1]), target);
		set_reg(cpu, CORE(regs.regs[4]), value);
		CHECK(run_until_exit(cpu, stats), mmio ? 0 : -EAGAIN);
		if (mmio) {
			CHECK(run->exit_reason, KVM_EXIT_MMIO);
			CHECK(run->mmio.phys_addr, DEVICE + 8);
			CHECK(run->mmio.is_write, 1);
			CHECK(run->mmio.len, 8);
			for (unsigned int j = 0; j < 8; j++)
				CHECK(run->mmio.data[j], (value >> (8 * j)) & 0xff);
		} else {
			CHECK(run->exit_reason, KVM_EXIT_UNKNOWN);
			CHECK(get_reg(cpu, CORE(regs.pc)), syndrome ? va + 0xa04 :
			      word == branch ? target + 4 : va + 8);
		}
		CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 5, 2, 0)), syndrome);
		if (syndrome) {
			CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 6, 0, 0)), target + (word == branch ? 0 : 8));
			CHECK(get_reg(cpu, CORE(elr_el1)), word == branch ? target : va);
			CHECK(get_reg(cpu, CORE(spsr[KVM_SPSR_EL1])), state);
		}
		CHECK(get_reg(cpu, CORE(regs.regs[1])), target + (writeback ? 8 : 0));
		CHECK(get_reg(cpu, CORE(regs.regs[4])), word == load && !syndrome ? initial : value);
		CHECK(ram[2049], word == store && !syndrome ? value : initial);
	}
	CHECK(SYS(munmap, run, PAGE, 0), 0);
	print("PASS el1kvm translation/AF/AP/PXN priority, FAR/ELR/SPSR, writeback and MMIO boundary\n");
}

static void exercise_abort_retry(int cpu, int stats, struct kvm_vcpu_init *init,
				 __u64 *ram, __u64 va)
{
	extern const __u32 retry_load[], retry_load_end[], retry_store[], retry_store_end[];
	extern const __u32 retry_warm_store[], retry_warm_fault[], retry_warm_store_end[];
	extern const __u32 retry_abort_vector[], retry_abort_vector_end[];
	const __u64 data = RAM + 4 * PAGE, nx = (3ULL << 53);
	const __u64 initial = 0x0123456789abcdefULL, value = 0x9876543210fedcbaULL;
	const __u64 guard = 0x5566778899aabbccULL;
	const struct {
		const __u32 *start, *end, *fault;
		unsigned int flags, iss, store;
	} cases[] = {
		{ retry_load, retry_load_end, retry_load, 0, 0x07, 0 },
		{ retry_store, retry_store_end, retry_store, 0, 0x47, 1 },
		{ retry_store, retry_store_end, retry_store, 0x383, 0x4b, 1 },
		{ retry_warm_store, retry_warm_store_end, retry_warm_fault, 0x783, 0x4f, 1 },
	};
	__u32 *code = (__u32 *)((char *)ram + 3 * PAGE);
	__u64 *log = ram + 5 * PAGE / sizeof(*ram);
	unsigned long vec_len = (unsigned long)retry_abort_vector_end - (unsigned long)retry_abort_vector;
	struct kvm_run *run = (void *)sys6(__NR_mmap, 0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, cpu, 0);

	const unsigned int modes[] = { 0, 0, 4, 5 }; /* EL0 TTBR0, EL0 TTBR1, EL1t, EL1h. */

	CHECK((long)run >= 0, 1);
	CHECK(vec_len > 0 && vec_len <= 0x80 && !(vec_len & 3), 1);
	ram[0] = RAM + PAGE + 3; /* Let TTBR0 share the low-index subtree. */
	ram[1026] = (RAM + 2 * PAGE) | 0x703 | nx; /* Alias of the guest L3 table. */
	ram[1027] = (RAM + 5 * PAGE) | 0x703 | nx; /* Exception log. */
	ram[1028] = data | 0x783 | nx;            /* Read-only alias of the target. */
	for (unsigned int view = 0; view < sizeof(modes) / sizeof(*modes); ++view) {
		unsigned int mode = modes[view];
		unsigned int user = mode ? 0 : 0x40;
		unsigned int vector = 0x800 + (!mode ? 0x400 : mode == 5 ? 0x200 : 0);
		__u64 state = 0xa00003c0U | mode;
		__u64 pc = view ? va : va & ((1ULL << 30) - 1);
		__u64 target = pc + PAGE;

		for (unsigned int i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
			unsigned long len = (unsigned long)cases[i].end - (unsigned long)cases[i].start;
			__u64 fault_pc = pc + (unsigned long)cases[i].fault - (unsigned long)cases[i].start;
			__u64 old = cases[i].flags ? data | cases[i].flags | user | nx : 0;
			__u64 repaired = data | (cases[i].store ? 0x703 : 0x783) | user | nx;
			__u64 syndrome = (mode ? 0x96000000U : 0x92000000U) | cases[i].iss;
			__u64 faults, failures;

			CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
			faults = metric(stats, "stage1_faults");
			failures = metric(stats, "emulation_failures");
			CHECK(len > 0 && len <= 0x80 && !(len & 3), 1);
			for (unsigned int j = 0; j < len / 4; j++)
				code[j] = cases[i].start[j];
			for (unsigned int j = 0; j < vec_len / 4; j++)
				code[vector / 4 + j] = retry_abort_vector[j];
			for (unsigned int j = 0; j < 9; j++)
				log[j] = 0;
			ram[1024] = (RAM + 3 * PAGE) | 0x783 | user;
			ram[1025] = old;
			ram[2048] = ram[2050] = guard;
			ram[2049] = initial;
			set_reg(cpu, ARM64_SYS_REG(3, 0, 2, 0, 0), RAM);
			set_reg(cpu, ARM64_SYS_REG(3, 0, 2, 0, 1), RAM);
			set_reg(cpu, ARM64_SYS_REG(3, 0, 2, 0, 2), 0x32b5593519ULL);
			set_reg(cpu, ARM64_SYS_REG(3, 0, 1, 0, 0), 0xc5007d); /* MMU, cache and nTWI. */
			set_reg(cpu, ARM64_SYS_REG(3, 0, 10, 2, 0), 0x04ff);
			set_reg(cpu, ARM64_SYS_REG(3, 0, 12, 0, 0), va + 0x800);
			set_reg(cpu, CORE(regs.pstate), state);
			set_reg(cpu, CORE(regs.pc), pc);
			set_reg(cpu, CORE(regs.regs[1]), target);
			set_reg(cpu, CORE(regs.regs[4]), value);
			set_reg(cpu, CORE(regs.regs[9]), va + 2 * PAGE + 8);
			set_reg(cpu, CORE(regs.regs[10]), repaired);
			set_reg(cpu, CORE(regs.regs[11]), (target >> 12) & ((1ULL << 44) - 1));
			set_reg(cpu, CORE(regs.regs[12]), va + 3 * PAGE);
			set_reg(cpu, CORE(regs.regs[13]), va + 4 * PAGE + 8);
			CHECK(run_until_exit(cpu, stats), -EAGAIN);
			CHECK(run->exit_reason, KVM_EXIT_UNKNOWN);
			CHECK(get_reg(cpu, CORE(regs.pc)), pc + len);
			CHECK(get_reg(cpu, CORE(regs.pstate)), state);
			CHECK(log[0], 1);
			CHECK(log[1], syndrome);
			CHECK(log[2], target + 8);
			CHECK(log[3], fault_pc);
			CHECK(log[4], state);
			CHECK(log[5], target); /* No base writeback before the fault. */
			CHECK(log[6], value);  /* No load writeback before the fault. */
			CHECK(log[7], old);
			CHECK(log[8], initial); /* No early store to the backing page. */
			CHECK(ram[1025], repaired);
			CHECK(get_reg(cpu, CORE(regs.regs[1])), target + 8);
			CHECK(get_reg(cpu, CORE(regs.regs[4])), cases[i].store ? value : initial);
			CHECK(get_reg(cpu, CORE(regs.regs[6])), 1);
			if (cases[i].fault != cases[i].start)
				CHECK(get_reg(cpu, CORE(regs.regs[5])), initial);
			CHECK(ram[2048], guard);
			CHECK(ram[2049], cases[i].store ? value : initial);
			CHECK(ram[2050], guard);
			CHECK(metric(stats, "stage1_faults") - faults, 1);
			CHECK(metric(stats, "emulation_failures"), failures);
		}
	}
	CHECK(SYS(munmap, run, PAGE, 0), 0);
	print("PASS el1kvm guest PTE repair/TLBI/ERET, one abort and exactly one writeback at EL0 TTBR0/TTBR1, EL1t/EL1h\n");
}

static void exercise_data_alignment(int cpu, int stats, struct kvm_vcpu_init *init,
				    __u64 *ram, __u64 va)
{
	const unsigned int modes[] = { 0, 4, 5 };
	const __u64 data = RAM + 4 * PAGE, value = 0x123456789abcdef0ULL;
	const __u32 wfi = 0xd503207f;
	const struct {
		unsigned int control;
		int sp, write, mmu;
	} cases[] = {
		{ 0,    0, 0, 1 }, { 2,    0, 0, 1 },
		{ 0,    0, 1, 1 }, { 2,    0, 1, 1 },
		{ 0,    1, 0, 1 }, { 0x08, 1, 0, 1 }, { 0x10, 1, 0, 1 },
		{ 0,    0, 0, 0 }, { 0,    0, 1, 0 }, /* MMU-off Device semantics. */
	};
	__u32 *code = (__u32 *)((char *)ram + 3 * PAGE);
	__u8 *bytes = (__u8 *)ram + 4 * PAGE;
	struct kvm_run *run = (void *)sys6(__NR_mmap, 0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, cpu, 0);

	CHECK((long)run >= 0, 1);
	ram[0] = RAM + PAGE + 3;
	for (unsigned int m = 0; m < sizeof(modes) / sizeof(*modes); m++) {
		unsigned int mode = modes[m], user = mode ? 0 : 0x40;
		unsigned int vector = 0x800 + (!mode ? 0x400 : mode == 5 ? 0x200 : 0);
		__u64 context = 0xa00003c0U | mode;

		for (unsigned int i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
			int stack = cases[i].sp, write = cases[i].write, mmu = cases[i].mmu;
			unsigned int control = cases[i].control, off = stack ? 16 : 10;
			int fault = stack ? !!(control & (mode ? 8 : 16)) : !mmu || (control & 2);
			__u64 base = mmu ? (mode ? va : va & ((1ULL << 30) - 1)) : RAM + 3 * PAGE;
			__u64 target = base + PAGE, handler = (mmu ? va : base) + vector;
			__u64 sp = target + 8, loaded = 0;

			CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
			ram[1024] = (RAM + 3 * PAGE) | 0x783 | user;
			ram[1025] = data | 0x703 | user | (3ULL << 53);
			for (unsigned int j = 0; j < 32; j++)
				bytes[j] = 0x40 + j;
			for (unsigned int j = 0; j < 8; j++)
				loaded |= (__u64)bytes[off + j] << (j * 8);
			/* LDR X4,[SP,#8] or LDR/STR X4,[X1,#8]!. */
			code[0] = stack ? 0xf94007e4 : write ? 0xf8008c24 : 0xf8408c24;
			code[1] = code[vector / 4] = wfi;
			set_reg(cpu, ARM64_SYS_REG(3, 0, 2, 0, 0), RAM);
			set_reg(cpu, ARM64_SYS_REG(3, 0, 2, 0, 1), RAM);
			set_reg(cpu, ARM64_SYS_REG(3, 0, 2, 0, 2), 0x32b5593519ULL);
			set_reg(cpu, ARM64_SYS_REG(3, 0, 10, 2, 0), 0x04ff);
			set_reg(cpu, ARM64_SYS_REG(3, 0, 12, 0, 0), (mmu ? va : base) + 0x800);
			set_reg(cpu, ARM64_SYS_REG(3, 0, 1, 0, 0), 0xc50060 | (mmu ? 5 : 0) | control);
			set_reg(cpu, ARM64_SYS_REG(3, 0, 6, 0, 0), 0x1234);
			set_reg(cpu, CORE(regs.pc), base);
			set_reg(cpu, CORE(regs.pstate), context);
			set_reg(cpu, CORE(regs.sp), sp);
			set_reg(cpu, CORE(sp_el1), sp);
			set_reg(cpu, CORE(regs.regs[1]), target + 2);
			set_reg(cpu, CORE(regs.regs[4]), value);
			CHECK(run_until_exit(cpu, stats), -EAGAIN);
			CHECK(run->exit_reason, KVM_EXIT_UNKNOWN);
			CHECK(get_reg(cpu, CORE(regs.pc)), fault ? handler + 4 : base + 8);
			CHECK(get_reg(cpu, CORE(regs.regs[1])), target + (!stack && !fault ? 10 : 2));
			CHECK(get_reg(cpu, CORE(regs.regs[4])), !fault && !write ? loaded : value);
			CHECK(get_reg(cpu, CORE(regs.sp)), sp);
			CHECK(get_reg(cpu, CORE(sp_el1)), sp);
			if (fault) {
				__u32 esr = stack ? 0x9a000000U : (mode ? 0x96000021U : 0x92000021U) | (write ? 64U : 0);

				CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 5, 2, 0)), esr);
				CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 6, 0, 0)), stack ? 0x1234 : target + off);
				CHECK(get_reg(cpu, CORE(elr_el1)), base);
				CHECK(get_reg(cpu, CORE(spsr[KVM_SPSR_EL1])), context);
			}
			for (unsigned int j = 0; j < 32; j++) {
				unsigned int expected = !fault && write && j >= off && j < off + 8 ?
					(value >> (8 * (j - off))) & 0xff : 0x40 + j;

				CHECK(bytes[j], expected);
			}
		}
	}
	CHECK(SYS(munmap, run, PAGE, 0), 0);
	print("PASS el1kvm SCTLR.A/SA/SA0 and MMU-off alignment: ESR/FAR/ELR, SP, RAM and writeback\n");
}

static void prepare_mmio_guest(int cpu, struct kvm_vcpu_init *init, __u64 va, __u64 state)
{
	CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
	set_reg(cpu, ARM64_SYS_REG(3, 0, 2, 0, 1), RAM);
	set_reg(cpu, ARM64_SYS_REG(3, 0, 2, 0, 2), 0x32b5593519ULL);
	set_reg(cpu, ARM64_SYS_REG(3, 0, 1, 0, 0), 0xc5007d); /* A=0. */
	set_reg(cpu, ARM64_SYS_REG(3, 0, 10, 2, 0), 0x04ff);
	set_reg(cpu, ARM64_SYS_REG(3, 0, 12, 0, 0), va + 0x800);
	set_reg(cpu, CORE(regs.pc), va);
	set_reg(cpu, CORE(regs.pstate), state);
	set_reg(cpu, CORE(regs.regs[4]), 0x123456789abcdef0ULL);
}

static void exercise_translation_controls(int cpu, int stats, struct kvm_vcpu_init *init,
					  __u64 *ram, __u64 va, struct kvm_run *run)
{
	const __u64 tcr = ARM64_SYS_REG(3, 0, 2, 0, 2), ttbr0 = ARM64_SYS_REG(3, 0, 2, 0, 0);
	const __u64 vbar = ARM64_SYS_REG(3, 0, 12, 0, 0), esr = ARM64_SYS_REG(3, 0, 5, 2, 0);
	const __u64 far = ARM64_SYS_REG(3, 0, 6, 0, 0), par = ARM64_SYS_REG(3, 0, 7, 4, 0);
	const __u64 low = va & ((1ULL << 30) - 1), state = 0xa00003c5;
	const __u64 tcr_value = 0x32b5593519ULL;
	__u32 *code = (__u32 *)((char *)ram + 3 * PAGE);

	ram[0] = RAM + PAGE + 3;
	ram[1024] = (RAM + 3 * PAGE) | 0x783;
	ram[1025] = (RAM + 4 * PAGE) | 0x703;
	ram[2048] = 0x123456789abcdef0ULL;
	for (unsigned int upper = 0; upper < 2; ++upper) {
		__u64 live = upper ? low : va, blocked = upper ? va : low;
		__u64 control = tcr_value | (1ULL << (upper ? 23 : 7));

		for (unsigned int access = 0; access < 3; ++access) {
			__u64 pc = access == 0 ? blocked : live;
			__u64 addr = access == 0 ? blocked : blocked + PAGE;

			prepare_mmio_guest(cpu, init, live, state);
			set_reg(cpu, ttbr0, RAM);
			set_reg(cpu, tcr, control);
			set_reg(cpu, vbar, live + 0x800);
			set_reg(cpu, CORE(regs.pc), pc);
			set_reg(cpu, CORE(regs.regs[1]), addr);
			code[0] = access == 2 ? 0xd5087801 : 0xf9400024;
			code[1] = code[0xa00 / 4] = 0xd503207f;
			CHECK(run_until_exit(cpu, stats), -EAGAIN);
			CHECK(run->exit_reason, KVM_EXIT_UNKNOWN);
			CHECK(get_reg(cpu, tcr), control);
			CHECK(get_reg(cpu, CORE(regs.pc)), access == 2 ? live + 8 : live + 0xa04);
			if (access == 2) {
				CHECK(get_reg(cpu, par), 0x809);
				CHECK(get_reg(cpu, esr), 0);
			} else {
				CHECK(get_reg(cpu, esr), access == 0 ? 0x86000004 : 0x96000004);
				CHECK(get_reg(cpu, far), addr);
				CHECK(get_reg(cpu, CORE(elr_el1)), pc);
				CHECK(get_reg(cpu, CORE(spsr[KVM_SPSR_EL1])), state);
			}
		}
		/* Warm the target, disable its walk, TLBI, and then read it again. */
		prepare_mmio_guest(cpu, init, live, state);
		set_reg(cpu, ttbr0, RAM);
		set_reg(cpu, CORE(regs.regs[1]), blocked + PAGE);
		set_reg(cpu, CORE(regs.regs[2]), control);
		set_reg(cpu, CORE(regs.regs[3]), ((blocked + PAGE) >> 12) & ((1ULL << 44) - 1));
		code[0] = 0xf9400025; /* LDR X5, [X1] */
		code[1] = 0xd5182042; /* MSR TCR_EL1, X2 */
		code[2] = 0xd5088363; /* TLBI VAAE1IS, X3 */
		code[3] = 0xd5033b9f; /* DSB ISH */
		code[4] = 0xd5033fdf; /* ISB */
		code[5] = 0xf9400024; /* LDR X4, [X1] */
		code[6] = 0xd503207f;
		CHECK(run_until_exit(cpu, stats), -EAGAIN);
		CHECK(get_reg(cpu, CORE(regs.pc)), live + 0xa04);
		CHECK(get_reg(cpu, CORE(regs.regs[5])), ram[2048]);
		CHECK(get_reg(cpu, esr), 0x96000004);
		CHECK(get_reg(cpu, CORE(elr_el1)), live + 20);
	}

	prepare_mmio_guest(cpu, init, va, state);
	ram[5 * PAGE / 8 + 16] = RAM + 2 * PAGE + 3; /* A 128-byte root inside a RAM page. */
	set_reg(cpu, ttbr0, ((RAM + 5 * PAGE) + 0x80) | 0x42000000000001ULL);
	set_reg(cpu, tcr, (tcr_value & ~63ULL) | 39);
	set_reg(cpu, CORE(regs.regs[1]), PAGE);
	code[0] = 0xf9400024;
	code[1] = 0xd503207f;
	CHECK(run_until_exit(cpu, stats), -EAGAIN);
	CHECK(get_reg(cpu, CORE(regs.pc)), va + 8);
	CHECK(get_reg(cpu, CORE(regs.regs[4])), ram[2048]);
	CHECK(get_reg(cpu, esr), 0);
	print("PASS el1kvm EPD0/EPD1 fetch/data/AT, warm then TLBI, and sub-page TTBR root\n");
}

static void exercise_mmio_alignment(int cpu, int stats, struct kvm_vcpu_init *init,
				    __u64 *ram, __u64 va, struct kvm_run *run)
{
	const __u64 state = 0xa00003c5, target = va + PAGE;
	const struct {
		__u64 leaf;
		unsigned int off, write, fsc;
	} cases[] = {
		{ DEVICE | 0x707, 10,       0, 0x21 }, /* Device with A=0. */
		{ DEVICE | 0x707, 10,       1, 0x21 },
		{ DEVICE | 0x707, PAGE - 2, 1, 0x21 }, /* Must not split into MMIO. */
		{ DEVICE | 0x787, 10,       1, 0x0f }, /* Permission fault before Device classification. */
		{ DEVICE | 0x307, 10,       0, 0x0b }, /* Access flag fault. */
		{ 0,              10,       0, 0x07 }, /* Translation fault. */
	};
	__u32 *code = (__u32 *)((char *)ram + 3 * PAGE);

	for (unsigned int i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
		__u64 addr = target + cases[i].off;

		prepare_mmio_guest(cpu, init, va, state);
		ram[1025] = cases[i].leaf;
		ram[1026] = 0;
		code[0] = cases[i].write ? 0xf8008c24 : 0xf8408c24; /* STR/LDR X4, [X1, #8]! */
		code[1] = code[0xa00 / 4] = 0xd503207f; /* WFI */
		set_reg(cpu, CORE(regs.regs[1]), addr - 8);
		CHECK(run_until_exit(cpu, stats), -EAGAIN);
		CHECK(run->exit_reason, KVM_EXIT_UNKNOWN);
		CHECK(get_reg(cpu, CORE(regs.pc)), va + 0xa04);
		CHECK(get_reg(cpu, CORE(elr_el1)), va);
		CHECK(get_reg(cpu, CORE(spsr[KVM_SPSR_EL1])), state);
		CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 5, 2, 0)), 0x96000000U | cases[i].fsc | (cases[i].write << 6));
		CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 6, 0, 0)), addr);
		CHECK(get_reg(cpu, CORE(regs.regs[1])), addr - 8);
		CHECK(get_reg(cpu, CORE(regs.regs[4])), 0x123456789abcdef0ULL);
	}
	print("PASS el1kvm Device MMIO alignment with A=0, cross-page abort and translation/AF/AP priority\n");
}

static void exercise_mmio_reentry(int vm, int cpu, int stats, struct kvm_vcpu_init *init,
				  __u64 *ram, __u64 va, struct kvm_run *run)
{
	const __u64 state = 0xa00003c5, target = va + PAGE, sentinel = 0x123456789abcdef0ULL;
	const struct {
		__u32 word;
		unsigned int size;
		__u64 result;
	} loads[] = {
		{ 0x39800024, 1, 0xffffffffffffff80ULL }, /* LDRSB X4, [X1] */
		{ 0x39c00024, 1, 0x00000000ffffff80ULL }, /* LDRSB W4, [X1] */
		{ 0x79800024, 2, 0xffffffffffff8080ULL }, /* LDRSH X4, [X1] */
		{ 0xb9800024, 4, 0xffffffff80808080ULL }, /* LDRSW X4, [X1] */
	};
	__u32 *code = (__u32 *)((char *)ram + 3 * PAGE);
	struct kvm_irq_level irq = { .irq = KVM_ARM_IRQ_CPU_IRQ, .level = 1 };
	struct kvm_vcpu_events abort = { .exception.ext_dabt_pending = 1 };

	ram[1025] = DEVICE | 0x707;
	code[1] = 0x910004c6; /* ADD X6, X6, #1 */
	code[2] = code[0xa00 / 4] = 0xd503207f;
	code[0xa80 / 4] = 0xf900007f; /* IRQ vector: STR XZR, [X3] */
	for (unsigned int i = 0; i < sizeof(loads) / sizeof(*loads); i++) {
		prepare_mmio_guest(cpu, init, va, state);
		code[0] = loads[i].word;
		set_reg(cpu, CORE(regs.regs[1]), target);
		CHECK(run_until_exit(cpu, stats), 0);
		CHECK(run->exit_reason, KVM_EXIT_MMIO);
		CHECK(run->mmio.phys_addr, DEVICE);
		CHECK(run->mmio.len, loads[i].size);
		CHECK(run->mmio.is_write, 0);
		CHECK(get_reg(cpu, CORE(regs.pc)), va);
		CHECK(get_reg(cpu, CORE(regs.regs[4])), sentinel);
		for (unsigned int j = 0; j < sizeof(run->mmio.data); j++)
			run->mmio.data[j] = 0x80;
		run->immediate_exit = 1;
		CHECK(IO(cpu, KVM_RUN, 0), -EINTR);
		CHECK(get_reg(cpu, CORE(regs.pc)), va + 4);
		CHECK(get_reg(cpu, CORE(regs.regs[4])), loads[i].result);
		CHECK(get_reg(cpu, CORE(regs.regs[6])), 0);
		run->mmio.data[0] = 0x7f;
		CHECK(IO(cpu, KVM_RUN, 0), -EINTR);
		CHECK(get_reg(cpu, CORE(regs.pc)), va + 4);
		CHECK(get_reg(cpu, CORE(regs.regs[4])), loads[i].result);
		run->immediate_exit = 0;
		CHECK(run_until_exit(cpu, stats), -EAGAIN);
		CHECK(get_reg(cpu, CORE(regs.pc)), va + 12);
		CHECK(get_reg(cpu, CORE(regs.regs[6])), 1);
	}

	prepare_mmio_guest(cpu, init, va, state & ~0x80ULL);
	code[0] = loads[0].word;
	set_reg(cpu, CORE(regs.regs[1]), target);
	set_reg(cpu, CORE(regs.regs[3]), target + 8);
	CHECK(run_until_exit(cpu, stats), 0);
	CHECK(run->exit_reason, KVM_EXIT_MMIO);
	run->mmio.data[0] = 0x80;
	CHECK(IO(vm, KVM_IRQ_LINE, &irq), 0);
	CHECK(run_until_exit(cpu, stats), 0);
	CHECK(run->exit_reason, KVM_EXIT_MMIO);
	CHECK(run->mmio.phys_addr, DEVICE + 8);
	CHECK(run->mmio.is_write, 1);
	CHECK(get_reg(cpu, CORE(regs.pc)), va + 0xa80);
	CHECK(get_reg(cpu, CORE(elr_el1)), va + 4);
	CHECK(get_reg(cpu, CORE(regs.regs[4])), loads[0].result);
	CHECK(get_reg(cpu, CORE(regs.regs[6])), 0);
	irq.level = 0;
	CHECK(IO(vm, KVM_IRQ_LINE, &irq), 0);

	prepare_mmio_guest(cpu, init, va, state);
	set_reg(cpu, CORE(regs.regs[1]), target);
	CHECK(run_until_exit(cpu, stats), 0);
	CHECK(run->exit_reason, KVM_EXIT_MMIO);
	run->mmio.data[0] = 0x80;
	CHECK(IO(cpu, KVM_SET_VCPU_EVENTS, &abort), 0);
	CHECK(run_until_exit(cpu, stats), -EAGAIN);
	CHECK(get_reg(cpu, CORE(regs.pc)), va + 0xa04);
	CHECK(get_reg(cpu, CORE(elr_el1)), va);
	CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 5, 2, 0)), 0x96000010);
	CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 6, 0, 0)), target);
	CHECK(get_reg(cpu, CORE(regs.regs[4])), sentinel);
	CHECK(get_reg(cpu, CORE(regs.regs[6])), 0);
	print("PASS el1kvm MMIO sign extension, immediate_exit exactly once, IRQ ordering and abort cancellation\n");
}

static void exercise_nisv(int vm, int cpu, int stats, struct kvm_vcpu_init *init,
			  __u64 *ram, __u64 va, struct kvm_run *run)
{
	const __u64 base = va + PAGE, state = 0xa00003c5;
	const __u64 low = 0x123456789abcdef0ULL, high = 0x8877665544332211ULL;
	const __u64 esr = ARM64_SYS_REG(3, 0, 5, 2, 0), far = ARM64_SYS_REG(3, 0, 6, 0, 0);
	const struct {
		__u32 word;
		unsigned int store, offset;
	} cases[] = {
		{ 0xf8408c24, 0, 8 }, /* LDR X4, [X1, #8]! */
		{ 0xf8008c24, 1, 8 }, /* STR X4, [X1, #8]! */
		{ 0xf8408424, 0, 0 }, /* LDR X4, [X1], #8 */
		{ 0xf8008424, 1, 0 }, /* STR X4, [X1], #8 */
		{ 0xa9401c24, 0, 0 }, /* LDP X4, X7, [X1] */
		{ 0xa9001c24, 1, 0 }, /* STP X4, X7, [X1] */
	};
	static struct kvm_enable_cap cap = { .cap = KVM_CAP_ARM_NISV_TO_USER };
	static struct kvm_vcpu_events abort = { .exception.ext_dabt_pending = 1 };
	struct kvm_vcpu_events events;
	__u32 *code = (__u32 *)((char *)ram + 3 * PAGE);

	CHECK(IO(vm, KVM_CHECK_EXTENSION, KVM_CAP_ARM_NISV_TO_USER), 1);
	CHECK(IO(vm, KVM_CHECK_EXTENSION, KVM_CAP_ARM_INJECT_EXT_DABT), 1);
	for (unsigned int enabled = 0; enabled < 2; ++enabled) {
		if (enabled)
			CHECK(IO(vm, KVM_ENABLE_CAP, &cap), 0);
		for (unsigned int i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
			__u64 addr = base + cases[i].offset;

			prepare_mmio_guest(cpu, init, va, state);
			ram[1025] = DEVICE | 0x707;
			code[0] = cases[i].word;
			code[1] = code[0xa00 / 4] = 0xd503207f;
			set_reg(cpu, CORE(regs.regs[1]), base);
			set_reg(cpu, CORE(regs.regs[4]), low);
			set_reg(cpu, CORE(regs.regs[7]), high);
			CHECK(IO(cpu, KVM_SET_VCPU_EVENTS, &abort), -EINVAL); /* No pending I/O. */
			CHECK(run_until_exit(cpu, stats), enabled ? 0 : -ENOSYS);
			CHECK(run->exit_reason, enabled ? KVM_EXIT_ARM_NISV : KVM_EXIT_UNKNOWN);
			CHECK(get_reg(cpu, CORE(regs.pc)), va);
			CHECK(get_reg(cpu, CORE(regs.regs[1])), base);
			CHECK(get_reg(cpu, CORE(regs.regs[4])), low);
			CHECK(get_reg(cpu, CORE(regs.regs[7])), high);
			if (!enabled) {
				CHECK(IO(cpu, KVM_SET_VCPU_EVENTS, &abort), -EINVAL);
				continue;
			}
			CHECK(run->arm_nisv.fault_ipa, DEVICE + cases[i].offset);
			CHECK(run->arm_nisv.esr_iss, 7U | (cases[i].store << 6));
			/* A plain re-entry retries the whole instruction. Shared
			 * fields neither retire it nor change the captured address. */
			run->arm_nisv.fault_ipa = 0;
			CHECK(run_until_exit(cpu, stats), 0);
			CHECK(run->exit_reason, KVM_EXIT_ARM_NISV);
			CHECK(run->arm_nisv.fault_ipa, DEVICE + cases[i].offset);
			CHECK(get_reg(cpu, CORE(regs.pc)), va);
			CHECK(get_reg(cpu, CORE(regs.regs[1])), base);
			run->arm_nisv.fault_ipa = 0;
			run->arm_nisv.esr_iss = ~0U;
			CHECK(IO(cpu, KVM_SET_VCPU_EVENTS, &abort), 0);
			CHECK(IO(cpu, KVM_GET_VCPU_EVENTS, &events), 0);
			CHECK(events.exception.ext_dabt_pending, 0);
			CHECK(run_until_exit(cpu, stats), -EAGAIN);
			CHECK(run->exit_reason, KVM_EXIT_UNKNOWN);
			CHECK(get_reg(cpu, CORE(regs.pc)), va + 0xa04);
			CHECK(get_reg(cpu, CORE(elr_el1)), va);
			CHECK(get_reg(cpu, CORE(spsr[KVM_SPSR_EL1])), state);
			CHECK(get_reg(cpu, esr), 0x96000010);
			CHECK(get_reg(cpu, far), addr);
			CHECK(get_reg(cpu, CORE(regs.regs[1])), base);
			CHECK(get_reg(cpu, CORE(regs.regs[4])), low);
			CHECK(get_reg(cpu, CORE(regs.regs[7])), high);
			CHECK(IO(cpu, KVM_SET_VCPU_EVENTS, &abort), -EINVAL);
		}
	}
	print("PASS el1kvm NISV capability opt-in, scalar writeback and pairs, retry and external abort\n");
}

static __u64 test_load_le(const __u8 *ptr)
{
	__u64 value = 0;

	for (unsigned int i = 0; i < 8; i++)
		value |= (__u64)ptr[i] << (8 * i);
	return value;
}

static void exercise_backed_device(int cpu, int stats, struct kvm_vcpu_init *init,
				   __u64 *ram, __u64 va, struct kvm_run *run)
{
	const __u64 data = RAM + 4 * PAGE, value = 0x123456789abcdef0ULL, second = 0x8877665544332211ULL;
	__u32 *code = (__u32 *)((char *)ram + 3 * PAGE);
	__u8 *bytes = (__u8 *)ram + 4 * PAGE;
	const __u32 insns[] = { 0xf8408c24, 0xf8008c24, 0xa9401c24, 0xa9001c24 };

	/* Aliases of one backing page, never two physical aliases with different
	 * MAIR attributes. Repeat both aligned and misaligned accesses after a warm load. */
	for (unsigned int mode = 0; mode <= 5; mode += mode ? 1 : 4) {
		unsigned int vector = 0x800 + (!mode ? 0x400 : mode == 5 ? 0x200 : 0);
		unsigned int user = mode ? 0 : 0x40;
		__u64 state = 0xa00003c0U | mode;

		for (unsigned int i = 0; i < 32; ++i) {
			unsigned int op = i & 3, write = op & 1, pair = op >> 1;
			unsigned int warm = (i >> 2) & 1, device = i >> 4, unaligned = ((i >> 3) & 1) ^ device;
			unsigned int off = 2 * unaligned + (pair ? 0 : 8);
			__u64 target = va + (device ? 2 : 1) * PAGE;
			__u64 first_read, second_read, warm_read, ram_maps;
			int fault = device && unaligned;

			prepare_mmio_guest(cpu, init, va, state);
			ram[1024] = (RAM + 3 * PAGE) | 0x783 | user;
			ram[1025] = data | 0x703 | user;
			ram[1026] = data | 0x707 | user;
			for (unsigned int j = 0; j < 32; j++)
				bytes[j] = 0x41 + j;
			first_read = test_load_le(bytes + off);
			second_read = test_load_le(bytes + off + 8);
			warm_read = test_load_le(bytes);
			code[0] = warm ? 0xf9400045 : 0xd503201f; /* LDR X5, [X2] or NOP */
			code[1] = insns[op]; /* LDR/STR X4 pre-index, or LDP/STP X4,X7 */
			code[2] = code[vector / 4] = 0xd503207f;
			set_reg(cpu, CORE(regs.regs[1]), target + 2 * unaligned);
			set_reg(cpu, CORE(regs.regs[2]), target);
			set_reg(cpu, CORE(regs.regs[4]), value);
			set_reg(cpu, CORE(regs.regs[7]), second);
			ram_maps = metric(stats, "el1_ram_maps");
			CHECK(run_until_exit(cpu, stats), -EAGAIN);
			CHECK(run->exit_reason, KVM_EXIT_UNKNOWN);
			CHECK(get_reg(cpu, CORE(regs.pc)), fault ? va + vector + 4 : va + 12);
			CHECK(get_reg(cpu, CORE(regs.regs[1])), target + (fault ? 2U : off));
			CHECK(get_reg(cpu, CORE(regs.regs[4])), !fault && !write ? first_read : value);
			CHECK(get_reg(cpu, CORE(regs.regs[7])), !fault && !write && pair ? second_read : second);
			CHECK(get_reg(cpu, CORE(regs.regs[5])), warm ? warm_read : 0);
			CHECK(metric(stats, "el1_ram_maps") > ram_maps, !device);
			if (fault) {
				__u32 syndrome = (mode ? 0x96000021 : 0x92000021) | (write << 6);

				CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 5, 2, 0)), syndrome);
				CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 6, 0, 0)), target + off);
				CHECK(get_reg(cpu, CORE(elr_el1)), va + 4);
				CHECK(get_reg(cpu, CORE(spsr[KVM_SPSR_EL1])), state);
			}
			for (unsigned int j = 0; j < 32; j++) {
				unsigned int expect = 0x41 + j;

				if (!fault && write && j >= off && j < off + (pair ? 16U : 8U))
					expect = ((j < off + 8 ? value : second) >> (8 * ((j - off) & 7))) & 0xff;
				CHECK(bytes[j], expect);
			}
		}
	}
	/* Keep both aliases live in one run: the Normal PTE must not make the
	 * Device alias eligible for the fast path, even with the same backing. */
	prepare_mmio_guest(cpu, init, va, 0xa00003c5);
	ram[2048] = value;
	code[0] = 0xf9400025; /* LDR X5, [X1], Normal. */
	code[1] = 0xf9400047; /* LDR X7, [X2], Device. */
	code[2] = 0xf8402046; /* LDUR X6, [X2, #2], Device. */
	code[3] = code[0xa00 / 4] = 0xd503207f;
	set_reg(cpu, CORE(regs.regs[1]), va + PAGE);
	set_reg(cpu, CORE(regs.regs[2]), va + 2 * PAGE);
	CHECK(run_until_exit(cpu, stats), -EAGAIN);
	CHECK(get_reg(cpu, CORE(regs.pc)), va + 0xa04);
	CHECK(get_reg(cpu, CORE(regs.regs[5])), value);
	CHECK(get_reg(cpu, CORE(regs.regs[7])), value);
	CHECK(get_reg(cpu, CORE(regs.regs[6])), 0);
	CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 5, 2, 0)), 0x96000021);
	CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 6, 0, 0)), va + 2 * PAGE + 2);
	CHECK(get_reg(cpu, CORE(elr_el1)), va + 8);

	prepare_mmio_guest(cpu, init, va, 0xa00003c5);
	code[0] = 0xd50b7421; /* DC ZVA, X1. Device faults even at a block boundary. */
	code[1] = 0xd503207f;
	set_reg(cpu, CORE(regs.regs[1]), va + 2 * PAGE);
	CHECK(run_until_exit(cpu, stats), -EAGAIN);
	CHECK(get_reg(cpu, CORE(regs.pc)), va + 0xa04);
	CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 5, 2, 0)), 0x96000061);
	CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 6, 0, 0)), va + 2 * PAGE);
	CHECK(get_reg(cpu, CORE(elr_el1)), va);
	CHECK(ram[2048], value);
	print("PASS el1kvm Normal/Device aliases of one RAM page, cold/warm scalar and pair accesses at EL0/EL1t/EL1h and Device DC ZVA\n");
}

static void exercise_memtype_changes(int cpu, int stats, struct kvm_vcpu_init *init,
				    __u64 *ram, __u64 va, struct kvm_run *run)
{
	extern const __u32 memtype_bbm[], memtype_bbm_access[], memtype_bbm_end[];
	const __u64 mair = ARM64_SYS_REG(3, 0, 10, 2, 0);
	const __u64 data = RAM + 4 * PAGE, target = va + PAGE, state = 0xa00003c5;
	const __u64 word = 0x8877665544332211ULL, loaded = 0x0000887766554433ULL;
	__u32 *code = (__u32 *)((char *)ram + 3 * PAGE);
	unsigned long len = (unsigned long)memtype_bbm_end - (unsigned long)memtype_bbm;
	__u64 fault_pc = va + (unsigned long)memtype_bbm_access - (unsigned long)memtype_bbm;

	CHECK(len > 0 && len < 0x800 && !(len & 3), 1);
	for (unsigned int device = 0; device < 2; ++device) {
		__u64 replacement = data | (device ? 0x707 : 0x703);

		prepare_mmio_guest(cpu, init, va, state);
		ram[1024] = (RAM + 3 * PAGE) | 0x783;
		ram[1025] = data | (device ? 0x703 : 0x707);
		ram[1026] = (RAM + 2 * PAGE) | 0x703;
		ram[2048] = word;
		ram[2049] = 0;
		for (unsigned int i = 0; i < len / 4; i++)
			code[i] = memtype_bbm[i];
		code[0xa00 / 4] = 0xd503207f;
		set_reg(cpu, CORE(regs.regs[1]), target);
		set_reg(cpu, CORE(regs.regs[9]), va + 2 * PAGE + 8);
		set_reg(cpu, CORE(regs.regs[10]), replacement);
		set_reg(cpu, CORE(regs.regs[11]), (target >> 12) & ((1ULL << 44) - 1));
		CHECK(run_until_exit(cpu, stats), -EAGAIN);
		CHECK(run->exit_reason, KVM_EXIT_UNKNOWN);
		CHECK(get_reg(cpu, CORE(regs.pc)), device ? va + 0xa04 : va + len);
		CHECK(ram[1025], replacement);
		CHECK(get_reg(cpu, CORE(regs.regs[5])), word);
		CHECK(get_reg(cpu, CORE(regs.regs[6])), device ? 0 : loaded);
		if (device) {
			CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 5, 2, 0)), 0x96000021);
			CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 6, 0, 0)), target + 2);
			CHECK(get_reg(cpu, CORE(elr_el1)), fault_pc);
		}
	}

	/* Change only MAIR through ONE_REG while a Normal shadow PTE is hot. */
	prepare_mmio_guest(cpu, init, va, state);
	ram[1025] = data | 0x70b; /* AttrIndx 2 */
	ram[1026] = DEVICE | 0x707;
	code[0] = 0xf9400025; /* LDR X5, [X1] */
	code[1] = 0xf900007f; /* STR XZR, [X3], exit to VMM */
	code[2] = 0xf8402026; /* LDUR X6, [X1, #2] */
	code[3] = code[0xa00 / 4] = 0xd503207f;
	set_reg(cpu, mair, 0xff04ff);
	set_reg(cpu, CORE(regs.regs[1]), target);
	set_reg(cpu, CORE(regs.regs[3]), va + 2 * PAGE);
	CHECK(run_until_exit(cpu, stats), 0);
	CHECK(run->exit_reason, KVM_EXIT_MMIO);
	CHECK(run->mmio.phys_addr, DEVICE);
	CHECK(get_reg(cpu, CORE(regs.regs[5])), word);
	set_reg(cpu, mair, 0x04ff);
	CHECK(run_until_exit(cpu, stats), -EAGAIN);
	CHECK(run->exit_reason, KVM_EXIT_UNKNOWN);
	CHECK(get_reg(cpu, CORE(regs.pc)), va + 0xa04);
	CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 5, 2, 0)), 0x96000021);
	CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 6, 0, 0)), target + 2);
	CHECK(get_reg(cpu, CORE(elr_el1)), va + 8);
	CHECK(get_reg(cpu, CORE(regs.regs[6])), 0);
	print("PASS el1kvm Normal/Device retype in both directions after BBM/TLBI, and MAIR ONE_REG invalidates hot views\n");
}

/* Compare the vCPU's advertised PSCI version and the real HVC path.
 * Run masked IRQ wakeups to distinguish resume from IRQ vectoring. */
static void exercise_psci_contract(int vm, int cpu, int stats, struct kvm_vcpu_init *init,
				   __u64 *ram, struct kvm_run *run)
{
	const __u64 pc = RAM + 3 * PAGE;
	const __u64 state = 0xa00003c5, cookie = 0x1234567887654321ULL;
	const struct {
		__u32 fn;
		__u64 affinity, level;
		int result;
	} cases[] = {
		{ 0x84000000, 0, 0, 2 },            /* PSCI_VERSION */
		{ 0x84000004, 0, 0, 0 },            /* AFFINITY_INFO: self online */
		{ 0xc4000004, 1, 0, -2 },           /* No such CPU. */
		{ 0xc4000004, 0xff, 1, 0 },         /* Aff0 ignored at level 1. */
		{ 0xc4000004, 0, 4, -2 },           /* Invalid affinity level. */
		{ 0x84000003, 1ULL << 32, 0, -4 },  /* CPU_ON32 narrows to CPU0. */
		{ 0xc4000003, 1ULL << 32, 0, -2 },  /* CPU_ON64 retains Aff3. */
		{ 0x8400000a, 0, 0, -1 },           /* PSCI_FEATURES is 1.0+. */
	};
	__u32 *code = (__u32 *)((char *)ram + 3 * PAGE);
	struct kvm_irq_level irq = { .irq = KVM_ARM_IRQ_CPU_IRQ };

	CHECK(IO(vm, KVM_CHECK_EXTENSION, KVM_CAP_ARM_PSCI_0_2), 1);
	code[0] = 0xd4000002; /* HVC #0 */
	code[1] = 0xf90000df; /* STR XZR,[X6] */
	for (unsigned int i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
		CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
		CHECK(get_reg(cpu, KVM_REG_ARM_PSCI_VERSION), 2);
		set_reg(cpu, CORE(regs.pc), pc);
		set_reg(cpu, CORE(regs.pstate), state);
		set_reg(cpu, CORE(regs.regs[0]), cases[i].fn);
		set_reg(cpu, CORE(regs.regs[1]), cases[i].affinity);
		set_reg(cpu, CORE(regs.regs[2]), cases[i].level);
		set_reg(cpu, CORE(regs.regs[5]), cookie);
		set_reg(cpu, CORE(regs.regs[6]), DEVICE);
		CHECK(run_until_exit(cpu, stats), 0);
		CHECK(run->exit_reason, KVM_EXIT_MMIO);
		CHECK(run->mmio.phys_addr, DEVICE);
		CHECK(get_reg(cpu, CORE(regs.pc)), pc + 4);
		CHECK(get_reg(cpu, CORE(regs.regs[0])), cases[i].result);
		CHECK(get_reg(cpu, CORE(regs.regs[5])), cookie);
		CHECK(get_reg(cpu, CORE(regs.pstate)), state);
	}
	for (unsigned int wide = 0; wide < 2; ++wide) {
		CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
		set_reg(cpu, CORE(regs.pc), pc);
		set_reg(cpu, CORE(regs.pstate), state);
		set_reg(cpu, CORE(regs.regs[0]), wide ? 0xc4000001 : 0x84000001);
		set_reg(cpu, CORE(regs.regs[1]), 1U << 16); /* Input power-down, KVM treats it as standby. */
		set_reg(cpu, CORE(regs.regs[2]), pc + 0x100); /* Must not restart here. */
		set_reg(cpu, CORE(regs.regs[5]), cookie);
		set_reg(cpu, CORE(regs.regs[6]), DEVICE);
		CHECK(run_until_exit(cpu, stats), -EAGAIN);
		CHECK(get_reg(cpu, CORE(regs.pc)), pc + 4);
		irq.level = 1;
		CHECK(IO(vm, KVM_IRQ_LINE, &irq), 0);
		CHECK(run_until_exit(cpu, stats), 0);
		CHECK(run->exit_reason, KVM_EXIT_MMIO);
		CHECK(run->mmio.phys_addr, DEVICE);
		CHECK(get_reg(cpu, CORE(regs.pc)), pc + 4);
		CHECK(get_reg(cpu, CORE(regs.regs[0])), 0);
		CHECK(get_reg(cpu, CORE(regs.regs[5])), cookie);
		CHECK(get_reg(cpu, CORE(regs.pstate)), state);
		irq.level = 0;
		CHECK(IO(vm, KVM_IRQ_LINE, &irq), 0);
	}
	print("PASS el1kvm PSCI 0.2 capability/version, affinity, SMCCC widths and CPU_SUSPEND wake/resume\n");
}

static void exercise_high(void)
{
	extern const __u32 high_driver[], high_driver_end[];
	const __u64 va = 0xffffffc008000000ULL;
	__u64 *ram = (void *)sys6(__NR_mmap, 0, 6 * PAGE, PROT_READ | PROT_WRITE,
				  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	struct kvm_userspace_memory_region region = {
		.guest_phys_addr = RAM, .userspace_addr = (unsigned long)ram, .memory_size = 6 * PAGE,
	};
	struct kvm_vcpu_init init;
	int dev, vm, cpu, stats;

	CHECK((long)ram >= 0, 1);
	slices = 0;
	dev = FD(OPEN("/dev/kvm", O_RDWR | O_CLOEXEC));
	vm = FD(IO(dev, KVM_CREATE_VM, 0));
	CLOSE(dev);
	CHECK(IO(vm, KVM_ARM_PREFERRED_TARGET, &init), 0);
	init.features[0] = 1U << KVM_ARM_VCPU_PSCI_0_2;
	cpu = FD(IO(vm, KVM_CREATE_VCPU, 0));
	CHECK(IO(cpu, KVM_ARM_VCPU_INIT, &init), 0);
	stats = FD(IO(cpu, KVM_GET_STATS_FD, 0));
	ram[(va >> 30) & 511] = RAM + PAGE + 3;
	ram[512 + ((va >> 21) & 511)] = RAM + 2 * PAGE + 3;
	ram[1024] = RAM + 3 * PAGE + 0x783;
	ram[1025] = RAM + 4 * PAGE + 0x703;
	CHECK((unsigned long)high_driver_end - (unsigned long)high_driver < PAGE, 1);
	for (unsigned int i = 0; i < ((unsigned long)high_driver_end - (unsigned long)high_driver) / 4; i++)
		((__u32 *)ram)[3 * PAGE / 4 + i] = high_driver[i];
	CHECK(IO(vm, KVM_SET_USER_MEMORY_REGION, &region), 0);
	set_reg(cpu, ARM64_SYS_REG(3, 0, 10, 2, 0), 0xff);
	set_reg(cpu, ARM64_SYS_REG(3, 0, 2, 0, 1), RAM);
	set_reg(cpu, ARM64_SYS_REG(3, 0, 2, 0, 2), 0x32b5593519ULL);
	set_reg(cpu, ARM64_SYS_REG(3, 0, 1, 0, 0), 1);
	set_reg(cpu, CORE(regs.pc), va);
	set_reg(cpu, CORE(regs.regs[1]), va + PAGE);
	set_reg(cpu, CORE(regs.regs[2]), va + 64);
	set_reg(cpu, CORE(regs.regs[3]), ((va + PAGE) >> 12) & ((1ULL << 44) - 1));
	set_reg(cpu, CORE(regs.regs[4]), 0xacabffcc000004d2ULL);
	set_reg(cpu, CORE(regs.sp), 0x123456789abcdef0ULL);
	set_reg(cpu, CORE(regs.regs[5]), 0xfedcba9876543210ULL);
	CHECK(run_until_exit(cpu, stats), 0);
	CHECK(get_reg(cpu, CORE(regs.regs[8])), 0xacabffcc000004d3ULL);
	CHECK(get_reg(cpu, CORE(regs.regs[9])), 0x123456789abcdef0ULL);
	CHECK(get_reg(cpu, CORE(regs.regs[10])), 0xacabffcc000004d3ULL);
	CHECK(get_reg(cpu, CORE(regs.regs[18])), 0xfedcba9876543210ULL);
	CHECK(get_reg(cpu, CORE(regs.sp)), 0xfedcba9876543210ULL);
	CHECK(ram[2048], 0xacabffcc000004d3ULL);
	/* A full counter can hand a read back to C, never to the IC count. */
	CHECK(metric(stats, "el1_fast_mrs") > 0, 1);
	CHECK(metric(stats, "el1_fast_mrs") + metric(stats, "el1_sys_tls"), 274 + 2);
	CHECK(metric(stats, "el1_fast_ic"), 0);
	CHECK(metric(stats, "el1_fast_daif"), 0);
	CHECK(metric(stats, "el1_fast_indirect"), 2);
	CHECK(metric(stats, "el1_sys_tlbi"), 1);
	CHECK(metric(stats, "el1_data_faults"), 2);
	CHECK(metric(stats, "system_events"), 1);
	CHECK(metric(stats, "emulation_failures"), 0);
	exercise_tlbi(vm, cpu, stats, &init, ram, va);
	exercise_at(cpu, stats, &init, ram, va);
	exercise_abort_matrix(cpu, stats, &init, ram, va);
	exercise_abort_retry(cpu, stats, &init, ram, va);
	exercise_data_alignment(cpu, stats, &init, ram, va);
	{
		struct kvm_run *run = (void *)sys6(__NR_mmap, 0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, cpu, 0);

		CHECK((long)run >= 0, 1);
		exercise_mmio_alignment(cpu, stats, &init, ram, va, run);
		exercise_mmio_reentry(vm, cpu, stats, &init, ram, va, run);
		exercise_backed_device(cpu, stats, &init, ram, va, run);
		exercise_memtype_changes(cpu, stats, &init, ram, va, run);
		exercise_nisv(vm, cpu, stats, &init, ram, va, run);
		exercise_translation_controls(cpu, stats, &init, ram, va, run);
		exercise_psci_contract(vm, cpu, stats, &init, ram, run);
		CHECK(SYS(munmap, run, PAGE, 0), 0);
	}
	CLOSE(stats);
	CLOSE(cpu);
	CLOSE(vm);
	CHECK(SYS(munmap, ram, 6 * PAGE, 0), 0);
	print("PASS el1kvm TTBR1 kernel VA, indirect calls, TLS, TLBI and refault\n");
}

static void exercise_sysregs(int cpu, int stats, struct kvm_vcpu_init *init, __u32 *ram)
{
	extern const __u32 sys_driver[], sys_driver_end[];
	const __u64 sctlr = ARM64_SYS_REG(3, 0, 1, 0, 0);
	const __u64 dczid = ARM64_SYS_REG(3, 3, 0, 0, 7);
	unsigned long len = (unsigned long)sys_driver_end - (unsigned long)sys_driver;

	CHECK(len < PAGE, 1);
	for (unsigned int h = 0; h < 2; ++h) {
		__u64 slow = metric(stats, "el1_sys_mrs"), fast = metric(stats, "el1_fast_mrs");
		__u64 before = 0xc50078ULL | (1ULL << 35), after = before ^ 4;

		CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
		for (unsigned int i = 0; i < len / 4; ++i)
			ram[i] = sys_driver[i];
		set_reg(cpu, CORE(regs.pc), RAM);
		set_reg(cpu, CORE(regs.pstate), 0x3c4 | h);
		CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 0, 7, 0)) & ((0xfULL << 8) | (0xfULL << 16)), 0);
		set_reg(cpu, sctlr, before | (3ULL << 24));
		CHECK(get_reg(cpu, sctlr), before);
		set_reg(cpu, CORE(regs.regs[6]), after | (3ULL << 24));
		CHECK(run_until_exit(cpu, stats), 0);
		CHECK(get_reg(cpu, CORE(regs.regs[7])), before);
		CHECK(get_reg(cpu, CORE(regs.regs[18])), after);
		CHECK(get_reg(cpu, sctlr), after);
		CHECK(get_reg(cpu, CORE(regs.regs[30])), get_reg(cpu, dczid));
		CHECK(get_reg(cpu, CORE(regs.regs[9])), 0xd53b00fe); /* MRS X30, DCZID_EL0 */
		CHECK(get_reg(cpu, CORE(regs.regs[10])), 1); /* NZCV preserved */
		CHECK(metric(stats, "el1_sys_mrs") - slow, 0);
		CHECK(metric(stats, "el1_fast_mrs") - fast, 3);
	}
	print("PASS el1kvm SCTLR fixed little-endian MRS/MSR/ONE_REG, DCZID and EL1t/EL1h accounting\n");
}

static void exercise_el0_query(int cpu, int stats, struct kvm_vcpu_init *init, __u32 *ram)
{
	extern const __u32 el0_query[], el0_query_end[], absent_sysreg[], absent_sysreg_end[];
	unsigned long len = (unsigned long)el0_query_end - (unsigned long)el0_query;
	struct kvm_run *run = (void *)sys6(__NR_mmap, 0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, cpu, 0);
	__u64 failures = metric(stats, "emulation_failures"), eret = metric(stats, "el1_sys_eret");

	CHECK((long)run >= 0 && len < PAGE, 1);
	CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
	for (unsigned int i = 0; i < len / 4; ++i)
		ram[i] = el0_query[i];
	set_reg(cpu, ARM64_SYS_REG(3, 0, 12, 0, 0), RAM);
	set_reg(cpu, CORE(regs.pc), RAM);
	set_reg(cpu, CORE(regs.pstate), 0x600003c0);
	set_reg(cpu, CORE(regs.regs[2]), DEVICE);
	set_reg(cpu, CORE(regs.regs[9]), 0x1234);
	CHECK(run_until_exit(cpu, stats), 0);
	CHECK(run->exit_reason, KVM_EXIT_MMIO);
	CHECK(run->mmio.phys_addr, DEVICE);
	CHECK(run->mmio.is_write, 1);
	CHECK(run->mmio.data[0], 0x93);
	CHECK(get_reg(cpu, CORE(regs.regs[10])), 1 << 25);
	CHECK(get_reg(cpu, CORE(regs.regs[11])), RAM);
	CHECK(get_reg(cpu, CORE(regs.regs[12])), 0x600003c0);
	CHECK(get_reg(cpu, CORE(regs.regs[13])), 0x1234);
	CHECK(get_reg(cpu, CORE(regs.pstate)), 0x600003c0);
	CHECK(metric(stats, "emulation_failures"), failures);
	CHECK(metric(stats, "el1_sys_eret") - eret, 1);
	print("PASS el1kvm EL0 ID read, guest EL1 undefined vector, original ELR and ERET\n");

	len = (unsigned long)absent_sysreg_end - (unsigned long)absent_sysreg;
	CHECK(len < PAGE, 1);
	CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
	for (unsigned int i = 0; i < len / 4; ++i)
		ram[i] = absent_sysreg[i];
	set_reg(cpu, ARM64_SYS_REG(3, 0, 12, 0, 0), RAM);
	set_reg(cpu, CORE(regs.pc), RAM);
	set_reg(cpu, CORE(regs.regs[2]), DEVICE);
	CHECK(run_until_exit(cpu, stats), 0);
	CHECK(run->exit_reason, KVM_EXIT_MMIO);
	CHECK(run->mmio.phys_addr, DEVICE);
	CHECK(run->mmio.is_write, 1);
	CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 0, 7, 0)), 0x0f000002);
	CHECK(get_reg(cpu, CORE(regs.regs[9])), 0x0f000002);
	CHECK(get_reg(cpu, CORE(regs.regs[10])), 1 << 25);
	CHECK(get_reg(cpu, CORE(regs.regs[11])), RAM + 8);
	CHECK(get_reg(cpu, CORE(regs.regs[12])), 0x3c5);
	CHECK(get_reg(cpu, CORE(regs.regs[13])), 2);
	CHECK(metric(stats, "emulation_failures"), failures);
	CHECK(metric(stats, "el1_sys_eret") - eret, 3);
	CHECK(SYS(munmap, run, PAGE, 0), 0);
	print("PASS el1kvm MMFR0 4 KiB, absent MRS/MSR, two guest UNDEF returns and MMIO\n");
}

static void exercise_el0_cache(int cpu, int stats, struct kvm_vcpu_init *init, __u32 *ram)
{
	/* Compare the exact trapped ISS, including CRm and Rt. Never let UCI
	 * grant access to the privileged by-VA or whole-cache operations. */
	static const __u32 ops[] = { 0xd50b7b22, 0xd50b7a22, 0xd50b7e22, 0xd50b7522,
				     0xd5087622, 0xd508751f, 0xd508711f };
	struct kvm_run *run = (void *)sys6(__NR_mmap, 0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, cpu, 0);
	__u64 failures = metric(stats, "emulation_failures");

	CHECK((long)run >= 0, 1);
	for (unsigned int i = 0; i < sizeof(ops) / sizeof(*ops); ++i) {
		for (unsigned int uci = 0; uci < 2; ++uci) {
			__u32 iss = 0x6212dc40 | (((ops[i] >> 8) & 15) << 1);
			int completed = uci && i < 4;

			CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
			ram[0] = ops[i];
			ram[1] = 0xd4000001; /* SVC #0 if maintenance completed */
			ram[0x400 / 4] = 0xf9000062; /* STR X2, [X3] in the EL0 vector */
			set_reg(cpu, ARM64_SYS_REG(3, 0, 12, 0, 0), RAM);
			set_reg(cpu, ARM64_SYS_REG(3, 0, 1, 0, 0), 0xc50078 | (uci << 26));
			set_reg(cpu, CORE(regs.pc), RAM);
			set_reg(cpu, CORE(regs.pstate), 0x3c0);
			set_reg(cpu, CORE(regs.regs[2]), RAM + 64);
			set_reg(cpu, CORE(regs.regs[3]), DEVICE);
			CHECK(run_until_exit(cpu, stats), 0);
			CHECK(run->exit_reason, KVM_EXIT_MMIO);
			CHECK(run->mmio.phys_addr, DEVICE);
			CHECK(get_reg(cpu, CORE(elr_el1)), RAM + (completed ? 8 : 0));
			CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 5, 2, 0)),
			      i >= 4 ? 1U << 25 : completed ? 0x56000000 : iss);
			CHECK(get_reg(cpu, CORE(regs.regs[2])), RAM + 64);
		}
	}
	CHECK(metric(stats, "emulation_failures"), failures);
	CHECK(SYS(munmap, run, PAGE, 0), 0);
	print("PASS el1kvm EL0 UCI, DC CVAU/CVAC/CIVAC, IC IVAU, SYS64 and privileged UNDEF\n");
}

static void exercise_el0_ld1(int cpu, int stats, struct kvm_vcpu_init *init, __u32 *ram)
{
	extern const __u32 el0_ld1[], el0_ld1_end[];
	unsigned long len = (unsigned long)el0_ld1_end - (unsigned long)el0_ld1;
	struct kvm_run *run = (void *)sys6(__NR_mmap, 0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, cpu, 0);
	__u64 failures = metric(stats, "emulation_failures");
	__u64 mixed = metric(stats, "el1_mixed_reads");

	CHECK((long)run >= 0 && len < 128, 1);
	CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
	for (unsigned int i = 0; i < len / 4; ++i)
		ram[i] = el0_ld1[i];
	CHECK(ram[0], 0x4c402d52);
	for (unsigned int i = 0; i < 20; ++i)
		ram[32 + i] = 0xd503207f + i; /* first word is WFI, rewritten on fetch */
	for (unsigned int i = 0; i < 40; ++i)
		ram[64 + i] = ~0U;
	set_reg(cpu, ARM64_SYS_REG(3, 0, 1, 0, 2), 3 << 20);
	set_reg(cpu, CORE(regs.pc), RAM);
	set_reg(cpu, CORE(regs.pstate), 0x3c0);
	set_reg(cpu, CORE(regs.regs[2]), DEVICE);
	set_reg(cpu, CORE(regs.regs[10]), RAM + 128);
	set_reg(cpu, CORE(regs.regs[11]), RAM + 256);
	set_reg(cpu, CORE(regs.regs[12]), 32);
	CHECK(run_until_exit(cpu, stats), 0);
	CHECK(run->exit_reason, KVM_EXIT_MMIO);
	CHECK(run->mmio.phys_addr, DEVICE);
	CHECK(run->mmio.is_write, 1);
	CHECK(get_reg(cpu, CORE(regs.regs[10])), RAM + 192);
	CHECK(get_reg(cpu, CORE(regs.regs[11])), RAM + 400);
	for (unsigned int i = 0; i < 16; ++i)
		CHECK(ram[64 + i], ram[32 + i]);
	for (unsigned int i = 0; i < 12; ++i)
		CHECK(ram[80 + i], i % 4 < 2 ? ram[32 + i / 4 * 2 + i % 4] : 0);
	for (unsigned int i = 0; i < 8; ++i)
		CHECK(ram[92 + i], ram[40 + i]);
	for (unsigned int i = 0; i < 4; ++i)
		CHECK(ram[100 + i], i < 2 ? ram[48 + i] : 0);
	CHECK(metric(stats, "emulation_failures"), failures);
	CHECK(metric(stats, "el1_mixed_reads") - mixed, 4);
	CHECK(SYS(munmap, run, PAGE, 0), 0);
	print("PASS el1kvm EL0 same-page LD1/ST1, 1..4 registers, wrap, zero extension and writeback\n");
}

static void exercise_el0_zero(int cpu, int stats, struct kvm_vcpu_init *init, __u32 *ram)
{
	extern const __u32 el0_zero[], el0_zero_end[];
	unsigned long len = (unsigned long)el0_zero_end - (unsigned long)el0_zero;
	struct kvm_run *run = (void *)sys6(__NR_mmap, 0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, cpu, 0);

	CHECK((long)run >= 0 && len < 128, 1);
	for (unsigned int dze = 0; dze <= 1; dze++) {
		__u64 zva = metric(stats, "el1_sys_zva");
		__u64 fast = metric(stats, "el1_fast_mrs");

		CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
		for (unsigned int i = 0; i < len / 4; ++i)
			ram[i] = el0_zero[i];
		for (unsigned int i = 31; i <= 48; i++)
			ram[i] = 0x12345678;
		set_reg(cpu, ARM64_SYS_REG(3, 0, 1, 0, 0), 0xc50078 | (dze << 14));
		set_reg(cpu, CORE(regs.pc), RAM);
		set_reg(cpu, CORE(regs.pstate), 0x3c0);
		set_reg(cpu, CORE(regs.regs[2]), DEVICE);
		set_reg(cpu, CORE(regs.regs[4]), RAM + 159);
		set_reg(cpu, CORE(regs.regs[8]), 0x1234);
		set_reg(cpu, ARM64_SYS_REG(3, 3, 13, 0, 2), 0x7654);
		set_reg(cpu, ARM64_SYS_REG(3, 0, 13, 0, 4), 0xabcd);
		set_reg(cpu, CORE(regs.regs[30]), RAM + 4);
		CHECK(run_until_exit(cpu, stats), 0);
		CHECK(run->exit_reason, KVM_EXIT_MMIO);
		CHECK(run->mmio.phys_addr, DEVICE);
		CHECK(run->mmio.is_write, 1);
		CHECK(run->mmio.data[0], dze ? 4 : 20);
		CHECK(get_reg(cpu, CORE(regs.regs[5])), dze ? 4 : 20);
		CHECK(get_reg(cpu, CORE(regs.regs[6])), 1);
		CHECK(get_reg(cpu, CORE(regs.regs[30])), RAM + 4);
		CHECK(metric(stats, "el1_sys_zva") - zva, dze);
		CHECK(metric(stats, "el1_fast_mrs") - fast, 2);
		CHECK(get_reg(cpu, CORE(regs.regs[0])), 0x7654);
		CHECK(get_reg(cpu, CORE(regs.regs[7])), 0x1234);
		CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 13, 0, 4)), 0xabcd);
		for (unsigned int i = 31; i <= 48; i++)
			CHECK(ram[i], dze && i >= 32 && i < 48 ? 0 : 0x12345678);
	}
	CHECK(SYS(munmap, run, PAGE, 0), 0);
	print("PASS el1kvm EL0 TLS refresh, HINTs, DCZID.DZP, DZE and aligned 64-byte DC ZVA\n");
}

static void exercise_counter(int cpu, int stats, struct kvm_vcpu_init *init, __u32 *ram)
{
	extern const __u32 counter_driver[], counter_driver_end[];
	extern const __u32 deadline_driver[], deadline_driver_end[], deadline_poll[];
	unsigned long len = (unsigned long)counter_driver_end - (unsigned long)counter_driver;
	const __u64 voff = 1ULL << 44, poff = 1ULL << 49, loops = 256;
	__u64 fast = metric(stats, "el1_fast_counter"), full = metric(stats, "el1_sys_counter");
	__u64 fast_mrs = metric(stats, "el1_fast_mrs"), mrs = fast_mrs + metric(stats, "el1_sys_mrs");
	struct kvm_run *run;

	CHECK(len < PAGE, 1);
	run = (void *)sys6(__NR_mmap, 0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, cpu, 0);
	CHECK((long)run >= 0, 1);
	CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
	for (unsigned int i = 0; i < len / 4; ++i)
		ram[i] = counter_driver[i];
	set_reg(cpu, CORE(regs.pc), RAM);
	set_reg(cpu, CORE(regs.regs[4]), loops);
	set_reg(cpu, KVM_REG_ARM_TIMER_CNT, voff);
	set_reg(cpu, KVM_REG_ARM_PTIMER_CNT, poff);
	CHECK(run_until_exit(cpu, stats), 0);
	CHECK(run->exit_reason, KVM_EXIT_SYSTEM_EVENT);
	CHECK(get_reg(cpu, CORE(regs.regs[4])), 0);
	CHECK(get_reg(cpu, CORE(regs.regs[5])) >= voff, 1);
	CHECK(get_reg(cpu, CORE(regs.regs[6])) >= get_reg(cpu, CORE(regs.regs[5])), 1);
	CHECK(get_reg(cpu, CORE(regs.regs[9])), 0xc50078);
	CHECK(get_reg(cpu, CORE(regs.regs[30])) > get_reg(cpu, CORE(regs.regs[6])), 1);
	CHECK(get_reg(cpu, CORE(regs.regs[30])) <= get_reg(cpu, KVM_REG_ARM_TIMER_CNT), 1);
	CHECK(get_reg(cpu, CORE(regs.regs[7])), 0xc50078);
	CHECK(get_reg(cpu, CORE(regs.regs[8])) >= poff, 1);
	CHECK(get_reg(cpu, CORE(regs.regs[8])) <= get_reg(cpu, KVM_REG_ARM_PTIMER_CNT), 1);
	CHECK(metric(stats, "el1_fast_mrs") - fast_mrs, 2);
	CHECK(metric(stats, "el1_fast_mrs") + metric(stats, "el1_sys_mrs") - mrs, 2);
	fast = metric(stats, "el1_fast_counter") - fast;
	full = metric(stats, "el1_sys_counter") - full;
	CHECK(fast + full, 4 * loops + 3);
	CHECK(full >= (4 * loops) / 33 + 3, 1); /* includes the physical read */
	print("PASS el1kvm CNTVCT monotonicity, NZCV, offsets and accounting, fast ");
	number(fast);
	print(" full ");
	number(full);
	print("\n");

	len = (unsigned long)deadline_driver_end - (unsigned long)deadline_driver;
	CHECK(len < PAGE, 1);
	for (int p = 0; p < 2; ++p) {
		__u64 poll = RAM + (unsigned long)deadline_poll - (unsigned long)deadline_driver;
		__u64 ctl = p ? KVM_REG_ARM_PTIMER_CTL : KVM_REG_ARM_TIMER_CTL;
		__u64 pc;

		CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
		for (unsigned int i = 0; i < len / 4; ++i)
			ram[i] = deadline_driver[i];
		set_reg(cpu, CORE(regs.pc), RAM);
		set_reg(cpu, CORE(regs.regs[2]), p);
		CHECK(run_until_exit(cpu, stats), -EINTR);
		CHECK(run->exit_reason, KVM_EXIT_INTR);
		CHECK(run->s.regs.device_irq_level, p ? KVM_ARM_DEV_EL1_PTIMER : KVM_ARM_DEV_EL1_VTIMER);
		CHECK(get_reg(cpu, ctl), 5);
		pc = get_reg(cpu, CORE(regs.pc));
		CHECK(pc == poll || pc == poll + 4 || (!p && pc == poll - 12), 1);
		set_reg(cpu, ctl, 0);
		CHECK(run_until_exit(cpu, stats), -EINTR);
		CHECK(run->exit_reason, KVM_EXIT_INTR);
		CHECK(run->s.regs.device_irq_level, 0);
		CHECK(get_reg(cpu, CORE(regs.pc)), pc);
	}
	CHECK(SYS(munmap, run, PAGE, 0), 0);
	print("PASS el1kvm virtual and physical timer assertions and deassertions while polling\n");
}

/* Run the same code below and above the 38-bit vector shortcut.
 * Both addresses are valid guest IPAs with the stage-1 MMU off. */
static void exercise_branches(int vm, int cpu, int stats, struct kvm_vcpu_init *init, __u32 *ram)
{
	extern const __u32 branch_driver[], branch_driver_end[], branch_zero[], branch_zero_ops[];
	unsigned long len = (unsigned long)branch_driver_end - (unsigned long)branch_driver;
	struct kvm_userspace_memory_region alias = {
		.slot = 1, .guest_phys_addr = 1ULL << 38,
		.userspace_addr = (unsigned long)ram, .memory_size = PAGE,
	};

	CHECK(len < PAGE, 1);
	CHECK(IO(vm, KVM_SET_USER_MEMORY_REGION, &alias), 0);
	for (int slow = 0; slow < 2; slow++) {
		__u64 all = metric(stats, "el1_indirect"), fast = metric(stats, "el1_fast_indirect");

		CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
		for (unsigned int i = 0; i < len / 4; ++i)
			ram[i] = branch_driver[i];
		set_reg(cpu, CORE(regs.pc), slow ? alias.guest_phys_addr : RAM);
		CHECK(run_until_exit(cpu, stats), 0);
		CHECK(get_reg(cpu, CORE(regs.regs[5])), 93);
		CHECK(metric(stats, "el1_indirect") - all, 93);
		CHECK(metric(stats, "el1_fast_indirect") - fast, slow ? 0 : 93);
	}
	/* XZR targets IPA zero. Keep the branch itself at RAM so a link
	 * relative to the destination alias would be caught. */
	alias.guest_phys_addr = 0;
	CHECK(IO(vm, KVM_SET_USER_MEMORY_REGION, &alias), 0);
	for (unsigned int i = 0; i < 3; i++) {
		__u64 fast = metric(stats, "el1_fast_indirect");
		__u64 pc = RAM + (unsigned long)&branch_zero_ops[i] - (unsigned long)branch_zero;

		CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
		for (unsigned int j = 0; j < (pc - RAM) / 4 + 1; j++)
			ram[j] = branch_zero[j];
		set_reg(cpu, CORE(regs.pc), pc);
		set_reg(cpu, CORE(regs.regs[30]), 37);
		CHECK(run_until_exit(cpu, stats), 0);
		CHECK(get_reg(cpu, CORE(regs.regs[5])), 17);
		CHECK(get_reg(cpu, CORE(regs.regs[6])), 0);
		CHECK(get_reg(cpu, CORE(regs.regs[30])), i == 2 ? pc + 4 : 37);
		CHECK(metric(stats, "el1_fast_indirect") - fast, 1);
	}
	print("PASS el1kvm BR/RET/BLR X0-X30 and XZR, link, NZCV, vector and 39-bit fallback\n");
}

static void exercise_branch_alignment(int cpu, int stats, struct kvm_vcpu_init *init,
				      __u32 *ram, struct kvm_run *run)
{
	const __u64 target = RAM + 0x102;
	/* Use X30 as the target even for BLR: it must be read before the link update. */
	const __u32 branches[] = { 0xd61f03c0, 0xd65f03c0, 0xd63f03c0 };

	for (unsigned int mode = 0; mode <= 5; mode += mode ? 1 : 4) {
		unsigned int vector = 0x800 + (!mode ? 0x400 : mode == 5 ? 0x200 : 0);
		__u64 state = 0xa00003c0U | mode;

		for (unsigned int i = 0; i < sizeof(branches) / sizeof(*branches); i++) {
			CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
			ram[0] = branches[i];
			ram[1] = ram[vector / 4] = 0xf900007f; /* STR XZR, [X3] */
			set_reg(cpu, ARM64_SYS_REG(3, 0, 12, 0, 0), RAM + 0x800);
			set_reg(cpu, CORE(regs.pc), RAM);
			set_reg(cpu, CORE(regs.pstate), state);
			set_reg(cpu, CORE(regs.regs[3]), DEVICE);
			set_reg(cpu, CORE(regs.regs[30]), target);
			CHECK(run_until_exit(cpu, stats), 0);
			CHECK(run->exit_reason, KVM_EXIT_MMIO);
			CHECK(run->mmio.phys_addr, DEVICE);
			CHECK(get_reg(cpu, CORE(regs.pc)), RAM + vector);
			CHECK(get_reg(cpu, CORE(regs.pstate)), 0xa00003c5U);
			CHECK(get_reg(cpu, CORE(elr_el1)), target);
			CHECK(get_reg(cpu, CORE(spsr[KVM_SPSR_EL1])), state);
			CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 5, 2, 0)), 0x8a000000U);
			CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 6, 0, 0)), target);
			CHECK(get_reg(cpu, CORE(regs.regs[30])), i == 2 ? RAM + 4 : target);
		}
	}
	print("PASS el1kvm BR/RET/BLR unaligned targets, EL0/EL1t/EL1h vectors, FAR/ELR and X30 link\n");
}

/* Trap the first word at a known VA. Keep all three vector entries clear of
 * the input word, including the EL1t vector at VBAR + 0. No handler updates
 * any registers before the MMIO exit. */
static void check_sync_word(int cpu, int stats, struct kvm_vcpu_init *init, __u32 *ram,
			    struct kvm_run *run, __u32 word, unsigned int mode,
			    unsigned int fpen, __u32 esr)
{
	unsigned int vector = 0x800 + (!mode ? 0x400 : mode == 5 ? 0x200 : 0);
	__u64 state = 0xa00003c0U | mode;

	CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
	ram[0] = word;
	ram[1] = 0xf9000062; /* STR X2, [X3] if the word unexpectedly retired */
	ram[vector / 4] = ram[1];
	set_reg(cpu, ARM64_SYS_REG(3, 0, 12, 0, 0), RAM + 0x800);
	set_reg(cpu, ARM64_SYS_REG(3, 0, 1, 0, 2), fpen << 20);
	/* Explicitly request EL0 WFI and WFE traps. */
	set_reg(cpu, ARM64_SYS_REG(3, 0, 1, 0, 0), 0xc50078 & ~((1U << 16) | (1U << 18)));
	set_reg(cpu, CORE(regs.pc), RAM);
	set_reg(cpu, CORE(regs.pstate), state);
	set_reg(cpu, CORE(regs.regs[3]), DEVICE);
	set_reg(cpu, CORE(regs.regs[4]), 0x5555);
	CHECK(run_until_exit(cpu, stats), 0);
	CHECK(run->exit_reason, KVM_EXIT_MMIO);
	CHECK(run->mmio.phys_addr, DEVICE);
	CHECK(run->mmio.is_write, 1);
	CHECK(get_reg(cpu, CORE(regs.pc)), RAM + vector);
	CHECK(get_reg(cpu, CORE(elr_el1)), RAM);
	CHECK(get_reg(cpu, CORE(spsr[KVM_SPSR_EL1])), state);
	CHECK(get_reg(cpu, CORE(regs.pstate)), 0xa00003c5U);
	if (get_reg(cpu, ARM64_SYS_REG(3, 0, 5, 2, 0)) != esr) {
		print("Unexpected exception for word ");
		number(word);
		print(" expected ESR ");
		number(esr);
		print("\n");
		fail(__LINE__, "ESR_EL1", get_reg(cpu, ARM64_SYS_REG(3, 0, 5, 2, 0)));
	}
	CHECK(get_reg(cpu, CORE(regs.regs[4])), 0x5555);
}

static void policy_program(int cpu, struct kvm_vcpu_init *init, __u32 *ram,
			   const __u32 *start, const __u32 *end, unsigned int mode)
{
	unsigned long len = (unsigned long)end - (unsigned long)start;

	CHECK(len && !(len & 3) && len <= 0x400, 1);
	CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
	for (unsigned int i = 0; i < len / 4; ++i)
		ram[i] = start[i];
	/* Catch unexpected synchronous exceptions in each mode too. */
	ram[0x800 / 4] = ram[0xa00 / 4] = ram[0xc00 / 4] = 0xf9000462; /* STR X2,[X3,#8] */
	set_reg(cpu, ARM64_SYS_REG(3, 0, 12, 0, 0), RAM + 0x800);
	set_reg(cpu, CORE(regs.pc), RAM);
	set_reg(cpu, CORE(regs.pstate), 0x3c0 | mode);
	set_reg(cpu, CORE(regs.regs[3]), DEVICE);
}

static void policy_exit(int cpu, int stats, struct kvm_run *run)
{
	CHECK(run_until_exit(cpu, stats), 0);
	CHECK(run->exit_reason, KVM_EXIT_MMIO);
	CHECK(run->mmio.phys_addr, DEVICE);
	CHECK(run->mmio.is_write, 1);
	CHECK(run->mmio.len, 8);
}

static void check_q(int cpu, unsigned int index, __u64 pattern)
{
	__u64 v[2];
	struct kvm_one_reg reg = {
		.id = KVM_REG_ARM64 | KVM_REG_ARM_CORE | KVM_REG_SIZE_U128 |
		      KVM_REG_ARM_CORE_REG(fp_regs.vregs[index]),
		.addr = (unsigned long)v,
	};

	CHECK(IO(cpu, KVM_GET_ONE_REG, &reg), 0);
	CHECK(v[0], pattern);
	CHECK(v[1], pattern);
}

static void exercise_fp_policy(int cpu, int stats, struct kvm_vcpu_init *init, __u32 *ram,
			       struct kvm_run *run)
{
	extern const __u32 policy_fp[], policy_fp_end[], policy_fp_toggle[], policy_fp_toggle_end[];
	extern const __u32 policy_fp_probe[4];
	const __u64 cpacr = ARM64_SYS_REG(3, 0, 1, 0, 2);
	const __u64 byte = 0x0101010101010101ULL;

	for (unsigned int mode = 0; mode <= 5; mode += mode ? 1 : 4) {
		for (unsigned int fpen = 0; fpen < 4; ++fpen) {
			if (!(fpen & 1) || (!mode && fpen == 1)) {
				for (unsigned int i = 0; i < 4; i++) {
					check_sync_word(cpu, stats, init, ram, run, policy_fp_probe[i],
							mode, fpen, 0x1e000000);
					check_q(cpu, 31, 0);
				}
				continue;
			}
			policy_program(cpu, init, ram, policy_fp, policy_fp_end, mode);
			set_reg(cpu, cpacr, fpen << 20);
			set_reg(cpu, CORE(regs.regs[5]), 1U << 22);
			set_reg(cpu, CORE(regs.regs[6]), 0x11);
			for (int i = 0; i < 2; ++i) {
				policy_exit(cpu, stats, run);
				for (unsigned int j = 0; j < 32; ++j)
					check_q(cpu, j, byte * (0x51 + j));
			}
			CHECK(get_reg(cpu, CORE(regs.regs[7])), 1U << 22);
			CHECK(get_reg(cpu, CORE(regs.regs[8])), 0x11);
			CHECK(get_reg(cpu, CORE(regs.regs[9])), byte * 0x51);
			CHECK(get_reg(cpu, CORE(regs.regs[10])), byte * 0x70);
		}
	}
	policy_program(cpu, init, ram, policy_fp_toggle, policy_fp_toggle_end, 5);
	set_reg(cpu, CORE(regs.regs[5]), 2U << 22);
	set_reg(cpu, CORE(regs.regs[6]), 0x15);
	set_reg(cpu, CORE(regs.regs[11]), 1U << 20);
	policy_exit(cpu, stats, run);
	CHECK(get_reg(cpu, cpacr), 0);
	check_q(cpu, 0, byte * 0x31);
	check_q(cpu, 31, byte * 0x42);
	policy_exit(cpu, stats, run);
	CHECK(get_reg(cpu, cpacr), 1U << 20);
	CHECK(get_reg(cpu, CORE(regs.regs[7])), 2U << 22);
	CHECK(get_reg(cpu, CORE(regs.regs[8])), 0x15);
	CHECK(get_reg(cpu, CORE(regs.regs[9])), byte * 0x31);
	CHECK(get_reg(cpu, CORE(regs.regs[10])), byte * 0x42);
	CHECK(get_reg(cpu, CORE(regs.regs[12])), 0);
	print("PASS el1kvm all FPEN modes, FP/SIMD traps, Q0-Q31, FPCR/FPSR and same-page CPACR changes\n");
}

static void exercise_state_policy(int cpu, int stats, struct kvm_vcpu_init *init, __u32 *ram,
				  struct kvm_run *run)
{
	extern const __u32 policy_sys[], policy_sys_end[], policy_user[], policy_user_end[];
	extern const __u32 policy_ldtr[], policy_ldtr_end[];
	static const __u64 expected[] = {
		0x81, 0xffffff81, 0x8281, 0xffff8281, 0x84838281,
		0x8887868584838281ULL, 0xffffffffffffff81ULL, 0xffffffffffff8281ULL, 0xffffffff84838281ULL,
	};

	policy_program(cpu, init, ram, policy_sys, policy_sys_end, 5);
	set_reg(cpu, CORE(regs.sp), RAM + 0x400);
	set_reg(cpu, CORE(sp_el1), RAM + 0x600);
	set_reg(cpu, CORE(regs.regs[13]), 0xdead);
	for (unsigned int i = 0; i < 3; ++i)
		set_reg(cpu, CORE(regs.regs[14 + i]), 0xb0 + i);
	policy_exit(cpu, stats, run);
	CHECK(get_reg(cpu, CORE(regs.regs[4])), 4);
	CHECK(get_reg(cpu, CORE(regs.regs[5])), 1);
	CHECK(get_reg(cpu, CORE(regs.regs[6])), RAM + 0x600);
	CHECK(get_reg(cpu, CORE(regs.regs[7])), 0);
	CHECK(get_reg(cpu, CORE(regs.regs[8])), RAM + 0x400);
	CHECK(get_reg(cpu, CORE(regs.regs[9])), RAM + 0x600);
	CHECK(get_reg(cpu, CORE(regs.regs[10])), RAM + 0x410);
	CHECK(get_reg(cpu, CORE(regs.regs[11])), RAM + 0x410);
	CHECK(get_reg(cpu, CORE(regs.regs[12])), 1);
	CHECK(get_reg(cpu, CORE(regs.regs[13])), 0);
	CHECK(get_reg(cpu, CORE(regs.sp)), RAM + 0x410);
	CHECK(get_reg(cpu, CORE(sp_el1)), RAM + 0x600);
	for (unsigned int i = 0; i < 3; ++i)
		CHECK(get_reg(cpu, CORE(regs.regs[17 + i])), 0xb0 + i);
	CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 5, 1, 0)), 0xb0);
	CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 5, 1, 1)), 0xb1);
	CHECK(get_reg(cpu, ARM64_SYS_REG(3, 0, 10, 3, 0)), 0xb2);
	policy_program(cpu, init, ram, policy_user, policy_user_end, 0);
	set_reg(cpu, ARM64_SYS_REG(3, 0, 1, 0, 0), 0xc50078 | (1U << 9));
	policy_exit(cpu, stats, run);
	CHECK(get_reg(cpu, CORE(regs.regs[4])), 0x3c0);
	CHECK(get_reg(cpu, CORE(regs.regs[5])), 0);
	CHECK(get_reg(cpu, CORE(regs.regs[6])), 0x180);
	CHECK(get_reg(cpu, CORE(regs.regs[7])), 0x100);
	CHECK(get_reg(cpu, CORE(regs.pstate)), 0x100);
	for (unsigned int mode = 0; mode <= 5; mode += 5) {
		policy_program(cpu, init, ram, policy_ldtr, policy_ldtr_end, mode);
		ram[128] = 0x84838281;
		ram[129] = 0x88878685;
		for (unsigned int i = 4; i < 13; ++i)
			set_reg(cpu, CORE(regs.regs[i]), RAM + 512);
		policy_exit(cpu, stats, run);
		for (unsigned int i = 4; i < 13; ++i)
			CHECK(get_reg(cpu, CORE(regs.regs[i])), expected[i - 4]);
	}
	print("PASS el1kvm CurrentEL, SPSel stack switching, AIDR, AFSR0/1, AMAIR, UMA and LDTR Rn=Rt\n");
}

/* Check all literal offsets and every Rt independently. Vary all sources
 * at once to catch selection of the wrong register, including on a switch
 * from EL1h to EL0. Use an MMIO store so X0-X3 survive the final exit. */
static void exercise_literals(int cpu, int stats, struct kvm_vcpu_init *init, __u32 *ram)
{
	static const struct {
		__u32 word;
		__u64 id, value;
	} slots[] = {
		{ 0xd538d080, ARM64_SYS_REG(3, 0, 13, 0, 4), 0xabcdef0087654321ULL },
		{ 0xd5384100, CORE(regs.sp), 0x765432100ULL },
		{ 0xd5381000, ARM64_SYS_REG(3, 0, 1, 0, 0), 0xc50078 },
		{ 0xd5381040, ARM64_SYS_REG(3, 0, 1, 0, 2), 3U << 20 },
		{ 0xd53800a0, ARM64_SYS_REG(3, 0, 0, 0, 5), 0x80000000 },
		{ 0xd53bd040, ARM64_SYS_REG(3, 3, 13, 0, 2), 0x1234aabbccdd5555ULL },
		{ 0xd53bd060, ARM64_SYS_REG(3, 3, 13, 0, 3), 0x67891122eeffaa55ULL },
		{ 0xd538d020, ARM64_SYS_REG(3, 0, 13, 0, 1), 0xfeedcab1 },
	};
	struct kvm_run *run = (void *)sys6(__NR_mmap, 0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, cpu, 0);
	const unsigned int count = sizeof(slots) / sizeof(*slots);
	__u64 fast = metric(stats, "el1_fast_mrs"), slow = metric(stats, "el1_sys_traps");
	unsigned int hits = 0, misses = 0;

	CHECK((long)run >= 0, 1);
	for (unsigned int i = 0; i < count; i++) {
		for (unsigned int mode = 5; ; mode = mode == 5 ? 4 : 0) {
			if ((!mode && i != 5 && i != 6) || (mode == 4 && i == 1))
				break; /* illegal cases covered by check_sync_word */
			for (unsigned int rt = 0; rt < 32; rt++) {
				unsigned int base = rt == 3 ? 2 : 3;
				__u64 state = 0xa00003c0U | mode;
				__u32 program[] = { slots[i].word | rt, 0xf900001f | (base << 5) };

				policy_program(cpu, init, ram, program, program + 2, mode);
				set_reg(cpu, CORE(regs.pstate), state);
				for (unsigned int j = 0; j < count; j++)
					set_reg(cpu, slots[j].id, slots[j].value);
				for (unsigned int j = 0; j < 31; j++)
					set_reg(cpu, CORE(regs.regs[j]), j == base ? DEVICE : ~(__u64)j);
				policy_exit(cpu, stats, run);
				CHECK(get_reg(cpu, CORE(regs.pc)), RAM + 4);
				CHECK(get_reg(cpu, CORE(regs.pstate)), state);
				for (unsigned int j = 0; j < 31; j++)
					CHECK(get_reg(cpu, CORE(regs.regs[j])), j == rt ? slots[i].value :
					      j == base ? DEVICE : ~(__u64)j);
				if (mode || i == 5)
					hits++;
				else
					misses++;
			}
			if (!mode)
				break;
		}
	}
	CHECK(metric(stats, "el1_fast_mrs") - fast, hits);
	CHECK(metric(stats, "el1_sys_traps") - slow, misses);
	CHECK(metric(stats, "emulation_failures"), 0);
	CHECK(SYS(munmap, run, PAGE, 0), 0);
	print("PASS el1kvm 8 MRS slots, X0-X30/XZR, GPRs, NZCV, EL1t fast reads and SP_EL0/EL0 permissions\n");
}

static void exercise_crc32_profile(int cpu, int stats, struct kvm_vcpu_init *init,
				   __u32 *ram, struct kvm_run *run)
{
	const __u64 isar0 = ARM64_SYS_REG(3, 0, 0, 6, 0);
	const unsigned int destinations[] = { 4, 5, 6, 31 };
	__u64 legacy = 0;
	struct kvm_one_reg old = { .id = isar0, .addr = (unsigned long)&legacy };

	CHECK(get_reg(cpu, isar0), 1U << 16);
	CHECK(IO(cpu, KVM_SET_ONE_REG, &old), -EINVAL);
	for (unsigned int mode = 0; mode <= 5; mode += mode ? 1 : 4) {
		const __u64 state = 0xa00003c0U | mode;

		for (unsigned int i = 0; i < sizeof(sh_crc32_cases) / sizeof(*sh_crc32_cases); i++) {
			__u32 op = sh_crc32_cases[i].word | (5U << 16) | (4U << 5);
			__u64 result = sh_crc32_cases[i].result;

			check_sync_word(cpu, stats, init, ram, run, (op | 6U) ^ 0x80000000U,
					mode, 0, 0x02000000); /* Wrong SF for this operand size. */
			for (unsigned int j = 0; j < sizeof(destinations) / sizeof(*destinations); j++) {
				unsigned int rd = destinations[j];

				CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
				ram[0] = op | rd;
				ram[1] = mode ? 0xd5380608 : 0xd503201f; /* MRS X8, ISAR0 or NOP */
				ram[2] = 0xf900007f; /* STR XZR, [X3] */
				set_reg(cpu, CORE(regs.pc), RAM);
				set_reg(cpu, CORE(regs.pstate), state);
				set_reg(cpu, CORE(regs.regs[3]), DEVICE);
				set_reg(cpu, CORE(regs.regs[4]), SH_CRC_TEST_SEED);
				set_reg(cpu, CORE(regs.regs[5]), SH_CRC_TEST_DATA);
				set_reg(cpu, CORE(regs.regs[6]), ~0ULL);
				set_reg(cpu, CORE(regs.sp), RAM + 0x700);
				set_reg(cpu, CORE(sp_el1), RAM + 0x600);
				CHECK(run_until_exit(cpu, stats), 0);
				CHECK(run->exit_reason, KVM_EXIT_MMIO);
				CHECK(run->mmio.phys_addr, DEVICE);
				CHECK(get_reg(cpu, CORE(regs.pc)), RAM + 8);
				CHECK(get_reg(cpu, CORE(regs.pstate)), state);
				CHECK(get_reg(cpu, CORE(regs.regs[4])), rd == 4 ? result : SH_CRC_TEST_SEED);
				CHECK(get_reg(cpu, CORE(regs.regs[5])), rd == 5 ? result : SH_CRC_TEST_DATA);
				CHECK(get_reg(cpu, CORE(regs.regs[6])), rd == 6 ? result : ~0ULL);
				CHECK(get_reg(cpu, CORE(regs.regs[8])), mode ? get_reg(cpu, isar0) : 0);
				CHECK(get_reg(cpu, CORE(regs.sp)), RAM + 0x700);
				CHECK(get_reg(cpu, CORE(sp_el1)), RAM + 0x600);
			}
		}
	}
	/* Both source register 31 operands must read zero, never SP. */
	CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
	ram[0] = sh_crc32_cases[7].word | (31U << 16) | (31U << 5) | 6U;
	ram[1] = 0xf900007f;
	set_reg(cpu, CORE(regs.pc), RAM);
	set_reg(cpu, CORE(regs.regs[3]), DEVICE);
	set_reg(cpu, CORE(regs.regs[6]), ~0ULL);
	set_reg(cpu, CORE(regs.sp), RAM + 0x700);
	set_reg(cpu, CORE(sp_el1), RAM + 0x600);
	CHECK(run_until_exit(cpu, stats), 0);
	CHECK(run->exit_reason, KVM_EXIT_MMIO);
	CHECK(get_reg(cpu, CORE(regs.pc)), RAM + 4);
	CHECK(get_reg(cpu, CORE(regs.regs[6])), 0);
	CHECK(get_reg(cpu, CORE(regs.sp)), RAM + 0x700);
	CHECK(get_reg(cpu, CORE(sp_el1)), RAM + 0x600);
	print("PASS el1kvm CRC32 MRS/ONE_REG, all eight forms, aliases/ZR, NZCV and reserved SF at EL0/EL1t/EL1h\n");
}

static void exercise_debug_state(int cpu, int stats, struct kvm_vcpu_init *init,
				 __u32 *ram, struct kvm_run *run)
{
	const __u64 values[] = { RAM + 0x100, 0x1e6, RAM + 0x120, 0x1ffe };
	__u64 saved[4];

	for (unsigned int mode = 4; mode <= 5; mode++) {
		CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
		for (unsigned int i = 0; i < 4; i++) {
			__u64 id = ARM64_SYS_REG(2, 0, 0, 0, 4 + i);
			__u32 mrs = 0xd5300006 | ((4 + i) << 5);

			CHECK(get_reg(cpu, id), 0);
			check_sync_word(cpu, stats, init, ram, run, mrs, 0, 0, 0x02000000);
			check_sync_word(cpu, stats, init, ram, run,
					(mrs & ~(1U << 21)) - 2, 0, 0, 0x02000000);
			CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
			ram[0] = (mrs & ~(1U << 21)) - 2; /* MSR from X4 */
			ram[1] = mrs;
			ram[2] = 0xf900007f; /* STR XZR,[X3] */
			set_reg(cpu, CORE(regs.pc), RAM);
			set_reg(cpu, CORE(regs.pstate), 0xa00003c0U | mode);
			set_reg(cpu, CORE(regs.regs[3]), DEVICE);
			set_reg(cpu, CORE(regs.regs[4]), values[i]);
			CHECK(run_until_exit(cpu, stats), 0);
			CHECK(run->exit_reason, KVM_EXIT_MMIO);
			CHECK(get_reg(cpu, CORE(regs.pc)), RAM + 8);
			CHECK(get_reg(cpu, CORE(regs.regs[6])), values[i]);
			CHECK(get_reg(cpu, id), values[i]);
			saved[i] = get_reg(cpu, id);
			if (i & 1) {
				__u64 enabled = saved[i] | 1;
				struct kvm_one_reg reg = { .id = id, .addr = (unsigned long)&enabled };

				CHECK(IO(cpu, KVM_SET_ONE_REG, &reg), -EOPNOTSUPP);
				CHECK(get_reg(cpu, id), saved[i]);
				CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
				set_reg(cpu, id, saved[i]);
				set_reg(cpu, CORE(regs.pc), RAM);
				set_reg(cpu, CORE(regs.pstate), 0xa00003c0U | mode);
				set_reg(cpu, CORE(regs.regs[4]), enabled);
				CHECK(run_until_exit(cpu, stats), 0);
				CHECK(run->exit_reason, KVM_EXIT_INTERNAL_ERROR);
				CHECK(get_reg(cpu, CORE(regs.pc)), RAM);
				CHECK(get_reg(cpu, id), saved[i]);
			}
		}
	}
	CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
	for (unsigned int i = 0; i < 4; i++) {
		__u64 id = ARM64_SYS_REG(2, 0, 0, 0, 4 + i);

		CHECK(get_reg(cpu, id), 0);
		set_reg(cpu, id, saved[i]);
		ram[i] = 0xd5300008 | ((4 + i) << 5) | i;
	}
	ram[4] = 0xf900007f;
	set_reg(cpu, CORE(regs.pc), RAM);
	set_reg(cpu, CORE(regs.regs[3]), DEVICE);
	CHECK(run_until_exit(cpu, stats), 0);
	CHECK(run->exit_reason, KVM_EXIT_MMIO);
	CHECK(get_reg(cpu, CORE(regs.pc)), RAM + 16);
	for (unsigned int i = 0; i < 4; i++)
		CHECK(get_reg(cpu, CORE(regs.regs[8 + i])), saved[i]);
	print("PASS el1kvm disabled debug comparator state, MRS/MSR, reset/ONE_REG restore and enable rejection\n");
}

static void exercise_sysreg_permissions(int cpu, int stats, struct kvm_vcpu_init *init,
					__u32 *ram, struct kvm_run *run)
{
	const __u32 auth_read = 0xd5307ec4, auth_write = 0xd5107ec4;

	check_sync_word(cpu, stats, init, ram, run, auth_read, 0, 0, 0x02000000);
	check_sync_word(cpu, stats, init, ram, run, auth_write, 0, 0, 0x02000000);
	/* A known register blocked by SCTLR.UCT uses SYS64, not UNDEF. */
	check_sync_word(cpu, stats, init, ram, run, 0xd53b0024, 0, 0, 0x6232c081); /* CTR_EL0 */
	for (unsigned int mode = 4; mode <= 5; mode++) {
		__u64 state = 0xa00003c0U | mode;

		check_sync_word(cpu, stats, init, ram, run, 0xd5301084, mode, 0, 0x02000000); /* MRS OSLAR */
		check_sync_word(cpu, stats, init, ram, run, 0xd5101184, mode, 0, 0x02000000); /* MSR OSLSR */
		CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
		ram[0] = auth_write;
		ram[1] = auth_read + 2; /* Read into X6; X4 must stay intact. */
		ram[2] = ram[(0x800 + (mode == 5 ? 0x200 : 0)) / 4] = 0xf9000066; /* STR X6, [X3] */
		set_reg(cpu, ARM64_SYS_REG(3, 0, 12, 0, 0), RAM + 0x800);
		set_reg(cpu, CORE(regs.pc), RAM);
		set_reg(cpu, CORE(regs.pstate), state);
		set_reg(cpu, CORE(regs.regs[3]), DEVICE);
		set_reg(cpu, CORE(regs.regs[4]), 0x5555);
		set_reg(cpu, CORE(regs.regs[6]), 0xaaaa);
		CHECK(run_until_exit(cpu, stats), 0);
		CHECK(run->exit_reason, KVM_EXIT_MMIO);
		CHECK(run->mmio.phys_addr, DEVICE);
		CHECK(get_reg(cpu, CORE(regs.pc)), RAM + 8);
		CHECK(get_reg(cpu, CORE(regs.pstate)), state);
		CHECK(get_reg(cpu, CORE(regs.regs[4])), 0x5555);
		CHECK(get_reg(cpu, CORE(regs.regs[6])), 0);
	}
	print("PASS el1kvm DBGAUTHSTATUS RAZ/WI, OSLAR/OSLSR direction and CTR_EL0 SYS64\n");
}

static void exercise_id_register_policy(int cpu, int stats, struct kvm_vcpu_init *init,
					__u32 *ram, struct kvm_run *run)
{
	const __u64 vbar = ARM64_SYS_REG(3, 0, 12, 0, 0);
	const __u64 esr = ARM64_SYS_REG(3, 0, 5, 2, 0);

	__u64 fast_before = metric(stats, "el1_fast_mrs");
	/* CRm=0 is sparse: MIDR, MPIDR, REVIDR, CLIDR and AIDR. */
	static const struct { unsigned int op1, op2; __u64 value; } fixed[] = {
		{ 0, 0, 0x410fd083 }, { 0, 5, 0x80000000 }, { 0, 6, 0 },
		{ 1, 1, 0x09200004 }, { 1, 7, 0 },
	};

	for (unsigned int crm = 0; crm <= 7; crm++) {
		unsigned int count = crm ? 8 : sizeof(fixed) / sizeof(fixed[0]);

		for (unsigned int i = 0; i < count; i++) {
			unsigned int op1 = crm ? 0 : fixed[i].op1, op2 = crm ? i : fixed[i].op2;
			__u64 id = ARM64_SYS_REG(3, op1, 0, crm, op2), original = get_reg(cpu, id);
			__u64 other = ~original;
			struct kvm_one_reg one = { .id = id, .addr = (unsigned long)&other };
			__u32 mrs = 0xd5380004 | (op1 << 16) | (crm << 8) | (op2 << 5);
			__u32 msr = mrs & ~(1U << 21);
			int wi = (crm == 1 && op2 != 3) || crm == 2 ||
				 (crm == 3 && (op2 < 3 || op2 == 4 || op2 == 6));

			if (!crm)
				CHECK(original, fixed[i].value);
			set_reg(cpu, id, original);
			CHECK(IO(cpu, KVM_SET_ONE_REG, &one), wi ? 0 : -EINVAL);
			CHECK(get_reg(cpu, id), original);
			check_sync_word(cpu, stats, init, ram, run, mrs, 0, 0, 1U << 25);
			check_sync_word(cpu, stats, init, ram, run, msr, 0, 0, 1U << 25);
			for (unsigned int mode = 4; mode <= 5; mode++) {
				unsigned int vector = 0x800 + (mode == 5 ? 0x200 : 0);
				__u64 state = 0xa00003c0U | mode;

				CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
				ram[0] = mrs;
				ram[1] = msr; /* Even writing the unchanged ID must fault. */
				ram[2] = ram[vector / 4] = 0xf9000062; /* STR X2, [X3] */
				set_reg(cpu, vbar, RAM + 0x800);
				set_reg(cpu, CORE(regs.pc), RAM);
				set_reg(cpu, CORE(regs.pstate), state);
				set_reg(cpu, CORE(regs.regs[3]), DEVICE);
				set_reg(cpu, CORE(regs.regs[4]), other);
				CHECK(run_until_exit(cpu, stats), 0);
				CHECK(run->exit_reason, KVM_EXIT_MMIO);
				CHECK(run->mmio.phys_addr, DEVICE);
				CHECK(get_reg(cpu, CORE(regs.pc)), RAM + vector);
				CHECK(get_reg(cpu, CORE(elr_el1)), RAM + 4);
				CHECK(get_reg(cpu, CORE(spsr[KVM_SPSR_EL1])), state);
				CHECK(get_reg(cpu, esr), 1U << 25);
				CHECK(get_reg(cpu, CORE(regs.regs[4])), original);
			}
		}
	}
	CHECK(metric(stats, "el1_fast_mrs") - fast_before, 2); /* MPIDR in EL1t and EL1h */
	print("PASS el1kvm 61 ID registers including MIDR/MPIDR/REVIDR/CLIDR/AIDR, guest MRS/MSR privilege and VMM invariant/write-ignore policy\n");
}

static void exercise_hvc_smc_events(int cpu, int stats, struct kvm_vcpu_init *init,
				   __u32 *ram, struct kvm_run *run)
{
	for (unsigned int mode = 4; mode <= 5; ++mode) {
		__u64 state = 0xa00003c0U | mode, hvc, wfe;

		CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
		hvc = metric(stats, "hvc_exit_stat");
		wfe = metric(stats, "wfe_exit_stat");
		ram[0] = 0xd41fffe2; /* HVC #65535: SMCCC_VERSION */
		ram[1] = 0xaa0003e4; /* MOV X4, X0 */
		ram[2] = 0x528000e1; /* MOV W1, #7 */
		ram[3] = 0xd4000023; /* SMC #1: not supported */
		ram[4] = 0xd50320bf; /* SEVL */
		ram[5] = 0xd503205f; /* WFE: consumes the local event */
		ram[6] = 0xd503205f; /* WFE: yields without blocking */
		ram[7] = 0xf90000a0; /* STR X0, [X5]: MMIO */
		set_reg(cpu, CORE(regs.pc), RAM);
		set_reg(cpu, CORE(regs.pstate), state);
		set_reg(cpu, CORE(regs.regs[0]), 0x80000000U);
		set_reg(cpu, CORE(regs.regs[5]), DEVICE);
		CHECK(run_until_exit(cpu, stats), 0);
		CHECK(run->exit_reason, KVM_EXIT_MMIO);
		CHECK(run->mmio.phys_addr, DEVICE);
		CHECK(run->mmio.is_write, 1);
		CHECK(get_reg(cpu, CORE(regs.pc)), RAM + 28);
		CHECK(get_reg(cpu, CORE(regs.pstate)), state);
		CHECK(get_reg(cpu, CORE(regs.regs[0])), ~0ULL);
		CHECK(get_reg(cpu, CORE(regs.regs[1])), 7);
		CHECK(get_reg(cpu, CORE(regs.regs[4])), 0x10001);
		CHECK(metric(stats, "hvc_exit_stat") - hvc, 1);
		CHECK(metric(stats, "wfe_exit_stat") - wfe, 1);
	}
	print("PASS el1kvm EL1t/EL1h HVC/SMC retirement, SEVL and first/second WFE\n");
}

static void exercise_timer_access(int cpu, int stats, struct kvm_vcpu_init *init,
				  __u32 *ram, struct kvm_run *run)
{
	const __u64 ctl = ARM64_SYS_REG(3, 0, 14, 1, 0);
	const __u64 esr = ARM64_SYS_REG(3, 0, 5, 2, 0);
	const __u64 vbar = ARM64_SYS_REG(3, 0, 12, 0, 0);
	const struct { __u32 word, syndrome, gate; } ops[] = {
		{ 0xd53be004, 0x6230f881, 3 }, /* CNTFRQ */
		{ 0xd53be024, 0x6232f881, 1 }, /* CNTPCT */
		{ 0xd53be044, 0x6234f881, 2 }, /* CNTVCT */
		{ 0xd53be204, 0x6230f885, 512 }, /* CNTP_TVAL */
		{ 0xd53be224, 0x6232f885, 512 }, /* CNTP_CTL */
		{ 0xd53be244, 0x6234f885, 512 }, /* CNTP_CVAL */
		{ 0xd53be304, 0x6230f887, 256 }, /* CNTV_TVAL */
		{ 0xd53be324, 0x6232f887, 256 }, /* CNTV_CTL */
		{ 0xd53be344, 0x6234f887, 256 }, /* CNTV_CVAL */
		{ 0xd51be244, 0x6234f884, 512 }, /* write CNTP_CVAL */
		{ 0xd51be344, 0x6234f886, 256 }, /* write CNTV_CVAL */
	};
	const __u32 controls[] = { 0, 1, 2, 256, 512, 771 };
	const __u64 state = 0xa00003c0, cookie = 0x123456789abcULL;

	CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
	CHECK(get_reg(cpu, ctl), 0);
	set_reg(cpu, ctl, ~0ULL);
	CHECK(get_reg(cpu, ctl), 0x3ff);
	ram[0] = 0xd518e104; /* MSR CNTKCTL_EL1, X4 */
	ram[1] = 0xd538e105; /* MRS X5, CNTKCTL_EL1 */
	ram[2] = 0xf900007f; /* STR XZR, [X3] */
	set_reg(cpu, CORE(regs.pc), RAM);
	set_reg(cpu, CORE(regs.regs[3]), DEVICE);
	set_reg(cpu, CORE(regs.regs[4]), ~0x155ULL);
	policy_exit(cpu, stats, run);
	CHECK(get_reg(cpu, CORE(regs.regs[5])), 0x2aa);
	CHECK(get_reg(cpu, ctl), 0x2aa);

	for (unsigned int i = 0; i < sizeof(ops) / sizeof(*ops); ++i) {
		for (unsigned int j = 0; j < sizeof(controls) / sizeof(*controls); ++j) {
			unsigned int allow = (controls[j] & ops[i].gate) != 0;
			CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
			CHECK(get_reg(cpu, ctl), 0);
			set_reg(cpu, ctl, controls[j]);
			set_reg(cpu, vbar, RAM + 0x800);
			set_reg(cpu, CORE(regs.pc), RAM);
			set_reg(cpu, CORE(regs.pstate), state);
			set_reg(cpu, CORE(regs.regs[3]), DEVICE);
			set_reg(cpu, CORE(regs.regs[4]), cookie);
			ram[0] = ops[i].word;
			ram[1] = ram[0xc00 / 4] = 0xf900007f;
			policy_exit(cpu, stats, run);
			CHECK(get_reg(cpu, CORE(regs.pc)), RAM + (allow ? 4 : 0xc00));
			CHECK(get_reg(cpu, esr), allow ? 0 : ops[i].syndrome);
			if (!allow) {
				CHECK(get_reg(cpu, CORE(regs.regs[4])), cookie);
				CHECK(get_reg(cpu, CORE(elr_el1)), RAM);
				CHECK(get_reg(cpu, CORE(spsr[KVM_SPSR_EL1])), state);
			}
			if (i >= 9)
				CHECK(get_reg(cpu, i == 9 ? KVM_REG_ARM_PTIMER_CVAL : KVM_REG_ARM_TIMER_CVAL),
				      allow ? cookie : 0);
		}
	}
	print("PASS el1kvm CNTKCTL reset/RES0, MSR/MRS/ONE_REG and 66 EL0 timer access cases\n");

	/* Wait longer than a period of CNTVCT[15] with the vCPU out of
	 * KVM_RUN. Disable the stream before entry to isolate its one latch. */
	for (unsigned int config = 0; config < 3; ++config) {
		const long pause[2] = { 0, 8000000 };

		CHECK(IO(cpu, KVM_ARM_VCPU_INIT, init), 0);
		set_reg(cpu, ctl, config == 0 ? 0 : config == 1 ? 0xf4 : 0xfc);
		CHECK(SYS(nanosleep, pause, 0, 0), 0);
		set_reg(cpu, ctl, 0);
		set_reg(cpu, vbar, RAM + 0x800);
		set_reg(cpu, ARM64_SYS_REG(3, 0, 1, 0, 0), 0xc50078 & ~(1U << 18));
		set_reg(cpu, CORE(regs.pc), RAM);
		set_reg(cpu, CORE(regs.pstate), state);
		set_reg(cpu, CORE(regs.regs[3]), DEVICE);
		ram[0] = ram[1] = 0xd503205f; /* WFE */
		ram[2] = ram[0xc00 / 4] = 0xf900007f;
		policy_exit(cpu, stats, run);
		CHECK(get_reg(cpu, CORE(regs.pc)), RAM + 0xc00);
		CHECK(get_reg(cpu, esr), 0x06000001);
		CHECK(get_reg(cpu, CORE(elr_el1)), RAM + (config ? 4 : 0));
		CHECK(get_reg(cpu, CORE(spsr[KVM_SPSR_EL1])), state);
	}
	print("PASS el1kvm virtual-counter events consume one EL0 WFE before the next trap\n");
}

static void exercise_policy(int cpu, int stats, struct kvm_vcpu_init *init, __u32 *ram)
{
	extern const __u32 restricted_ops[7];
	static const __u32 syndromes[] = {
		0x02000000, 0x02000000, 0x6232d085, 0x02000000,
		0x6212dc88, 0x02000000, 0x6234f881,
	};
	static const __u32 undefined[] = {
		0, 0xffffffff, 0x54000010, /* UDF, unallocated, BC.cond (HBC off) */
		0xd69f0bff, 0xd5031000, 0xd503103f, /* ERETAA, WFET, WFIT */
		0xf8408484, 0xa9401084, 0xa8c11484, /* overlapping LDR/LDP */
		0xc8047c84, 0x91800000, /* STXR overlap, ADDG */
		0xd51be004, 0xd51be024, 0xd51be044, /* MSR CNTFRQ, CNTPCT, CNTVCT */
		0xd50042bf, 0xd5087504, 0xd5088304, /* SPSel #2, IC/TLBI invalid Rt */
		0xd5087904, 0xd50c7884, /* AT S1E1RP and S12E1R absent */
	};
	static const __u32 comments[] = { 0, 0x1234, 0x5348, 0x5ff, 0x800, 0xffff };
	struct kvm_run *run = (void *)sys6(__NR_mmap, 0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, cpu, 0);

	CHECK((long)run >= 0, 1);
	/* SP_EL0 is unavailable with the EL1t stack selected. EL0 must not
	 * use EL1h literals or a privileged DAIF, TLBI or counter shortcut. */
	for (unsigned int i = 0; i < sizeof(restricted_ops) / sizeof(*restricted_ops); ++i)
		check_sync_word(cpu, stats, init, ram, run, restricted_ops[i], i ? 0 : 4, 0, syndromes[i]);
	for (unsigned int mode = 0; mode <= 5; mode += mode == 0 ? 4 : 1) {
		for (unsigned int i = 0; i < sizeof(undefined) / sizeof(*undefined); ++i)
			check_sync_word(cpu, stats, init, ram, run, undefined[i], mode, 3, 1U << 25);
		/* Every private immediate, including every possible Rt. */
		for (unsigned int imm = 0x600; imm <= 0x7ff; ++imm)
			check_sync_word(cpu, stats, init, ram, run, 0xd4200000U | (imm << 5),
					mode, 0, 0xf2000000U | imm);
		for (unsigned int i = 0; i < sizeof(comments) / sizeof(*comments); ++i)
			check_sync_word(cpu, stats, init, ram, run, 0xd4200000U | (comments[i] << 5),
					mode, 0, 0xf2000000U | comments[i]);
	}
	const __u32 privileged[] = { 0xd4000002, 0xd4000022, 0xd4000003, 0xd41fffe3,
				     0xd5087804, 0xd5087824, 0xd5087844, 0xd5087864,
				     0xd5087644, 0xd5087a44, 0xd5087e44, 0xd5387404,
				     0xd5381044, 0xd53800a4, 0xd538d024, 0xd51bd064 };
	for (unsigned int i = 0; i < sizeof(privileged) / sizeof(*privileged); ++i)
		check_sync_word(cpu, stats, init, ram, run, privileged[i], 0, 0, 1U << 25);
	check_sync_word(cpu, stats, init, ram, run, 0xd5384244, 0, 0, 1U << 25); /* CurrentEL */
	check_sync_word(cpu, stats, init, ram, run, 0xd503207f, 0, 0, 0x06000000); /* WFI */
	check_sync_word(cpu, stats, init, ram, run, 0xd503205f, 0, 0, 0x06000001); /* WFE */
	CHECK(metric(stats, "el1_fast_mrs"), 0);
	exercise_fp_policy(cpu, stats, init, ram, run);
	exercise_state_policy(cpu, stats, init, ram, run);
	exercise_id_register_policy(cpu, stats, init, ram, run);
	exercise_crc32_profile(cpu, stats, init, ram, run);
	exercise_sysreg_permissions(cpu, stats, init, ram, run);
	exercise_branch_alignment(cpu, stats, init, ram, run);
	exercise_hvc_smc_events(cpu, stats, init, ram, run);
	CHECK(SYS(munmap, run, PAGE, 0), 0);
	print("PASS el1kvm EL0/EL1t/EL1h SYS64, UNDEF, WFI, original BRK immediates and vectors\n");
}

static void exercise_daif_rules(int cpu, int stats, struct kvm_vcpu_init *init, __u32 *ram,
				struct kvm_run *run)
{
	extern const __u32 el0_daif_driver[], el0_daif_driver_end[];
	static const struct { __u32 word, esr; } denied[] = {
		{ 0xd53b4224, 0x6232d085 }, /* MRS X4, DAIF */
		{ 0xd51b4224, 0x6232d084 }, /* MSR DAIF, X4 */
		{ 0xd50342df, 0x620cd3e4 }, /* MSR DAIFSet, #2 */
		{ 0xd50342ff, 0x620ed3e4 }, /* MSR DAIFClr, #2 */
	};
	__u64 hits = metric(stats, "el1_fast_daif");

	for (unsigned int i = 0; i < 3; i++) {
		/* Same guest PC and encoding; only the virtual UMA rule changes. */
		if (i == 1) {
			for (unsigned int j = 0; j < sizeof(denied) / sizeof(*denied); j++)
				check_sync_word(cpu, stats, init, ram, run, denied[j].word, 0, 0, denied[j].esr);
			CHECK(metric(stats, "el1_fast_daif"), hits);
			continue;
		}
		policy_program(cpu, init, ram, el0_daif_driver, el0_daif_driver_end, 0);
		set_reg(cpu, ARM64_SYS_REG(3, 0, 1, 0, 0), 1U << 9); /* UMA */
		set_reg(cpu, CORE(regs.pstate), 0);
		set_reg(cpu, CORE(regs.regs[2]), 0x180);
		policy_exit(cpu, stats, run);
		CHECK(get_reg(cpu, CORE(regs.regs[4])), 0);
		CHECK(get_reg(cpu, CORE(regs.regs[5])), 0x80);
		CHECK(get_reg(cpu, CORE(regs.regs[6])), 0x180);
		CHECK(get_reg(cpu, CORE(regs.regs[7])), 0x100);
		CHECK(get_reg(cpu, CORE(regs.pstate)), 0x100);
		hits += 7;
		CHECK(metric(stats, "el1_fast_daif"), hits);
	}
	print("PASS EL0 DAIF rule arm/revoke/rearm, seven gate commits and four precise misses\n");
}

static void exercise_mask(void)
{
	extern const __u32 mask_driver[], mask_driver_end[], mask_resume[];
	struct kvm_run *run;
	__u32 *ram = (void *)sys6(__NR_mmap, 0, PAGE, PROT_READ | PROT_WRITE,
				  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	struct kvm_userspace_memory_region region = {
		.guest_phys_addr = RAM, .userspace_addr = (unsigned long)ram, .memory_size = PAGE,
	};
	struct kvm_irq_level irq = { .irq = KVM_ARM_IRQ_CPU_IRQ, .level = 1 };
	struct kvm_vcpu_init init;
	unsigned long len = (unsigned long)mask_driver_end - (unsigned long)mask_driver;
	int dev, vm, cpu, stats;

	CHECK((long)ram >= 0 && len < PAGE, 1);
	slices = 0;
	dev = FD(OPEN("/dev/kvm", O_RDWR | O_CLOEXEC));
	vm = FD(IO(dev, KVM_CREATE_VM, 0));
	CLOSE(dev);
	CHECK(IO(vm, KVM_ARM_PREFERRED_TARGET, &init), 0);
	init.features[0] = 1U << KVM_ARM_VCPU_PSCI_0_2;
	cpu = FD(IO(vm, KVM_CREATE_VCPU, 0));
	CHECK(IO(cpu, KVM_ARM_VCPU_INIT, &init), 0);
	stats = FD(IO(cpu, KVM_GET_STATS_FD, 0));
	for (unsigned int i = 0; i < len / 4; ++i)
		ram[i] = mask_driver[i];
	CHECK(IO(vm, KVM_SET_USER_MEMORY_REGION, &region), 0);
	set_reg(cpu, CORE(regs.pc), RAM);
	set_reg(cpu, ARM64_SYS_REG(3, 0, 12, 0, 0), RAM + 0x800);
	CHECK(run_until_exit(cpu, stats), -EAGAIN);
	CHECK(metric(stats, "wfi_exit_stat"), 1);
	CHECK(get_reg(cpu, CORE(regs.pstate)) & 0x3c0, 0x280);
	CHECK(get_reg(cpu, CORE(regs.regs[1])), 0xcafe);
	CHECK(metric(stats, "el1_fast_daif"), 5 + 62 + 3 + 140 + 1);
	CHECK(metric(stats, "el1_fast_indirect"), 0);
	CHECK(metric(stats, "el1_fast_ic"), 0);
	CHECK(IO(vm, KVM_IRQ_LINE, &irq), 0);
	CHECK(run_until_exit(cpu, stats), 0);
	CHECK(get_reg(cpu, CORE(regs.regs[4])), 0x1111);
	CHECK(get_reg(cpu, CORE(regs.regs[5])), 0);
	CHECK(get_reg(cpu, CORE(regs.regs[6])), RAM + (unsigned long)mask_resume - (unsigned long)mask_driver);
	CHECK(get_reg(cpu, CORE(regs.regs[7])) & 0x3c0, 0x200);
	CHECK(get_reg(cpu, CORE(regs.regs[8])), 0x3c0);
	CHECK(metric(stats, "el1_sys_daif"), 1);
	CHECK(metric(stats, "el1_fast_daif"), 212);
	CHECK(metric(stats, "irq_injections"), 1);
	CHECK(metric(stats, "system_events"), 1);
	CHECK(metric(stats, "emulation_failures"), 0);
	irq.level = 0;
	CHECK(IO(vm, KVM_IRQ_LINE, &irq), 0);
	exercise_policy(cpu, stats, &init, ram);
	CHECK(metric(stats, "el1_fast_daif"), 212 + 7); /* policy_user with UMA enabled */
	CHECK(metric(stats, "el1_fast_mrs"), 4); /* CPACR, inactive SP_EL0, MPIDR in both EL1 modes */
	CHECK(metric(stats, "el1_fast_tlbi"), 0);
	CHECK(metric(stats, "el1_fast_counter"), 0);
	CHECK(metric(stats, "emulation_failures"), 0);
	CHECK(metric(stats, "el1_fast_indirect"), 0);
	print("PASS el1kvm EL1t and EL0 register and TLBI access checks\n");
	exercise_literals(cpu, stats, &init, ram);
	exercise_sysregs(cpu, stats, &init, ram);
	exercise_counter(cpu, stats, &init, ram);
	run = (void *)sys6(__NR_mmap, 0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, cpu, 0);
	CHECK((long)run >= 0, 1);
	exercise_timer_access(cpu, stats, &init, ram, run);
	CHECK(SYS(munmap, run, PAGE, 0), 0);
	exercise_el0_query(cpu, stats, &init, ram);
	exercise_el0_zero(cpu, stats, &init, ram);
	exercise_el0_ld1(cpu, stats, &init, ram);
	exercise_el0_cache(cpu, stats, &init, ram);
	exercise_branches(vm, cpu, stats, &init, ram);
	run = (void *)sys6(__NR_mmap, 0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, cpu, 0);
	CHECK((long)run >= 0, 1);
	exercise_debug_state(cpu, stats, &init, ram, run);
	exercise_daif_rules(cpu, stats, &init, ram, run);
	CHECK(SYS(munmap, run, PAGE, 0), 0);
	CLOSE(stats);
	CLOSE(cpu);
	CLOSE(vm);
	CHECK(SYS(munmap, ram, PAGE, 0), 0);
	print("PASS el1kvm DAIF X0-X30, ZR, immediate masks, NZCV, packed counts and pending IRQ\n");
}
#endif

#ifdef SH_DEVICE
static long thread_ns(void)
{
	long t[2];

	CHECK(SYS(clock_gettime, 3 /* CLOCK_THREAD_CPUTIME_ID */, t, 0), 0);
	return t[0] * 1000000000L + t[1];
}

/* Keep setup, counter reads and result validation outside the timed loop.
 * Fresh code contents force every scan page through sh_install_code. */
static void fixed_benchmark(int overhead)
{
	extern const __u32 branch_loops[], branch_loops_end[], loop_direct[], loop_ret[];
	extern const __u32 loop_br3[], loop_br29[], loop_blr3[], loop_blr29[];
	extern const __u32 loop_ic0[], loop_ic1[], loop_ic18[], loop_ic30[], loop_cpacr[];
	extern const __u32 loop_tlbi0[], loop_tlbi1[], loop_tlbi18[], loop_tlbi30[];
	enum { DIRECT, INDIRECT, IC, TLBI, CPACR, FP_ON, MPIDR, USER_TLS, RO_TLS, CONTEXT, TLS1, TLS30, DAIF1, DAIF30, SCAN };
	static const struct trial {
		const char *name;
		const __u32 *entry;
		int type;
	} branches[] = {
		{ "direct", loop_direct, DIRECT }, { "ret", loop_ret, INDIRECT },
		{ "br3", loop_br3, INDIRECT }, { "br29", loop_br29, INDIRECT },
		{ "blr3", loop_blr3, INDIRECT }, { "blr29", loop_blr29, INDIRECT },
	}, costs[] = {
		{ "ic0", loop_ic0, IC }, { "ic1", loop_ic1, IC },
		{ "ic18", loop_ic18, IC }, { "ic30", loop_ic30, IC },
		{ "tlbi0", loop_tlbi0, TLBI }, { "tlbi1", loop_tlbi1, TLBI },
		{ "tlbi18", loop_tlbi18, TLBI }, { "tlbi30", loop_tlbi30, TLBI },
		{ "fp-off", loop_cpacr, CPACR }, { "fp-on", loop_cpacr, FP_ON },
		{ "mpidr", loop_cpacr, MPIDR }, { "user-tls", loop_cpacr, USER_TLS },
		{ "ro-tls", loop_cpacr, RO_TLS }, { "context", loop_cpacr, CONTEXT },
		{ "tls1", loop_cpacr, TLS1 }, { "tls30", loop_cpacr, TLS30 },
		{ "daif1", loop_cpacr, DAIF1 }, { "daif30", loop_cpacr, DAIF30 },
		{ "scan", loop_direct, SCAN },
	};
	const struct trial *cases = overhead ? costs : branches;
	const unsigned int count = (overhead ? sizeof(costs) : sizeof(branches)) / sizeof(*cases);
	const unsigned int pages = 512;
	const unsigned long bytes = (overhead ? 2 + pages : 1) * PAGE;
	/* Count this thread in both EL0 and EL1. Skip the cycle metric if
	 * unavailable, and never extrapolate multiplexed samples. */
	static struct perf_event_attr attr = {
		.size = sizeof(attr), .type = PERF_TYPE_HARDWARE, .config = PERF_COUNT_HW_CPU_CYCLES,
		.read_format = PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING,
		.disabled = 1,
	};
	int pmu = sys6(__NR_perf_event_open, (long)&attr, 0, -1, -1, 0, 0);
	unsigned long len = (unsigned long)branch_loops_end - (unsigned long)branch_loops;
	__u32 *ram = (void *)sys6(__NR_mmap, 0, bytes, PROT_READ | PROT_WRITE,
				  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	struct kvm_userspace_memory_region region = {
		.guest_phys_addr = RAM, .userspace_addr = (unsigned long)ram, .memory_size = bytes,
	};
	struct kvm_vcpu_init init;
	int dev = FD(OPEN("/dev/kvm", O_RDWR | O_CLOEXEC));
	int vm = FD(IO(dev, KVM_CREATE_VM, 0));
	int cpu = FD(IO(vm, KVM_CREATE_VCPU, 0));
	int stats = FD(IO(cpu, KVM_GET_STATS_FD, 0));
	struct kvm_run *run = (void *)sys6(__NR_mmap, 0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, cpu, 0);

	CHECK((long)ram >= 0 && (long)run >= 0 && len < PAGE, 1);
	CHECK(IO(vm, KVM_ARM_PREFERRED_TARGET, &init), 0);
	init.features[0] = 1U << KVM_ARM_VCPU_PSCI_0_2;
	for (unsigned int i = 0; i < len / 4; ++i)
		ram[i] = branch_loops[i];
	CHECK(IO(vm, KVM_SET_USER_MEMORY_REGION, &region), 0);
	for (unsigned int round = 0; round < 7; ++round) {
		for (unsigned int i = 0; i < count; ++i) {
			unsigned int k = (i + round) % count;
			int type = cases[k].type;
			unsigned int loops = type == SCAN ? pages : type >= CPACR ? 8192 : overhead ? 65536 : 262144;
			unsigned long offset = (unsigned long)cases[k].entry - (unsigned long)branch_loops;
			int read = type >= CPACR && type < SCAN;
			const char *fast = type == IC ? "el1_fast_ic" : type == TLBI ? "el1_fast_tlbi" :
				!read ? "el1_fast_indirect" : type >= DAIF1 ? "el1_fast_daif" : "el1_fast_mrs";
			const char *total = type == IC ? "el1_sys_ic" : type == TLBI ? "el1_sys_tlbi" :
				type == SCAN ? "el1_code_pages" : !read ? "el1_indirect" :
				type >= DAIF1 ? "el1_sys_daif" : type == USER_TLS || type == RO_TLS ||
				type == TLS1 || type == TLS30 ? "el1_sys_tls" : "el1_sys_mrs";
			__u64 expected = 0;
			unsigned int dst = 8;
			__u64 initial = metric(stats, fast), all = metric(stats, total);
			__u64 timeslices = metric(stats, "el1_timeslices"), cycles = 0;
			long start, ns, ret, retries = 0;

			CHECK(IO(cpu, KVM_ARM_VCPU_INIT, &init), 0);
			CHECK(offset < len, 1);
			if (type == IC || type == TLBI) {
				__u64 target = type == IC ? RAM + PAGE : (RAM + PAGE) >> 12;

				set_reg(cpu, CORE(regs.regs[0]), target);
				set_reg(cpu, CORE(regs.regs[1]), target);
				set_reg(cpu, CORE(regs.regs[18]), target);
				set_reg(cpu, CORE(regs.regs[30]), target);
			} else if (read) {
				/* Patch only the MRS word. Keep the input for the fresh-page
				 * workload and the loop layout identical across versions. */
				static const __u32 op[] = {
					[CPACR] = 0xd5381048, [FP_ON] = 0xd5381048,
					[MPIDR] = 0xd53800a8, [USER_TLS] = 0xd53bd048,
					[RO_TLS] = 0xd53bd068, [CONTEXT] = 0xd538d028,
					[TLS1] = 0xd538d081, [TLS30] = 0xd538d09e,
					[DAIF1] = 0xd53b4221, [DAIF30] = 0xd53b423e,
				};
				__u64 id = ARM64_SYS_REG(0, 0, 0, 0, 0) | ((op[type] >> 5) & 0xffff);

				ram[offset / 4] = op[type];
				dst = op[type] & 31;
				if (type >= DAIF1)
					expected = 0x3c0;
				else if (type == MPIDR)
					expected = get_reg(cpu, id);
				else {
					expected = type == CPACR ? 0 : type == FP_ON ? 3U << 20 : 0x12345678;
					set_reg(cpu, id, expected);
				}
				set_reg(cpu, CORE(regs.regs[dst]), ~0ULL);
			} else if (type == SCAN) {
				/* Only the leading B executes. The rest mixes ordinary
				 * code with payload data, including unallocated words. */
				unsigned int seed = 0x9924f5;

				offset = 2 * PAGE;
				for (unsigned int j = 0; j < pages; ++j) {
					__u32 *page = ram + (j + 2) * (PAGE / 4);

					for (unsigned int l = 0; l < PAGE / 4; ++l) {
						seed = seed * 1664525U + 1013904223U;
						page[l] = (seed & 7) ? branch_loops[(seed >> 8) % (len / 4)] : seed;
					}
					page[0] = 0x14000400; /* B .+4096 */
					page[1] = round;
					if (j + 1 == pages) {
						page[0] = 0xd2800004; /* MOV X4, #0 */
						page[2] = 0xd4000002; /* HVC #0 */
						page[1] = 0xd503201f;
						page[3] = round;
					}
				}
				set_reg(cpu, CORE(regs.regs[0]), 0x84000008);
			}
			set_reg(cpu, CORE(regs.pc), RAM + offset);
			set_reg(cpu, CORE(regs.regs[4]), loops);
			if (pmu >= 0)
				CHECK(IO(pmu, PERF_EVENT_IOC_ENABLE, 0), 0);
			start = thread_ns();
			do {
				ret = IO(cpu, KVM_RUN, 0);
			} while (ret == -EAGAIN && ++retries < 1000);
			ns = thread_ns() - start;
			if (pmu >= 0) {
				struct { __u64 value, enabled, running; } sample;

				CHECK(IO(pmu, PERF_EVENT_IOC_DISABLE, 0), 0);
				CHECK(SYS(read, pmu, &sample, sizeof(sample)), sizeof(sample));
				if (sample.enabled == sample.running)
					cycles = sample.value;
				CHECK(IO(pmu, PERF_EVENT_IOC_RESET, 0), 0);
			}
			CHECK(ret, 0);
			CHECK(run->exit_reason, KVM_EXIT_SYSTEM_EVENT);
			CHECK(get_reg(cpu, CORE(regs.regs[4])), 0);
			CHECK(metric(stats, "el1_timeslices") - timeslices, retries);
			initial = metric(stats, fast) - initial;
			all = metric(stats, total) - all;
			if (type == IC || type == TLBI) {
				CHECK(initial + all, loops);
				CHECK(initial > loops * 9 / 10 && all > 0, 1);
			} else if (read) {
				CHECK(all + initial, loops);
				CHECK(get_reg(cpu, CORE(regs.regs[dst == 1 ? 9 : dst])), expected);
			} else {
				CHECK(all, type == DIRECT ? 0 : loops);
				CHECK(initial, type == INDIRECT ? loops : 0);
			}
			CHECK(metric(stats, "emulation_failures"), 0);
			print(round ? "sample " : "warmup ");
			number(round);
			print(" ");
			print(cases[k].name);
			print(" loops ");
			number(loops);
			print(" thread_ns ");
			number(ns);
			print(" cycles ");
			number(cycles);
			print("\n");
		}
	}
	SYS(exit_group, 0, 0, 0);
	__builtin_unreachable();
}

void branch_benchmark(void)
{
	fixed_benchmark(0);
}

void overhead_benchmark(void)
{
	fixed_benchmark(1);
}

void _start(void)
{
	exercise();
	exercise_dirty();
	exercise_ic();
	exercise_high();
	exercise_mask();
	SYS(exit_group, 0, 0, 0);
	__builtin_unreachable();
}
#else
/* The generated array contains only the arguments for this test case.
 * The child has its own Linux /dev/kvm. No adapter or alternate device.
 */
static void nested(void)
{
	static char *env[] = { "LD_LIBRARY_PATH=/lib", "HOME=/tmp", "TMPDIR=/tmp", 0 };
	static char *argv[] = {
#include "qemu_args.h"
		0
	};
	long pid;
	int status;

	CHECK(SYS(mount, "sysfs", "/sys", "sysfs"), 0);
	pid = SYS(clone, 17 /* SIGCHLD */, 0, 0);
	if (!pid) {
		long ret = SYS(execve, "/qemu", argv, env);

		print("execve returned ");
		number(ret);
		print("\n");
		SYS(exit_group, 127, 0, 0);
		__builtin_unreachable();
	}
	CHECK(pid > 0, 1);
	CHECK(SYS(wait4, pid, &status, 0), pid);
	CHECK(status, 0);
}

void _start(void)
{
	struct new_utsname uts;
	struct statx st;
	int module;

	/* This program belongs only in our generated test initramfs. */
	if (SYS(getpid, 0, 0, 0) != 1 || SYS(uname, &uts, 0, 0) || !equal(uts.release, UTS_RELEASE)) {
		SYS(exit_group, 126, 0, 0);
		__builtin_unreachable();
	}
	print("Linux test guest " UTS_RELEASE "\n");
	CHECK(SYS(mount, "devtmpfs", "/dev", "devtmpfs"), 0);
	CHECK(SYS(mount, "proc", "/proc", "proc"), 0);
	CHECK(OPEN("/dev/kvm", O_RDONLY), -ENOENT);
	module = FD(OPEN("/el1kvm.ko", O_RDONLY | O_CLOEXEC));
	CHECK(SYS(finit_module, module, "", 0), 0);
	CLOSE(module);
	CHECK(sys6(__NR_statx, AT_FDCWD, (long)"/dev/kvm", AT_SYMLINK_NOFOLLOW,
		   STATX_BASIC_STATS, (long)&st, 0), 0);
	CHECK(st.stx_mode, S_IFCHR | 0600);
	CHECK(st.stx_rdev_major, 10);
	CHECK(st.stx_rdev_minor, 232);
	print("PASS /dev/kvm direct character device 10:232 mode 0600\n");
	exercise();
#if SH_NATIVE
	exercise_dirty();
	exercise_ic();
	exercise_high();
	exercise_mask();
#endif
	nested();
	CHECK(SYS(delete_module, "el1kvm", O_NONBLOCK, 0), 0);
	CHECK(OPEN("/dev/kvm", O_RDONLY), -ENOENT);
	print("PASS el1kvm unloaded in test guest\n");
	finish();
}
#endif
