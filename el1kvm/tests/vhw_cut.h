/* SPDX-License-Identifier: GPL-2.0-only */
/* Serialized VMM-side prototype, shared by the reference and device tests.
 * Tickets are local to this driver. KVM has no ticket or VM-freeze ioctl.
 * IO(), map_run(), drop(), set64(), get64() are supplied by the harness. */
#ifndef SH_TEST_VHW_CUT_H
#define SH_TEST_VHW_CUT_H

#define CUT_TLS ARM64_SYS_REG(3, 0, 13, 0, 4)
#define CUT_PC (KVM_REG_ARM64 | KVM_REG_ARM_CORE | KVM_REG_SIZE_U64 | KVM_REG_ARM_CORE_REG(regs.pc))
#define CUT_X(n) (KVM_REG_ARM64 | KVM_REG_ARM_CORE | KVM_REG_SIZE_U64 | KVM_REG_ARM_CORE_REG(regs.regs[n]))
#define CUT_CODE 0x400000ULL
#define CUT_IO 0x10000000ULL

static const __u32 cut_program[] = {
	0xf9400146, /* LDR X6,[X10] */
	0xf9000146, /* STR X6,[X10]: observe a management replacement after the read */
	0xd538d086, /* MRS X6,TPIDR_EL1 */
	0xf9000146, /* STR X6,[X10]: observe the latest TLS after pause or INIT */
};

struct cut_ticket {
	unsigned int space, cpu, epoch, serial;
};

struct cut_cpu {
	int fd;
	struct kvm_run *run;
	unsigned int epoch, serial;
	int pending, replace_x6;
	__u64 requested_x6; /* management intent, never used as architectural readback */
};

struct cut_vm {
	unsigned int space;
	int vm;
	void *ram;
	struct kvm_vcpu_init init;
	struct cut_cpu cpu[2];
	enum { CUT_SETUP, CUT_LIVE, CUT_DRAIN, CUT_PAUSED, CUT_DEAD } phase;
};

static void cut_power(struct cut_cpu *c, __u32 state)
{
	struct kvm_mp_state mp = { .mp_state = state };
	assert(!IO(c->fd, KVM_SET_MP_STATE, &mp));
	mp.mp_state = ~state;
	assert(!IO(c->fd, KVM_GET_MP_STATE, &mp) && mp.mp_state == state);
}

static void cut_open(struct cut_vm *v, int dev, unsigned int space)
{
	struct kvm_userspace_memory_region mem = { .guest_phys_addr = CUT_CODE, .memory_size = PAGE_SIZE };
	*v = (struct cut_vm){ .space = space, .phase = CUT_SETUP };
	v->vm = IO(dev, KVM_CREATE_VM, 0);
	assert(v->vm >= 0 && !IO(v->vm, KVM_ARM_PREFERRED_TARGET, &v->init));
	v->ram = new_ram(1);
	memcpy(v->ram, cut_program, sizeof(cut_program));
	mem.userspace_addr = (uintptr_t)v->ram;
	assert(!IO(v->vm, KVM_SET_USER_MEMORY_REGION, &mem));
	for (unsigned int i = 0; i < 2; i++) {
		struct cut_cpu *c = &v->cpu[i];
		c->fd = IO(v->vm, KVM_CREATE_VCPU, i);
		assert(c->fd >= 0 && !IO(c->fd, KVM_ARM_VCPU_INIT, &v->init));
		c->run = map_run(c->fd);
		cut_power(c, KVM_MP_STATE_STOPPED);
	}
	v->phase = CUT_PAUSED;
}

static void cut_close(struct cut_vm *v)
{
	assert(v->phase == CUT_PAUSED && !memcmp(v->ram, cut_program, sizeof(cut_program)));
	v->phase = CUT_DEAD;
	for (unsigned int i = 0; i < 2; i++) {
		assert(!v->cpu[i].pending && !v->cpu[i].replace_x6);
		cut_unmap(v->cpu[i].run);
		drop(v->cpu[i].fd);
	}
	drop(v->vm);
	assert(!munmap(v->ram, PAGE_SIZE));
}

static int cut_resume(struct cut_vm *v)
{
	if (v->phase != CUT_PAUSED)
		return -EBUSY;
	for (unsigned int i = 0; i < 2; i++)
		cut_power(&v->cpu[i], KVM_MP_STATE_RUNNABLE);
	v->phase = CUT_LIVE;
	return 0;
}

static struct cut_ticket cut_issue(struct cut_vm *v, unsigned int i, int write, __u64 expected)
{
	struct cut_cpu *c = &v->cpu[i];
	struct kvm_run *r = c->run;
	__u64 out;
	long ret;

	assert(v->phase == CUT_LIVE && !c->pending);
	do {
		ret = IO(c->fd, KVM_RUN, 0);
	} while (ret == -EINTR || ret == -EAGAIN);
	assert(!ret && r->exit_reason == KVM_EXIT_MMIO && r->mmio.is_write == write);
	assert(r->mmio.phys_addr == CUT_IO && r->mmio.len == sizeof(out));
	if (write) {
		memcpy(&out, r->mmio.data, sizeof(out));
		assert(out == expected);
	}
	c->pending = 1;
	return (struct cut_ticket){v->space, i, c->epoch, ++c->serial};
}

static void cut_stop(struct cut_vm *v)
{
	assert(v->phase == CUT_LIVE);
	v->phase = CUT_DRAIN; /* admission closed before the first STOPPED request */
	for (unsigned int i = 0; i < 2; i++)
		cut_power(&v->cpu[i], KVM_MP_STATE_STOPPED);
}

static int cut_request_x6(struct cut_vm *v, unsigned int i, __u64 value)
{
	struct cut_cpu *c = &v->cpu[i];
	if (v->phase != CUT_DRAIN || c->replace_x6)
		return -EBUSY;
	c->requested_x6 = value;
	c->replace_x6 = 1;
	return 0;
}

static int cut_seal(struct cut_vm *v)
{
	if (v->phase != CUT_DRAIN || v->cpu[0].pending || v->cpu[1].pending)
		return -EBUSY;
	/* One serialized caller. Do not expose a checkpoint or reopen admission
	 * until every requested replacement has succeeded. Failure aborts the test. */
	for (unsigned int i = 0; i < 2; i++) {
		struct cut_cpu *c = &v->cpu[i];
		if (c->replace_x6) {
			set64(c->fd, CUT_X(6), c->requested_x6);
			c->replace_x6 = 0;
		}
	}
	v->phase = CUT_PAUSED;
	return 0;
}

static void cut_boundary(struct cut_cpu *c, __u64 pc)
{
	c->run->immediate_exit = 1;
	assert(IO(c->fd, KVM_RUN, 0) == -EINTR);
	c->run->immediate_exit = 0;
	assert(c->run->exit_reason == KVM_EXIT_INTR && get64(c->fd, CUT_PC) == pc);
}

static int cut_reply(struct cut_vm *v, struct cut_ticket t, __u64 data, __u64 next_pc)
{
	struct cut_cpu *c;
	if (v->phase != CUT_DRAIN || t.space != v->space || t.cpu >= 2)
		return -ESTALE;
	c = &v->cpu[t.cpu];
	if (!c->pending || c->epoch != t.epoch || c->serial != t.serial)
		return -ESTALE;
	if (!c->run->mmio.is_write)
		memcpy(c->run->mmio.data, &data, sizeof(data));
	cut_boundary(c, next_pc);
	c->pending = 0;
	return 0;
}

/* A checkpoint of the three fields under study, not a VM migration image. */
struct cut_record { __u64 pc, x6, tls; };

static int cut_export(struct cut_vm *v, struct cut_record out[2])
{
	if (v->phase != CUT_PAUSED)
		return -EBUSY;
	for (unsigned int i = 0; i < 2; i++) {
		int fd = v->cpu[i].fd;
		out[i] = (struct cut_record){get64(fd, CUT_PC), get64(fd, CUT_X(6)), get64(fd, CUT_TLS)};
	}
	return 0;
}

static int cut_init(struct cut_vm *v, unsigned int i, int valid)
{
	struct cut_cpu *c = &v->cpu[i];
	struct kvm_vcpu_init init = v->init;
	int ret;
	if (v->phase != CUT_PAUSED)
		return -EBUSY;
	if (!valid)
		init.target = ~0U;
	ret = IO(c->fd, KVM_ARM_VCPU_INIT, &init);
	if (!ret) {
		c->epoch++;
		c->serial = 0;
		cut_power(c, KVM_MP_STATE_STOPPED); /* INIT made the vCPU runnable. */
	}
	return ret;
}

static void test_vhw_cut(int dev)
{
	struct cut_vm v[2];
	struct cut_ticket tickets[2][2], old[2][2] = {0};
	struct cut_record snap[2], after[2];
	unsigned int overwritten = 0, epoch_only = 0, serial_only = 0;

	for (unsigned int m = 0; m < 2; m++)
		cut_open(&v[m], dev, m + 1);
	for (unsigned int round = 0; round < 16; round++) {
		__u64 tag[2][2];
		for (unsigned int m = 0; m < 2; m++) {
			for (unsigned int i = 0; i < 2; i++) {
				int fd = v[m].cpu[i].fd;
				tag[m][i] = 0x100000000ULL + (round << 12) + (m << 8) + (i << 4);
				set64(fd, CUT_PC, CUT_CODE);
				set64(fd, CUT_X(10), CUT_IO);
				set64(fd, CUT_X(6), tag[m][i]);
				set64(fd, CUT_TLS, tag[m][i] + 1);
			}
		}
		for (unsigned int step = 0; step < 3; step++) {
			__u64 next = CUT_CODE + (step == 2 ? 16 : 4 * (step + 1));
			for (unsigned int m = 0; m < 2; m++) {
				assert(!cut_resume(&v[m]));
				for (unsigned int i = 0; i < 2; i++)
					tickets[m][i] = cut_issue(&v[m], i, step != 0, tag[m][i] + step + 3);
				cut_stop(&v[m]);
				if (!step)
					for (unsigned int i = 0; i < 2; i++) {
						assert(!cut_request_x6(&v[m], i, tag[m][i] + 4));
						assert(cut_request_x6(&v[m], i, 0) == -EBUSY);
					}
			}
			for (unsigned int j = 0; j < 2; j++) {
				unsigned int m = j ^ (round & 1), first = (m + step + round) & 1;
				struct cut_vm *s = &v[m];
				assert(cut_reply(s, tickets[1-m][first], 0, next) == -ESTALE);
				for (unsigned int k = 0; k < 2; k++) {
					unsigned int i = first ^ k;
					struct cut_cpu *c = &s->cpu[i];
					__u64 base = tag[m][i];
					assert(cut_seal(s) == -EBUSY && cut_export(s, snap) == -EBUSY);
					assert(cut_init(s, i, 1) == -EBUSY && cut_resume(s) == -EBUSY);
					if (step || round) {
						struct cut_ticket prior = old[m][i];
						assert(cut_reply(s, prior, 0, next) == -ESTALE);
						epoch_only += prior.serial == c->serial && prior.epoch != c->epoch;
						serial_only += prior.serial != c->serial && prior.epoch == c->epoch;
					}
					/* Deliberately bypass management ordering on one CPU. The
					 * pending KVM read may overwrite a premature SET_ONE_REG.
					 * This observation is not a portable pre-completion ABI. */
					if (!step && !k) {
						set64(c->fd, CUT_X(6), base + 2);
						assert(get64(c->fd, CUT_X(6)) == base + 2);
					}
					assert(!cut_reply(s, tickets[m][i], base + 3, next));
					assert(cut_reply(s, tickets[m][i], 0, next) == -ESTALE);
					if (!step) {
						__u64 observed = get64(c->fd, CUT_X(6));
						old[m][i] = tickets[m][i];
						if (!k)
							overwritten += observed == base + 3;
						else
							assert(observed == base + 3);
						assert(observed != base + 4); /* no early publication */
					}
				}
				assert(!cut_seal(s) && !cut_export(s, snap));
				for (unsigned int i = 0; i < 2; i++) {
					struct cut_cpu *c = &s->cpu[i];
					__u64 base = tag[m][i];
					assert(snap[i].pc == next && snap[i].x6 == base + (step == 2 ? 5 : 4));
					assert(snap[i].tls == base + (step == 2 ? 5 : 1));
					if (!step) {
						memset(c->run->mmio.data, 0, 8);
						cut_boundary(c, next);
						assert(get64(c->fd, CUT_X(6)) == base + 4);
					}
				}
				if (step == 1) {
					unsigned int target = round & 1, peer = target ^ 1;
					int fd = s->cpu[target].fd;
					assert(cut_init(s, target, 0) == -EINVAL && !cut_export(s, after));
					assert(!memcmp(snap, after, sizeof(snap)));
					assert(!cut_init(s, target, 1) && !cut_export(s, after));
					assert(!after[target].pc && !after[target].x6 && !after[target].tls);
					assert(!memcmp(&after[peer], &snap[peer], sizeof(snap[peer])));
					set64(fd, CUT_PC, next);
					set64(fd, CUT_X(10), CUT_IO);
					for (unsigned int i = 0; i < 2; i++)
						set64(s->cpu[i].fd, CUT_TLS, tag[m][i] + 5);
				}
				if (!j)
					assert(cut_export(&v[1-m], after) == -EBUSY);
			}
		}
	}
	for (unsigned int m = 0; m < 2; m++)
		cut_close(&v[m]);
	assert(epoch_only && serial_only);
	printf("PASS stale tickets: only epoch differs=%u, only serial differs=%u\n", epoch_only, serial_only);
	printf("OBSERVE early X6 replacement overwritten by MMIO completion %u/32\n", overwritten);
	puts("PASS vHW cut: 2 VMs, 4 endpoints, 96 cuts, 64 reads, 128 writes, 32 scoped resets");
}
#endif
