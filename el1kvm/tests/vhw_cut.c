// SPDX-License-Identifier: GPL-2.0-only
/* Real-device adapter for the same management protocol as tests/check.c. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/mman.h>
#include <assert.h>
#include <linux/kvm.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#ifdef NDEBUG
#error Keep assertions enabled
#endif
#ifndef PAGE_SIZE
#define PAGE_SIZE 4096
#endif
#define IO(fd, cmd, arg) cut_ioctl(fd, cmd, (unsigned long)(arg))

static int cut_ioctl(int fd, unsigned int cmd, unsigned long arg)
{
	int ret = ioctl(fd, cmd, arg);
	return ret < 0 ? -errno : ret;
}

static void set64(int fd, __u64 id, __u64 value)
{
	struct kvm_one_reg reg = { .id = id, .addr = (uintptr_t)&value };
	assert(!IO(fd, KVM_SET_ONE_REG, &reg));
}

static __u64 get64(int fd, __u64 id)
{
	__u64 value;
	struct kvm_one_reg reg = { .id = id, .addr = (uintptr_t)&value };
	assert(!IO(fd, KVM_GET_ONE_REG, &reg));
	return value;
}

static void *new_ram(size_t pages)
{
	void *p = mmap(NULL, pages * PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	assert(p != MAP_FAILED);
	return p;
}

static struct kvm_run *map_run(int fd)
{
	struct kvm_run *r = mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	assert(r != MAP_FAILED);
	return r;
}

static void cut_unmap(struct kvm_run *r)
{
	assert(!munmap(r, PAGE_SIZE));
}

static void drop(int fd)
{
	close(fd);
}

#include "vhw_cut.h"

int main(void)
{
	int dev = open("/dev/kvm", O_RDWR | O_CLOEXEC);
	alarm(30);
	assert(dev >= 0 && sysconf(_SC_PAGESIZE) == PAGE_SIZE && PAGE_SIZE == 4096);
	assert(IO(dev, KVM_GET_VCPU_MMAP_SIZE, 0) == PAGE_SIZE);
	test_vhw_cut(dev);
	close(dev);
	return 0;
}
