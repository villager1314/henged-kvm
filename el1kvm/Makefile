# SPDX-License-Identifier: GPL-2.0
ifneq ($(KERNELRELEASE),)
ifeq ($(EL1KVM_WINDOW_ONLY),1)
# Build the two primitives without linking any device frontend.
obj-y += hyp_window.o entry.o
else
obj-m += el1kvm.o
# Never silently turn an obsolete prototype build into the real device.
ifeq ($(EL1KVM_LEGACY),1)
$(error Historical prototype retired; see legacy/ and RESEARCH.zh-CN.md)
endif
el1kvm-y := main.o uapi.o run.o traps.o transfer.o memory.o dirty.o events.o timer.o stats.o exceptions.o
EL1KVM_BACKEND ?= el1
ifeq ($(EL1KVM_BACKEND),el1)
ccflags-y += -DSH_EL1
ifeq ($(SH_QRD8450_510),1)
ccflags-y += -DSH_QRD8450_510 -std=gnu11
endif
# Keep the experiment opt-in on production builds. Timing builds can use
# EL1KVM_DECODE_CACHE=0 for a like-for-like control.
EL1KVM_DECODE_CACHE ?= $(EL1KVM_TIMING)
ifeq ($(EL1KVM_DECODE_CACHE),1)
ccflags-y += -DSH_DECODE_CACHE
endif
# Opt-in while timer tail latency is under evaluation.
ifeq ($(EL1KVM_LOCAL_TIMER),1)
ccflags-y += -DSH_LOCAL_TIMER
endif
# Archived ghost page-table experiments. Do not silently build shadow-only
# when an old benchmark explicitly requests a different configuration.
ifneq ($(filter 1,$(EL1KVM_GHOST_LEAF) $(EL1KVM_GHOST_AUDIT)),)
$(error Ghost page-table experiments are archived; use the shadow backend)
endif
# ifeq ($(EL1KVM_GHOST_LEAF),1)
# ifeq ($(EL1KVM_GHOST_AUDIT),1)
# $(error Select either ghost leaf publication or audit-only mode)
# endif
# ccflags-y += -DSH_GHOST_LEAF -DSH_GHOST_AUDIT
# else ifeq ($(EL1KVM_GHOST_AUDIT),1)
# ccflags-y += -DSH_GHOST_AUDIT
# endif
ifeq ($(EL1KVM_TIMING),1)
ccflags-y += -DSH_TIMING
asflags-y += -DSH_TIMING
endif
el1kvm-y += el1.o shadow.o hyp_window.o entry.o
# Android GKI can trim exports which the DDK still advertises.
ifeq ($(CONFIG_ANDROID_VENDOR_HOOKS),y)
ccflags-y += -DSH_GKI
el1kvm-y += gki.o kr/core.o kr/access.o kr/discover.o kr/symbol.o kr/slide.o kr/hint.o kr/anchor.o
endif
else ifeq ($(EL1KVM_BACKEND),reference)
el1kvm-y += reference.o integer.o simd.o
else
$(error Unknown EL1KVM_BACKEND $(EL1KVM_BACKEND))
endif
endif
else
.PHONY: check check-kernel check-qemu check-uefi check-linux check-linux-uefi check-device check-device-linux check-device-smp check-device-functional check-device-distro check-device-ubuntu check-all
check:
	python3 tests/check.py
check-kernel:
	python3 tests/check.py --kernel
check-qemu:
	python3 tests/check.py --qemu-run
check-uefi:
	python3 tests/check_uefi.py
.PHONY: check-device-lab
LAB_DIR ?= $(CURDIR)/.hengelab
check-device-lab:
	python3 -u tests/check_hengelab.py --kernel-dir "$(LAB_DIR)/kernel" --results "$(LAB_DIR)/run-$(shell date +%Y%m%d-%H%M%S)" $(DEVICE_ARGS)
check-device-smp:
	python3 -u tests/check_smp.py $(DEVICE_ARGS)
check-device-functional:
	python3 -u tests/check_device.py --module el1kvm.ko --functional $(DEVICE_ARGS)
check-device:
	python3 -u tests/check_device.py --module el1kvm.ko $(DEVICE_ARGS)
SH_EFI_OUT ?= $(CURDIR)/.efi-build
check-device-linux:
	python3 -u tests/check_device.py --module el1kvm.ko --linux-out "$(SH_EFI_OUT)" $(DEVICE_ARGS)
DISTRO_IMAGE ?= ../artifacts/images/debian-trixie-arm64-default-20261225.qcow2
DISTRO_OUT ?= $(CURDIR)/.distro-$(shell date +%Y%m%d-%H%M%S)
check-device-distro:
	python3 -u tests/check_distro.py "$(DISTRO_IMAGE)" --out "$(DISTRO_OUT)" $(DEVICE_ARGS)
UBUNTU_OUT ?= $(CURDIR)/.ubuntu-$(shell date +%Y%m%d-%H%M%S)
check-device-ubuntu:
	python3 -u tests/check_ubuntu.py --out "$(UBUNTU_OUT)" $(DEVICE_ARGS)
check-linux:
	python3 tests/check_linux.py
check-linux-uefi:
	python3 tests/check_linux.py --case uefi
check-all:
	python3 tests/check.py --sanitize --kernel --qemu-run
endif
