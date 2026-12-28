# ARM64 KVM 基础特权行为对标表

基线：本地 `buildtools/ddk/opt/ddk/src/android14-6.1/arch/arm64/` 的普通 ARM64 KVM；不把 pKVM、嵌套虚拟化或厂商扩展算进第一阶段。目标客体为 AArch64、4 KiB 页表、40 位以内 IPA、QEMU 用户态 GICv2。不以调试、PMU 或更宽的 CPU 模型为基础验收门槛。

没有一张表能单独覆盖所有行为。从 `include/asm/kvm_arm.h` 的 `HCR_GUEST_FLAGS` 和 `kvm/hyp/` 的动态陷入配置查 **何时接管**；从 `kvm/handle_exit.c` 的 `arm_exit_handlers[]` 和 `kvm/sys_regs.c` 的 `sys_reg_descs[]` 查 **接管后如何处理**；未陷入且由 CPU 直接执行的操作查 **Arm 架构语义**。本目录 `accessors.tsv` 是编码和 EL2 控制项的索引，不是执行行为或覆盖率证明。

| 基础行为 | KVM/Arm 对照入口 | 本项目入口 | 已有证据与缺口 |
|---|---|---|---|
| EL0/EL1 寄存器权限和能力声明 | `TID3`、`TACR`、`TIDCP`；`sys_regs.c` 的描述符和 `perform_access()` | `traps.c:sh_sysreg`、`uapi.c:sh_registers` | 56 个 ID、部分只读/只写和 SYS64/UNDEF 已实测。`MMFR0` 不声明混合端序，`SCTLR.EE/E0E` 在客体 `MSR/MRS` 与 VMM `ONE_REG` 均固定为小端；已复现并修正原来能写入却不能执行的问题。其余控制寄存器位域仍可继续逐项复核。 |
| 页表根和属性 | `sys_regs.c:access_vm_reg`、`mmu.c` 对 `HCR.TVM` 的动态控制；其余由 CPU 做 Stage-1 | `memory.c:sh_walk_tables`、`el1.c:sh_marker`、`shadow.c:sh_select_view` | TTBR0/1、AP/AF/PXN/UXN、MAIR/BBM 已有覆盖。`TCR.EPD0/1` 的取指、数据访问、`AT/PAR` 与热映射经 TLBI 后的行为，以及 128 字节子页根表，已通过手机专项。模型允许保守丢弃热翻译，不承诺保留一项硬件可能保留的 TLB 命中。当前支持范围外的 TCR 设置仍可能报后端错误。 |
| 失效、屏障与缓存维护 | `FB`、`BSU_IS`、`TSW`、`SWIO`；`sys_regs.c` 的缓存维护；CPU 直接执行的 TLBI/IC/DC/DMB/DSB/ISB | `execute.h` 指令分类、`traps.c:sh_trap_insn`、`shadow.c:sh_shadow_unmap/sh_shadow_asid/sh_shadow_ic` | 已测 VA/ASID、代码修改。按 KVM 的 `FB`，不带 `IS` 的 EL1 TLBI 也广播；双核验证了 `ASIDE1` 和 `VMALLE1`，保留 `ASIDE1IS` 对照。按 `BSU=IS`，非共享 DMB/DSB 升级为内部共享，离线扫描规则覆盖所有 barrier option 编码。更宽的维护操作、缓存属性和共享域仍待核对。 |
| `AT` 和 `PAR_EL1` | Arm Stage-1 翻译指令与 `PAR_EL1`；KVM 的系统寄存器上下文 | `memory.c:sh_at_s1` | S1E0/1、读写、AP/AF、TBI、MMU 开关和 EPD 已有专项；仍需把各种坏地址、VMM 错误与客体故障成对核查。 |
| 同步异常、异常返回 | Arm 向量/异常返回；`kvm/inject_fault.c`；`handle_exit.c` 区分 guest trap 与 `FAIL_ENTRY` | `exceptions.c`、`traps.c` 的 SVC/BRK/ERET、`el1.c:sh_sync` | 已测原始 PC、ESR/FAR/ELR/SPSR、未对齐分支和 ERET、修复页表后重试。剩余是异常优先级组合和没有交付给客体的错误路径；不能把所有 `-EOPNOTSUPP` 都转成 UNDEF。 |
| 取指、数据中止及 MMIO | `VM`、`PTW`；`mmu.c:kvm_handle_guest_abort`、`mmio.c:io_mem_abort/kvm_handle_mmio_return` | `memory.c`、`shadow.c:sh_shadow_fault`、`transfer.c`、`run.c` | Device/Normal RAM、对齐、MMIO 回填、NISV 与外部中止有专项。非对齐 Normal MMIO、跨页混合类型仍未验收；Stage-2 硬件语义与隔离不是当前后端承诺。 |
| IRQ/FIQ、定时器和等待 | `AMO/IMO/FMO`、`TWI/TWE`；`handle_exit.c:kvm_handle_wfx`、`arch_timer.c` | `events.c`、`timer.c`、`exceptions.c:sh_take_interrupt`、`traps.c` | WFI/WFE、SEV/SEVL、虚拟/物理定时器和双核有实测。`CNTKCTL_EL1` 以 KVM `sys_regs.c` 的清零复位和 Arm 基础定时器位域为准：`MSR/MRS/ONE_REG` 对未公开扩展位统一 RES0；实机覆盖 66 个 EL0 访问组合，含 SYS64、ELR/SPSR 和被拒绝的比较器写入不生效。KVM `arch_timer.c` 与本项目均使用有符号 32 位 TVAL，并把 ISTATUS 与中断线的使能/屏蔽区分。现已实现 `EVNTEN/EVNTDIR/EVNTI` 的基础虚拟计数器事件流。离线验证边沿方向、计数回绕、偏移重设及关停时保留已锁存事件；手机验证已锁存事件使一条 EL0 WFE 不陷入，下一条仍按配置陷入（`results/kvm-event-{before,check,functional}.log`）。这只验证模块当前执行后端，不算 Linux KVM 软件 hyp 接入证据。待处理 IRQ 与虚拟 DAIF、重入和唤醒顺序仍需组合测试。 |
| 固件调用和 vCPU 电源 | `TSC`、`handle_exit.c:handle_smc/handle_hvc`、`psci.c`、`hypercalls.c` | `traps.c:sh_hvc`、`uapi.c:sh_psci_version` | 基础 HVC/SMC 和 PSCI 0.1/0.2；本轮手机覆盖 PSCI 0.2 的能力/版本一致、32/64 位参数、AFFINITY_INFO 和 CPU_SUSPEND 后由 IRQ 唤醒而不重置。四核专项覆盖 CPU_ON/OFF。不把原生 KVM 的 PSCI 1.x 或所有 SMCCC 服务算成当前能力。 |
| FP/AdvSIMD 及可选扩展 | `CPTR_EL2`、`hyp/` FP 上下文切换、`sys_regs.c` 的 ID 过滤 | `a64_rewrite.h`、`el1.c:sh_enter_once`、`entry.S`、`uapi.c` | FPEN 和 FP 寄存器已有实测。CRC32 声明与执行已对齐；未开放的扩展不纳入基础验收。调试比较器的已知声明落差另外跟踪。 |

## 验收顺序

1. 页表根、TCR/SCTLR/MAIR 的读写和异常：`EPD0/EPD1` 与 TTBR 初始表尺寸已通过第一组手机用例。继续逐字段核对前端读回和后端行为。
2. 按相同方式清点 TLBI/缓存操作和 IRQ/定时器/WFx。每条用例记下前置能力、EL、寄存器、PC/写回、ESR/FAR/ELR/SPSR、是否退出给 VMM。
3. 全部保留三类证据：**源码/架构对照**、**手机实测**、**原生 KVM 差分（如可得）**。发行版和长期 SMP 在此基础上做整合回归，不替代逐项核对。

本轮验收日志：`results/privilege-final-{kernel,functional,eret,linux,smp,4cpu,switch}.log`。测试版 Build ID `a2f4a68d9db3f16f2988f33250d1345891fd860f`。专项通过 4 vCPU / 4 GiB / 高地址；EFI Linux 测试镜像配置 `CONFIG_NR_CPUS=2`，所以另按 2 vCPU / 4 GiB 验收，不能用它当四核 Linux 证据。`privilege-final-smp-fixture-limit.log` 保留不可能满足四核断言的旧测试组合。用户提供的光盘不用于本轮。

定时器权限复核：`results/kvm-cntkctl-{before,build,switch,check,functional,smp}.log`，手机 Build ID `aa39a18fce10f6b64f7bc74a8cd35a5c965d3b9b`。旧模块能写入并读回 RES0 位，新模块通过离线、手机专项、11 项 QEMU 回归、同版迁移和双核 EFI Linux 启停。

此前的专项日志例如 `upper-el0-functional.log`、`data-align-functional.log`、`backed-device-functional.log`、`nisv-device-functional.log`。这里记录的是基础矩阵及已知证据，不是原生 EL2 一致性认证。
