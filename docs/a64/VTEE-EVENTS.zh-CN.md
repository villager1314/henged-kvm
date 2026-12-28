# vTEE 研究（四）：事件入口与没有陷入时的保护

[主架构](../../ARCHITECTURE.zh-CN.md#privilege-space) · [原生显式入口](KVM-SOFT-HYP-ENTRIES.zh-CN.md) · [隐式保障 B01–B11](KVM-SOFT-HYP-GUARDS.zh-CN.md) · [KVM 行为基线](KVM-PRIVILEGE.zh-CN.md)

问题不是能否捕获某条指令，而是：**没有异常发生时，哪些约束也必须始终成立？发生异常时，谁应该看到什么状态？** 基线为项目公开的 AArch64 功能、普通 nVHE KVM、用户态 GICv2，不推及 pKVM、嵌套、DMA 或侧信道。

## 对照来源与范围

- [Arm ARM DDI 0487](https://developer.arm.com/documentation/ddi0487/latest/) 是规范入口，尚未完成固定版正文审计。本轮逐函数核对的是[共享伪代码镜像](https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html) `2026-03_rel`，非执行完整 ASL。下表行号对应本地 `results/vmsa-study.KRQcrH/shared.html`，SHA-256 `822a15b7ed654f618efd1820279fabf900c28b74692e6df01fe52323d11432fd`。本地 AARCHMRS 用于编码、字段与特性索引，不能据此推导全部操作语义。
- 本地 Android 14 / Linux 6.1 `arch/arm64/include/asm/kvm_arm.h:85–88` 给出 `HCR_GUEST_FLAGS` 初值；`arch/arm64/kvm/hyp/nvhe/switch.c:316–346` 在进入前恢复客体、装载 Stage-2、激活陷入控制，退出后撤销控制并恢复宿主。具体运行还受动态配置约束。不要把初值当成所有时刻的陷入表。

| 对照项 | Arm 伪代码入口（行） | 对当前实现的要求与证据边界 |
|---|---|---|
| 取指与访存 B01–B03 | `AArch64_FullTranslate` 28299，`AArch64_S1CheckPermissions` 26934，`AArch64_S2CheckPermissions` 27469 | S1 取指许可不替代平台资源授权，S1 遍历读取的表页也要独立授权。`HCR.PTW` 还约束走表访问 Device 的情形。`memory.c:sh_walk_tables`、`shadow.c:sh_shadow_fault` 使用软件翻译和模块内存槽，不是硬件 Stage-2。[VM-08](GHOST-PT-SEMANTICS.zh-CN.md) 的 96 个 EL0 取指差异仍待复核。 |
| 指令接管 B03/B07 | `AArch64_SystemAccessTrap` 13288，`AArch64_CallSupervisor` 12638 | 前者保存当前 PC，后者保存下一 PC。`exceptions.c:sh_sys64_trap/sh_take_svc` 分开处理。内部执行副本触发的异常不直接等于客体异常；必须根据原指令与当前权限决定。已有 [TCG/手机异常帧对照](VTEE-SHADOW-STATE.zh-CN.md)。 |
| 异常返回与本地事件 B07/B10 | `AArch64_ExceptionReturn` 14707，`SendEventLocal` 45817，`Hint_WFE` 45261，`AArch64_CheckForWFxTrap` 13186 | 返回除了恢复 PC/PSTATE，还要检查对独占监视器、事件寄存器和上下文同步的影响。`traps.c:sh_trap_insn` 的 `ERET` 与下一条 `WFE` 存在下述差异。 |
| 宿主收回与客体 IRQ B04/B09/B10 | `AArch64_TakePhysicalIRQException` 12037，`AArch64_TakeVirtualIRQException` 12115 | 在 EL2 启用、普通客体 `IMO=1,TGE=0` 且物理 IRQ 不上送 EL3 的条件下，物理 IRQ 路由 EL2，虚拟 IRQ 目标为 EL1。软件应分开验收 `shadow.c:sh_el1_kick/sh_el1_drain`、`el1.c:sh_enter_once` 的宿主收回和 `exceptions.c:sh_take_interrupt` 的客体投递。路由规则不提供固定时间上界。 |

**页级权限不是指令级事件。** UXN 针对非特权取指，PXN 针对特权取指。当前 EL1t 视图在 `sh_install_code()` 中使用 `PTE_USER | PTE_UXN` 配合 PAN，仍允许特权取指；EL0 执行视图使用 `PTE_PXN`。这是执行副本的物理映射策略，不等于客体 S1 描述符的权限。指令事件由 `a64_rewrite.h` 分类，后续若需软件解释，`sh_shadow_word()` 按触发版本还原原文。不能把这种分类当作对所有普通 load/store 的资源保护，也不能依靠下一条敏感指令保证宿主能收回 CPU。

<a id="window-rules"></a>

## 窗口规则：EL0 DAIF 的发布、命中和撤销

Arm 对 EL0 DAIF 寄存器以及 `DAIFSet/DAIFClr` 的访问判断使用虚拟 `SCTLR_EL1.UMA`，参见 Arm ARM DDI 0487 N.a 的 `DAIF`、`SCTLR_EL1.UMA` 与 `AArch64_CheckDAIFAccess`。这里是普通客体 EL1&0，不把 EL2 host 模式的访问规则套进客体。`UMA=0` 或写掩码时有待处理异步事件，gate 不提交这条指令，交给 C 处理原指令。

[`a64_rewrite.h`](../../el1kvm/a64_rewrite.h) 对已识别的 DAIF 访问只生成操作标记，不记录授权结果。`sh_publish_gate_rules()` 在原生窗口发布前，把当前虚拟访问权限写入每核只读字面量页的固定字段。[`entry.S`](../../el1kvm/entry.S) 只从该固定位置读取规则；访存地址和动作目标不由客体选择。DAIF 读返回当前虚拟值；写入只改虚拟 DAIF，不改实际屏蔽。写入仍沿用挂起事件与 runner 通知协议，不提供新的物理隔离保证。关闭窗口后不延续旧规则，下一次入口根据最新状态重新发布。

候选 `81aabe82a033095f5395e618f1dd1a22237c1b67` 已正常加载并留在手机上。同一客体 PC 上，UMA 开启时每轮 7 次 DAIF 操作由 gate 提交，关闭时 4 种 DAIF 操作产生预期 SYS64 异常且快提交不增加，重新开启后恢复 7 次快提交。已有的挂起 IRQ 对照也通过。其余八项实机门槛和 HengeLab 1/2/4/8 核启动通过。日志：`results/vtee-gate-build.uYH446/offline.log`、`results/vtee-gate-device.ofoNGp/device/functional.log`、`results/vtee-gate-linux.ttC8ir/lab.log`。已测机制少做的是完整宿主恢复，不是取消物理同步异常；未做同负载 A/B，不报告整机提速比例。

## 窗口规则：EL1t 寄存器快读

窗口快读现在覆盖 EL1t 和 EL1h 共用的七个字面量来源；只有 `SP_EL0` 单独要求 EL1h，此时它不是当前栈。EL1t 的 `MRS SP_EL0` 仍走原始指令路径并报告 UNDEF，未授权的栈值不放入字面量槽。此扩展不改变物理栈、不增加宿主地址输入，也不允许发布映射。EL0 的原有快读范围不变。

候选 `9618261722419388614b5ce70fcc500205fb07d0` 的离线 sanitizer、TCG 对照、gate 布局检查、DDK 构建和九项手机回归通过。八槽位矩阵逐一核对 X0–X30/XZR、NZCV、各层级的快慢计数及权限；`SCTLR_EL1` 测例验证写入后下一次快读返回新值。记录：`results/vtee-mrs.tujdXV/offline.log`、`results/vtee-mrs-live.plWq06/device/`。候选留在手机上；未做配对性能测量。

## 窗口规则：EL1t 脱根局部重入

默认后端的 `sh_local_sysreg()` 已与 EL1t 字面量快读接通。允许列表内的 TLS、CONTEXTIDR 等每核操作可在客体根已卸下、活动窗口仍保留的情况下提交，写入后刷新字面量再重入；EL0 不走这条路径，`SP_EL0` 仍只在 EL1h 允许，TTBR/TCR 写入仍走慢路径。可选局部计时器读没有扩大到 EL1t。本路径恢复了宿主映射，只省掉逐事件释放活动引用、重新获取 VM 锁及完整入口准备，不能算 gate 内完成。

候选 `dc5676bc8654e90b3085ffc645247e7bfe2b375b` 通过离线检查与九项实机门槛并留在手机上。双核 EL1t 各 4,096 轮，核对了两核写入各自 TLS/CONTEXTIDR 后立即读回、32,768 次 gate 读和 23,047 次局部处理；未将本次单轮与 EL1h 的运行时间作性能对比。见 `results/vtee-local.dEyMvK/{offline.log,device/smp.log}`。

## 统一接入与整体验收

当前解码器的 28 种动作全部纳入 [gate 未提交后的分流测试](../../el1kvm/tests/check_a64.c)。明确处理所有者的分类见 [`vtee_route.h`](../../el1kvm/vtee_route.h)，保留原完成路径与计数口径。已授权、可机械提交的动作留在 gate；有限的每核操作可脱根后局部重入；异常返回、等待和平台操作走完整语义路径；MMIO 仍交原设备所有者。访存授权、映射撤销和物理上下文恢复分别由影子映射与宿主控制，不通过指令标记授予。

在同一候选 `14b963b47e13bd384ae656e4b1ad89caaad47c71` 上一次性执行离线构建、sanitizer、TCG 对照、九项手机验收及 Linux 1/2/4/8 核回收矩阵（各 288 次），全部通过。候选保留在手机上。证据在 `results/vtee-integrated.urDlWm/`。这是现有事件处理路径的集成，不是独立驻留运行时或宿主隔离证明，也不报告未测量的整机提速。

## 手机专项：ERET 后第一条 WFE 是否消耗本地事件

伪代码 14737–14740 在设置 PSTATE 后清除本核独占监视并调用 `SendEventLocal()`。45819 将事件寄存器置 1。45263–45270 的 `Hint_WFE` 先检查并消耗事件，才决定是否要检查陷入。13199–13208 区分 EL0 受 `SCTLR_EL1.nTWE` 控制的陷入和随后对 EL2 的检查。**一个本地事件不是计数队列，也不是向其他核广播的 IRQ。**

[测试程序](../../el1kvm/tests/vtee_state.c) `return_event()` 与[客体片段](../../el1kvm/tests/vtee_state.S) `event_wfe`：每项先单核 INIT，关闭计数器事件流，`nTWE=0`，目标为同一对连续的 EL0 `WFE`。由独立向量退出 MMIO，完成后核对 `ESR_EL1=0x06000001`、`SPSR_EL1=0`，按 `ELR_EL1` 判断在哪一条陷入。四组均走真实模块，未在运行中改写客体事件状态。

| 进入方式 | 按上述模型预期首次陷入 | 手机实测（每组 40 次） |
|---|---|---|
| 直接 EL0，无待处理事件 | 第 1 条 | 第 1 条 40/40 |
| EL0 先 SEVL | 第 2 条 | 第 2 条 40/40 |
| EL1h 执行 ERET 返回 EL0 | 第 2 条 | **第 1 条 40/40** |
| EL1h 先 SEVL 再 ERET | 第 2 条（两次置位合并） | 第 2 条 40/40 |

在本模块的确定性 WFE 模型中，已置位的事件能跨 ERET 保留，但单独 ERET 未产生预期事件。源码也只看到 `ERET` 清除 `exclusive.valid`，没有设置 `event_pending`。这是**客体异常返回语义差异**，不代表发现跨 VM 隔离失效。物理过渡页为内部处理执行的 `eret` 不是一条已提交的客体 `ERET`，不能据此给客体额外送事件。首轮未改模块；单独 ERET 的结果记录为 `OBSERVE`。不把 WFE 必然陷入的次数当作所有硬件的保证，仍需独立原生对照。

```sh
# 在项目根目录，可信设备已加载匹配的纯影子模块；OUT 必须尚不存在。
taskset -c 6,7 python3 -u el1kvm/tests/check_vtee_state.py --device --repeat 10 --results "$OUT"
grep 'WFE trap index' "$OUT"/device-*.log
```

日志 `results/vtee-arm.ty2zJz/final.log` 与 `final/device-*.log`，模块 `10c3145f4d75cf1e1bbe79c47cb06fbcd0a0e4b8`。10 次 × 2 VM × 2 vCPU，顺序交错，不是并发压力。脚本中的 TCG 对照只覆盖原 SYS64/SVC 帧，不覆盖本次 WFE 专项。下述扩展测试使用另一批日志。

## 修正与反例：只有客体 ERET 才产生客体本地事件

[traps.c](../../el1kvm/traps.c) 在拒绝 EL0 非法调用之后，执行客体异常返回时置位 `event_pending`，不改物理过渡页。[离线回归](../../el1kvm/tests/kvm_a64.h) 检查与 SEVL 合并、WFE 消耗、同伴核不变、被拒绝的 EL0 ERET 不送事件，以及已进入返回过程但目标状态非法或地址未对齐的路径。`make check-kernel` 通过四种离线配置和两个后端的隔离构建，ABI 不变。

实机日志 `results/vtee-eret.W7Aney/`。每端点加两组反例：EL0 快读 TPIDR_EL0，确认 X3 与 `el1_fast_mrs` 增量 1 后检查 WFE；另在本核 ERET **之前**初始化同伴核，随后不再复位同伴，检查其首条 WFE。两项均应在第一条陷入。每组还保留直接进入、SEVL 和 SEVL+ERET 三个对照。

| 构建与日志 | 单独客体 ERET 后 | 内部快读返回 / 同伴核 |
|---|---|---|
| 原模块 `10c3145f`，`before.log` | 第 1 条 40/40 | 均第 1 条 40/40 |
| 只修改 `traps.c` 的 `e2e70670`，`after.log` | **第 2 条 40/40** | 均第 1 条 40/40 |
| 恢复 `10c3145f`，`restored.log` | 第 1 条 8/8 | 均第 1 条 8/8 |

候选模块还通过直接 ioctl、11 项 QEMU、一次在线迁移，以及 4 次 Linux 单/双核启动和 2 次双核 `recycle288`（`functional.log`、`linux.log`、`recycle.log`）。`candidate/traps.c` 与已更新源码相同；设备及源码目录现有 `.ko` 仍为基线。复测须用 `--module` 指定与加载版本匹配的文件，不能把编译通过当作已经部署。

## 不踩指令事件点的收回试验

[irq_latency.c:masked_revoke](../../el1kvm/tests/irq_latency.c) 在基线 `10c3145f` 上设置 EL1h、DAIF 全屏蔽、虚拟 IRQ 保持高。客体用一次 STLR 报到后只执行 `B .`。另一物理核删除包含当前 PC 的内存槽，确认 MMU 关闭时缺失取指返回本模块的 `-ENOEXEC`，PC 和 PSTATE 未变；换入同地址新页，在原 PC 执行 MMIO 写，核对轮号并完成事务。此处 `-ENOEXEC` 不是通用 KVM ABI。脚本不靠客体主动发起 HVC、WFI 或其他系统指令退出。

`revoke-final.log`：物理核 6/7 交换角色共六批，每批先单 vCPU，再创建并初始化一颗**不运行**的同伴，目标仍为 vCPU 0。每种配置 1,536 次撤销、缺槽访问及换页恢复均通过，客体 IRQ 注入和系统类陷入计数均为 0。先导版本误要求单核必须有 drain kick，失败保留在 `revoke-pilot.log`，不计入正式统计。

| 配置 | 有 drain 请求计数增量的轮次 | 各批撤槽 ioctl p50 的中位数 | 最慢样本 |
|---|---:|---:|---:|
| 单 vCPU | 0/1,536 | 3,149.56 µs | 9,915.89 µs |
| 两颗，仅一颗运行 | 1,455/1,536 | 60.73 µs | 15,048.44 µs |

`el1.c:sh_enter_once` 仅在 `nr_vcpus > 1` 时释放 VM 互斥锁。`main.c:sh_vm_file_ioctl` 拿到该锁后才调用 `sh_el1_drain()`。单核撤槽方须先等待运行方交还锁；多核配置允许管理线程向活跃窗口发出请求。这解释了计数差异，但请求位不是已接收 IPI 次数，ioctl 耗时还包含调度和失效。不能把差值全部归因于锁，也不能用 2 ms 时间片或样本最大值宣称硬上界。此试验只覆盖模块的槽删除，不证明宿主所有故障路径、恶意客体隔离或真实 Stage-2 等价。

复测 `python3 -u el1kvm/tests/check_smp.py --cpus 6 7 --control --revoke --latency`，集成回归见 `smp.log`。下一项应分段测量请求到达、取得 VM 锁、窗口退出、失效完成，判断单核是否需要独立的管理唤回通路。
