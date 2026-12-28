# vTEE 研究（一）：谁能在客体操作生效前作决定？

[主线架构](../../ARCHITECTURE.zh-CN.md#privilege-space) · [普通 KVM 的隐式约束](KVM-SOFT-HYP-GUARDS.zh-CN.md) · [双 VM 实机程序](../../el1kvm/tests/vtee_state.c) · [客体代码](../../el1kvm/tests/vtee_state.S) · [TCG/KVM 对照](../../el1kvm/tests/check_vtee_state.py)

范围：可信 AArch64 客体、4 KiB 宿主页、影子页表、幽灵内存、QEMU 用户态 GICv2。本文验证现有机制，**没有把新的常驻服务装进客体执行域**。这里的“软件 EL2”只表示所选虚拟平台上应兑现的动作与结果，不是物理 EL2、Stage-2、嵌套虚拟化或隔离保证。

## 1. 从 v10 继承什么

旧版 [vTEE v10](https://github.com/zzz-sleep0/henged-kvm/tree/03040f8ef4bd0c30a059665f11fa089de3ad60c0/tests/vtee) 已经能回答“给定一个事件，此实例下一步应该看到什么”，但调用方要主动提交事件。工作区 `results/hosted-review/prev/` 保留旧源码；本次复制 `tests/vtee` 单独执行 `make CC=clang check`，输出 32 条 PASS。含相同最终总和却错过 IRQ 观察点的反例、设备电平与时钟、迟到输入、组复位和故障退役。这些是显式输入模型的证据，不是对未修改指令流的控制证明。

| v10 经验 | 在当前引擎上的取舍 |
|---|---|
| `vt_submit` 区分请求、拒绝和结果；`vt_report` 区分设备输入、就绪、屏蔽及可见性 | 继承语义，不在快路径前强制加一层通用分发。vTEE 与 vHW 按来源访问同一个状态对象，不把 `struct vtee` 再复制一份给 `sh_cpu`。 |
| `vt_wait_ns` 计算期限而不睡眠；显式 `vt_tick` | 继承期限与调度分工，不继承每端点独立推进、暂停自动冻钟的假设。当前 VM 共享时钟基准，比较器按 vCPU 保存。 |
| `vt_group_lifecycle` 整组复位、过期句柄与输入队列拒绝 | 区分单核 INIT、PSCI CPU_ON、整机复位和关闭；复位哪些输入端，须按操作逐项列明，不能共用一个清零动作。 |
| 模型内领取/完成、设备线、控制台 | 用户态 GICv2 和设备由 QEMU 维护。vTEE 不再领取一次 QEMU 已经管理的中断。vHW 接受模块解析后的管理请求，不直接持有用户指针或把 `struct kvm_run` 当成设备状态。 |

### “未卜先知”只预判事件，不预判答案

以 `MRS X4,CNTV_CVAL_EL0` 为例，安装执行副本时知道读哪个寄存器、目标是 X4。**不知道**执行时的虚拟 EL、`CNTKCTL_EL1.EL0VTEN`、比较值或将要到来的 IRQ。正确的预判是“这个位置必须能在写 X4 前得到一次判定”。不能把首次允许或首次拒绝写成该 PC 的永久结论。

1. **执行前**：[改写分类](../../el1kvm/a64_rewrite.h)与[影子执行视图](../../el1kvm/shadow.c)决定哪些操作能直行，哪些需要在副作用前处理。分类信息跟随执行副本，不替代后续状态检查。对代码改写、别名、跨核撤销仍需独立验收。
2. **事件到达**：当前 vCPU 状态决定正常完成、精确异常、需要宿主协调、等待外设或停止。不能将“没有陷入”当作已授权，也不能把“不支持”都当作客体 UNDEF。
3. **提交**：正常读提交目标寄存器与下一 PC；未退休的异常保存原 PC，返回是否重试由客体决定；SVC 已退休，ELR 指向下一条；MMIO 由后续 `KVM_RUN` 完成。每个动作只提交一次。服务不能在交给宿主前先改一半架构状态。
4. **异步变化**：输入电平、定时器期限、内存撤销及停止请求不是可预译的指令。没有下一条敏感指令时也必须能通知活跃窗口；收到请求、停止执行、提交完事务、允许导出是不同条件。

## 2. 现有路径能证明到哪一层

| 路径 | 实际位置与读数 | 不能据此推导 |
|---|---|---|
| 过渡页内完成 | [entry.S](../../el1kvm/entry.S) 的特定寄存器读、DAIF、受限计数器读取等；按 `el1_fast_*` 分项观察 | 不是所有系统操作都留在过渡页；间接分支数也不是虚拟设备事件数。 |
| 局部重入 | [el1.c](../../el1kvm/el1.c) 的 `sh_local_exit` 在 `sh_el1_enter()` 返回、客体根已卸下后处理；并行配置下每批最多 15 次，保留活动引用并省去中间重锁 | `el1_local_regs` **已包含在** `el1_sys_traps` 中，不是免切换次数；`el1_local_loads` 另计。 |
| 常规模块处理 | `sh_sync`、[traps.c](../../el1kvm/traps.c)、[timer.c](../../el1kvm/timer.c)、[exceptions.c](../../el1kvm/exceptions.c) 等处理虚拟寄存器、异常、翻译、计时器 | 留在一次 `KVM_RUN` 内不表示没有恢复宿主映射。`el1_entries` 是窗口进入次数，不是完整宿主恢复时间。 |
| 外部事务 | [run.c](../../el1kvm/run.c) `sh_complete_mmio` 在 `immediate_exit` 判断之前提交，`device_irq_level` 在退出时报告；用户态负责相应外设行为 | CPU 的 I 位、定时器输出位和设备控制器挂起状态是三件事。不能拿某一位当作三者的共同真值。 |

**建议的第一项驻留验收**：先选已有寄存器快读及其写后读一致性。以同一条指令的常规处理结果为参照，分别验证客体写入、停止后 UAPI 写入、重新 INIT、跨 vCPU 交错与 IRQ 到达。过渡页只读值是快照；`sh_mrs_literals()` 在入口和受支持的局部写之后刷新。`main.c` 的成功 `SET_ONE_REG`/INIT 会重置相应执行视图。快照失效时应回到现有判定路径；不能以旧值继续。只有同时看到架构结果不变、相关窗口进入减少和相同负载的 CPU 时间或长尾改善，才计为性能收益。

## 3. 实机与独立参照

日志根 `results/vtee-shadow.D1wvpv/`。Android `6.1.157-android14-11-o-g7cdd565ce1ed`，DDK vermagic `6.1.166-dirty`，实测能加载不代表任意版本兼容。纯影子模块 `10c3145f4d75cf1e1bbe79c47cb06fbcd0a0e4b8`，未开 timing、decode cache、local timer 或幽灵页表选项。`el1_ghost_pages` 属于幽灵内存，VM 没有 `el1_gpt_*`。`restore.log` 记录部署，`rollback.ko` 是旧模块；实测通过后保留新模块。

### 同一 PC 的授权与撤销

客体 EL0 读 `CNTV_CVAL_EL0`，初始拒绝。客体 EL1 异常向量记录 ESR、ELR、SPSR、CNTKCTL 和 X4，写入新比较值并授权，再 `ERET` 到原 PC。成功读取后执行 `SVC #0x31`，客体再次记录、撤权、归零 X4 并重试。每轮的比较值都不同；每次拒绝都检查目标寄存器未提前写入。全程没有管理端变更权限。

| 事件 | 预期 ESR | ELR | X4 |
|---|---|---|---|
| 被拒绝的 SYS64 读取 | `0x6234f887` | 读指令 PC | 0 |
| 获准读取后的 SVC | `0x56000031` | 读指令 PC + 8 | 本轮新比较值 |

同一裸机镜像在 QEMU TCG Cortex-A72 与手机 KVM 各运行 32 轮，64 个异常记录共 2,560 B 完全一致，SHA-256 `7f4152b0e30fcb7e4a97c44d5192075c80de3a72a8e439a7e52127c61ccdcdf8`。两边还分别与固定预期比较。证据 `diff/{tcg,kvm}/frames`。这是受控样本，不是全面的 EL0 权限证明。

### 两台 VM × 每台两颗 vCPU

只统计 `diff/device-*.log` 最终版十次运行，不重复计算早期试跑。四个端点顺序交错，不宣称同时运行。

- **状态交接**：1,280 个端点回合。先让四个端点各自挂起 MMIO 读，再逆序提供不同数据并以 `immediate_exit` 完成；重复进入不重复回填。停止 vCPU 后管理端更新 TLS、CNTKCTL、CVAL，再由客体读回。核对 2,560 次 MMIO 和 2,560 次定时器电平变化。`CTL=5→7` 时比较条件仍成立但输出下降；`DAIF.I=1` 不阻止比较器向管理端报告。`KVM_SET_MP_STATE` 仅用于单核停止，不是整 VM 暂停。提交前 PC 是本模块观察值，不是可移植迁移契约（DDK `Documentation/virt/kvm/api.rst:6088–6099`）。
- **客体内部事件**：单独执行上述读权限循环，40 组共 1,280 轮，每组仅最后一次写 MMIO。到达 MMIO 前，29 组只用一次 `KVM_RUN`，10 组两次，1 组三次；不含最后一次完成写的重入。共 26,957 次窗口进入，21,720 次系统类 C 处理（其中 14,078 次局部寄存器处理），2,520 次 ERET。最后一次 SVC 后直接报告，所以每组 ERET 为 63 而非 64。**这说明大量内部事件已不依赖用户态，并不说明它们已在特权空间内驻留处理。**
- **中断可见性**：先拉高 CPU IRQ 线，客体在屏蔽状态下写出 DAIF，再解除 I 屏蔽。保留高电平时检查异常向量、ELR、SPSR 和注入次数；撤线时必须执行顺序路径。含复位后重送和失败 INIT 的 280 个对照符合预期。另 40 个复位不重送样本见下节。

### 未决差异：INIT 后是否保留已送入的 CPU IRQ？

`KVM_IRQ_LINE(高) → KVM_ARM_VCPU_INIT(成功) → 不重送 → 解除屏蔽`，本模块 **40/40 仍投递**。`sh_reset_cpu()` 只清零 `struct sh_cpu` 的 `stats` 之前区域，`irq_lines` 位于其后。对照本地 Android 6.1 普通 KVM，`arch/arm64/kvm/arm.c:vcpu_interrupt_line()` 修改 HCR.VI/VF，`kvm_arch_vcpu_ioctl_vcpu_init()` 调用 `vcpu_reset_hcr()`，`arch/arm64/include/asm/kvm_emulate.h` 将 HCR 重置为 `kvm_arm.h` 的 `HCR_GUEST_FLAGS` 加可选位，不含 VI/VF。按此源码预期，无重送时该注入位会消失。**这是设备观察与参考源码的差异，不是已在硬件 KVM 上复现的 ABI 判决。**

不要把 v10 整组复位、KVM 单核 INIT 与 PSCI CPU_ON 合并。下一步在真实 ARM KVM + 用户态 irqchip 对照相同顺序，区分外部生产者当前电平与 vCPU 已接收的注入位，再核查 QEMU 复位重送及并发 `IRQ_LINE` 顺序。当前测试用 `OBSERVE` 单列，未擅自改变模块行为。

## 4. Linux 与异步边界

`slots.log` 中 L1/L2 块 BBM 32 项通过，`burst.log` 256 批换页通过。`smp.log` 的分核实测两颗 vCPU 均观察到重叠，同核对照为零；两组均通过 SGI、TLS、PSCI、TLBI 和代码重写。双 vCPU 配置下外部 IRQ 到 MMIO 的 p50/p99：忙循环 17.45/207.60 μs，WFI 32.50/3699.48 μs，各 256 样本。这是用户态提交到观测的端到端耗时，并非 IRQ 硬件延迟或服务时间上限。

Linux 先导 1 次，1/2/4/8 核各 2 次，双核 `recycle288` 3 次，共 12 次启动、3,058,635 次窗口进入，模拟失败为零。下表为各批原始 vCPU 计数求和，不含先导。不同批次工作量不同，不用于计算多核加速比。

| 批次 | 窗口进入 | 系统类 C 处理 | 其中局部寄存器 | 取指故障 | 数据故障 |
|---|---:|---:|---:|---:|---:|
| 1 核 × 2 | 351,541 | 61,923 | 0 | 2,640 | 23,768 |
| 2 核 × 2 | 366,341 | 70,796 | 35,419 | 4,266 | 27,647 |
| 4 核 × 2 | 393,719 | 86,940 | 40,770 | 7,481 | 34,966 |
| 8 核 × 2 | 467,787 | 134,506 | 52,071 | 15,250 | 51,409 |
| 2 核回收 × 3 | 1,295,874 | 242,843 | 129,974 | 253,261 | 402,158 |

单核局部寄存器为 0 是 `sh_enter_once()` 的并行分支条件，不是没有寄存器操作。回收负载中取指、数据故障增多；不能把所有故障都算作页表成本，也不能单凭事件数断言 vTEE 一定是最大性能来源。下一轮要按工作量和 CPU 周期分项，保留回收压力作为反例负载。

## 5. 复测

仓库根目录，已加载匹配的纯影子模块，`OUT` 为尚不存在的目录。仅做 TCG 时省略 `--device --repeat 10`。脚本不装卸模块。

```sh
taskset -c 6,7 python3 -u el1kvm/tests/check_vtee_state.py --results "$OUT" --device --repeat 10
python3 -u el1kvm/tests/check_smp.py --cpus 6 7 --control --latency
python3 -u el1kvm/tests/check_hengelab.py --kernel-dir "$KERNEL" --results "$OUT/matrix" --repeat 2
python3 -u el1kvm/tests/check_hengelab.py --kernel-dir "$KERNEL" --results "$OUT/recycle" --cpus 2 --repeat 3 --recycle
```
