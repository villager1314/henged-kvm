# 普通 nVHE 的软件 EL2：接管决策初查

依据：本地 DDK `buildtools/ddk/opt/ddk/src/android14-6.1/arch/arm64/` 源码。范围：普通 nVHE、AArch64、4 KiB 客体页表、40 位以内 IPA、用户态 GICv2。不包括 pKVM（宿主不可信）、嵌套或微架构侧信道等价。此文是源码调查，不意味着当前引擎已实现这些保证。

## 两个开发锚点

详细盘点见[表一：显式入口](KVM-SOFT-HYP-ENTRIES.zh-CN.md)和[表二：隐式保障](KVM-SOFT-HYP-GUARDS.zh-CN.md)。下文保留分类说明及初查依据。

1. **KVM 显式调用：实现软件 hyp 的入口表。** 从普通 nVHE 的调用点和 `hyp/nvhe/hyp-main.c` 分派表出发，逐项记录调用条件、入参状态、同步/返回约定、当前引擎入口。比如 vCPU 运行、VMID/IPA 失效；不把 pKVM 或未启用设备的调用算入基础范围。
2. **EL2 预先生效的约束：实现客体运行期间的放行/接管规则表。** 从入口装载的 S2、陷入控制和异常路由出发，追到下一次 KVM 调用之前 CPU 自动执行的约束。每条记录配置来源、触发事件、最迟生效点、能否在快路直接满足、否则由谁接管，以及可观察验收结果。不是每条约束都要陷入；对有效授权、等价重写和合规状态切换，快路本身即可兑现保证。

两表按责任而非功能名切分：`__kvm_tlb_flush_vmid_ipa` 是锚点一；刷新返回后别的 vCPU 不得靠旧权限继续执行，是锚点二。`__kvm_vcpu_run` 是锚点一；进入后第一个取指已经受授权限制，属于锚点二。

## 第一刀：从旧 `/dev/kvm` 模块抽出执行窗口

`make hyp-window` 单独构建 `el1kvm/hyp_window.o` 和 `el1kvm/entry.o`，不产出可加载模块、不注册设备、不导出模块符号。这里只保留受信任调用方使用的执行窗口、A64 指令分类和执行副本重写，`hyp_window.h` 不接收 `struct kvm_run`。旧 `el1kvm.ko` 也使用同一份实现，其 `/dev/kvm` 前端暂留作回归，不是未来接入方案。`make check-kernel` 验证这两个对象无外部符号依赖，并回归原有 gate 布局及两套模块构建。

第二刀：`sh_hyp_sync_exit` 单独保存执行窗口观察到的 PC/ESR/FAR；这些不是合成的 EL2 故障字段。`shadow.c:sh_shadow_fault` 不再接收 `struct kvm_run`，不能走 MMIO 回填；不能原生映射的数据访问用 `SH_SHADOW_DECODE` 交回旧运行层处理。离线、两套模块构建及手机直接 ioctl、11 项 QEMU 用例和同版迁移通过（`results/soft-hyp-dispatch-*.log`）。

这还不是表一 A01 的 `vcpu_run`：窗口未返回 Linux KVM 的 hyp exit，影子映射仍读模块自己的 memslot，旧路径依然会在模块内处理部分 S1 fault。下一刀是接入可区分 S1、S2、内部未命中和宿主错误的授权结果；不把旧 ioctl、PSCI 或 MMIO 回填移进新接口。

## 隐式约束如何触发

KVM 的显式调用决定何时进入/退出 hyp 服务，例如 `__kvm_vcpu_run` 和 VMID/IPA 刷新。进入客体之后，硬件会继续执行 KVM 配置的约束；普通 load/store、取指、页表遍历、在别的 CPU 上发生的失效、以及主机中断，并不需要 KVM 每次调用 hyp。软件后端要持续兑现这些约束。可确认安全且语义等价的路径才放行；缺失授权时先接管，由事件决定是本地处理、注入客体，还是向 KVM 交付一次 hyp exit。

| KVM 依赖的保证 | 不经显式 hyp 调用的触发条件 | 软件侧所需动作及现状 |
|---|---|---|
| Stage‑2：`HCR.VM`、`__load_stage2`，`hyp/pgtable.c` | 每次客体取指、读写和 S1 表遍历都受有效 Stage‑2 权限限制；热 TLB 表示已缓存的授权，不是不受检查。关闭客体 S1 并不关闭 S2。 | 合成影子授权时必须同时满足客体 S1 和 KVM 当前 S2 权限；对已经证明有效的映射走快路。新映射、写升级、缺页、不能证明的类型或跨页访问须接管。现有 `memory.c:sh_walk_tables`/`shadow.c:sh_shadow_fault` 以模块自有 memslot 为依据；没有接到 Linux KVM 的 S2 映射与权限生命周期。 |
| Walk 及 fault 的归属：`HCR.PTW`、`kvm_handle_guest_abort`、`kvm_vcpu_get_fault_ipa` | S1 页表描述符读取本身也受 S2 约束；S2 fault 可发生于 S1 walk 中。与普通数据读写相比，S1 walk、取指、数据 MMIO 的退出处置不同。 | 不允许把缺失页表当 MMIO，也不能把所有授权失败都直接注入客体。新接口应区分客体 S1 异常、KVM S2 异常、后台影子未命中及宿主错误；KVM 路径须得到与其 ABI 对齐的退出原因和 ESR/FAR/IPA（含 `S1PTW` 等有效标记）。当前模块发现缺失页表、MMIO 后按自己的 `/dev/kvm` 实现处理，不能把那条出口原样接给 KVM。 |
| 跨核运行中撤销：`mmu.c:kvm_unmap_gfn_range`、`stage2_wp_range`、`hyp/nvhe/tlb.c` | 宿主侧 unmap、替换、写保护和脏页跟踪可在 vCPU 执行合法指令时发生；组合翻译、可执行映射和别名可能仍存留。 | 页权限撤销不是等下一条可陷指令。必须主动停止或使旧授权在有完成保证的同步点失效，防止同步完成后再次使用旧映射。模块 `shadow.c:sh_revoke/sh_el1_drain` 已有 notifier 和活动窗口排空，是候选机制；需对接 KVM 的 S2 更新路径，并逐条验证跨 CPU、别名和新窗口的并发顺序。 |
| EL1 可合法执行、但作用域在 EL2 下受限：`HCR.FB/BSU_IS/SWIO/TSW`、动态 `TVM`，及 `CPTR_EL2`/`MDCR_EL2`/定时器控制 | 客体访问 EL1 状态、执行 AT、TLBI、缓存维护、屏障、ERET、WFI/WFE 时，真实机器可能陷入，也可能直接执行但范围/效果受硬件约束。 | 别把“原生不陷入”当成“共享 EL1 可直接执行”。凡是会碰真实宿主 EL1 状态、绕开影子授权或在错误域生效的操作，都须虚拟化、重写或接管。能证明安全等价的指令硬件直跑；维护域与屏障升级不一定需要退出。现有 `a64_rewrite.h`、`traps.c`、`el1.c` 是机制；最终选择还取决于 KVM 的静态和动态控制位。 |
| 异步边界和状态所有权：`HCR.IMO/FMO/AMO`、`HCR.VI/VF/VSE`、`hyp/nvhe/switch.c`、`handle_exit.c` | 物理中断、主机 kick、虚拟事件到达或异常可发生在任意客体普通指令之间，不等 guest `WFI` 或 HVC；物理事件和注入客体的事件不能混同。 | host 事件需要在有界时间内打断窗口，退出前分别保存客体状态、恢复真实宿主翻译/向量/相关 CPU 状态；遵守虚拟中断和客体 DAIF 规则。`entry.S` 有状态切换而不是隔离证明；需要逐出口核对正常、异常、异步和撤销边界。 |

最优先的两项接口实验：
1. **故障来源**：同一测试 VM 分别制造 S1 缺项、S1 表页的 S2 缺项、数据 MMIO 的 S2 缺项和影子冷缺失。核查实际交付方、IPA/VA 和是否退休，不把内部缺页伪装成 KVM 退出。
2. **授权撤销完成**：让另一 vCPU 在热映射上持续进行正常访存，由 KVM 主控线程改映射、撤销或降为只读；验证 KVM 的同步完成点之后不会从旧授权重新建立映射。检查数据和可执行别名，使用隔离的测试 VM 和正常合法访存。

仍应保留现有“仅供可信客体实验”的限制。普通 KVM 本身不承诺 pKVM 的宿主不可信模型；共享物理 EL1 也不能仅从功能回归推导出架构隔离等价。
