# 表一：KVM → 软件 hyp 的显式入口

源码基线：`buildtools/ddk/opt/ddk/src/android14-6.1/arch/arm64/`。以下源码路径相对于其 `kvm/`，另注明的 `include/asm/` 相对于 `arch/arm64/`。范围为普通 nVHE、AArch64、4 KiB 客体页表、≤40 位 IPA、QEMU 用户态 GICv2；不含 pKVM、内核 VGIC、直通、嵌套。状态均为源码核查，**没有把任一项记为 KVM 已接上 Sparse-Henge**。

盘点法：交叉比对 `kvm_call_hyp{,_ret,_nvhe}` 调用点、`hyp/nvhe/hyp-main.c:host_hcall[]` 分派表，以及不经过该宏的启动/恢复入口。分派表有桩不代表所选配置可达，`__pkvm_*` 名称也不能替代调用条件判断。

| ID / 输入入口 | KVM 调用者、适用条件 | 引擎返回前的契约 | 目前的能力／缺口 |
|---|---|---|---|
| A01 `__kvm_vcpu_run(vcpu)` | `arm.c:kvm_arm_vcpu_enter_exit`；`hyp/nvhe/hyp-main.c:handle___kvm_vcpu_run` 普通分支 | 消费进入前的 vCPU 状态和待注入异常；进入一次客体执行周期（可内部修复重入）；保存可见客体状态，归还宿主状态，返回 KVM 的退出分类与有效 fault 信息。不在引擎内直接产生 QEMU 的 `KVM_EXIT_MMIO`。 | 有 `entry.S`/`el1.c` 执行窗口。接口、状态权威和退出责任尚未移到 Linux KVM。 |
| A02 `__kvm_adjust_pc(vcpu)` | `arm.c` 的运行尾部；`hyp/exception.c`；nVHE 运行入口也会应用待处理状态 | 根据 KVM 的待处理标志应用 PC 前进或异常注入，恰好一次；带回对应 PC/PSTATE/异常上下文。不能把尚未退休的 MMIO 等同已执行的指令。 | 有 PC/异常处理；须消费 KVM 标志而非并行维护另一套 pending 状态。 |
| A03 `__kvm_tlb_flush_vmid_ipa(mmu, ipa, level)` | `hyp/pgtable.c:stage2_clear_pte` 等先变更 S2 PTE 后调用 | 对规定的 IPA/层级和 MMU 确认相关组合翻译不再可用；必要时覆盖其 VA/执行别名；返回即告完成。保守整 VM 失效可作为起步，但须保持锁和调用上下文契约。 | 有 alias 撤销、窗口排空；尚无 KVM S2 对应的 IPA/层级失效，也未证明能在 KVM 要求的调用上下文中完成。 |
| A04 `__kvm_tlb_flush_vmid(mmu)` | `mmu.c:kvm_flush_remote_tlbs`、`hyp/pgtable.c` 的范围操作 | 完成所选 VMID 的组合翻译失效，包含远端；不能破坏并行运行的其他 VM 的状态正确性。 | 模块有按 VM 失效；没有 KVM 同步返回路径。 |
| A05 `__kvm_flush_cpu_context(mmu)` | `arm.c:kvm_arch_vcpu_load`，同一物理 CPU 上次运行的 vCPU 不匹配 | 清理本 PE 的相关 S1/执行缓存上下文，使换 vCPU 不复用上个上下文的翻译和代码。允许比硬件更保守，但须适应 `vcpu_load` 上下文。 | 有 shadow view 和 reset；未与 KVM 的每核 `last_vcpu_ran` 接线。 |
| A06 `__kvm_flush_vm_context()` | `vmid.c` 的 VMID 代际回卷 | 旧代不能在 VMID 重用后重新成为有效翻译或代码上下文；完成后才允许按新代归属复用。 | 引擎要定义自己的实际标签/代际与 KVM VMID 的关系；不能假定 VMID 数字是永久唯一身份。 |
| A07 `__kvm_timer_set_cntvoff(offset)` | `arch_timer.c:kvm_timer_vcpu_load/put`，正常运行及部分定时器寄存器访问会 load/put | 客体计数与 KVM 的偏移一致；释放后宿主观察不带客体偏移。KVM 还直接装卸物理 CPU 的定时器状态，**替换此调用一处并不够**。 | 有软件虚拟/物理计时、IRQ 和事件流；须选单一状态权威，把 KVM 的直接定时器路径接到软件实现，不能让两套时钟各算各的。 |
| A08 `__kvm_hyp_init` / 向量安装和重置 | `arm.c:hyp_install_host_vector/cpu_init_hyp_mode/cpu_hyp_reset`，直接 `arm_smccc_1_1_hvc`、`__hyp_set_vectors`、`__hyp_reset_vectors`；还有 CPU 生命周期 | 软件路径只能初始化/恢复自身每 CPU 状态；不执行原 nVHE 的物理 EL2 初始化序列。失败必须拒绝启用，不进入半初始化状态。 | 属于接入/生命周期，而非偷换 `is_hyp_mode_available()`。`kvm_arch_init()` 的 `init_hyp_mode`、向量、子系统初始化和清理要按软件后端逐项核查。 |
| A09 `__kvm_get_mdcr_el2()` | `debug.c:kvm_arm_init_debug`，CPU 初始化；禁用客体调试 UAPI 不代表此调用消失 | 给出软件后端适用的调试/监控基线，不能从不存在的物理 EL2 读；未实现扩展不开放，宿主状态不泄露给客体。 | 当前只实现部分调试状态。需要让 KVM 的能力与寄存器过滤匹配软件 profile。 |
| A10 `__kvm_enable_ssbs()` | `arm.c:cpu_init_hyp_mode`；仅特定 CPU capability / 缓解配置 | 真 nVHE 原本配置 hyp 的 SSBS。软件路径须按自身 CPU/宿主缓解决定支持、替代或不走该分支，不能空实现后宣称等价。 | 条件项；需目标核配置验证。 |
| A11 `__vgic_v3_init_lrs/get_gic_config/save_vmcr_aprs/restore_vmcr_aprs` | `vgic/` 及 `arm.c`，视硬件 VGIC 探测/配置；后一对在 `vcpu_load/put` 的 pKVM 分支亦出现 | 用户态 GICv2 基线不实现虚拟 GIC v3 硬件上下文；软件模式初始化仍须正确选择纯用户态路径，不可假定 QEMU 没请求内核 irqchip 就不会有宿主 GIC probe。 | 范围外，先验证启动时不会误走相关硬件依赖。 |
| A12 `__pkvm_*` / hyp 模块与追踪扩展入口 | `host_hcall[]` 含保护初始化、共享、vCPU load/put、IOMMU、模块、hyp trace 等；普通 nVHE 初始化也有 `init_hyp_tracefs` 分支 | 此阶段关闭或明确排除相应路径，逐个确认实际可达性；不伪造保护或跟踪成功。 | 不属于软件后端基础实现。 |

### 模块加载与 KVM 接管

- 手机运行内核 `6.1.157-android14-11-o-g7cdd565ce1ed` 的 `/proc/config.gz` 显示 `CONFIG_KVM=y`。`/sys/module/kvm` 目录不代表它是可重载模块，也不证明它已初始化成功；当前注册 `/dev/kvm` 的仍是 `el1kvm` 测试前端。
- 本地参考树的 `kvm/Kconfig` 将 ARM64 KVM 定义为 `bool`。`arm.c:arm_init()` 在内核初始化时调用 `kvm_init()`；`virt/kvm/kvm_main.c:kvm_init()` 先调用 `kvm_arch_init()`，成功完成其余初始化才注册设备。DDK 导出 `kvm_init/kvm_exit`，但这不是替换 ARM64 后端的注册接口：直接重试 `kvm_init()` 仍会调用原来的 `kvm_arch_init()`。
- **首要目标是单模块加载后由内建 KVM 发布设备。** 若有受支持的运行时接入点，可以不用刷内核；否则可靠方案是给普通 KVM 加一次软件后端注册补丁。对用户无感是 QEMU 不变，不是对物理 CPU 或其它内核子系统宣称有 EL2。未验证的 GIC、pKVM、直通及扩展必须在软件路径中明确关闭。
- **实机只读调查：** `/proc/kallsyms` 列出 `arm_init`、`kvm_init`、`kvm_arch_init`、`kvm_arch_hardware_setup` 和 `kvm_arm_vcpu_enter_exit`，但地址屏蔽；存在符号不等于确认所有依赖可重入。在参考 DDK 的 `vmlinux`，这些函数在 `.text`，`arm_init` 的 initcall 表项在 `.init.data`。因此不能说入口函数被回收，也不能把开机 initcall 当运行时入口。DDK 与手机运行内核不是同版，节表只作旁证。
- 运行内核有 `CONFIG_KPROBES=y`、`CONFIG_CFI_CLANG=y`、`CONFIG_STRICT_KERNEL_RWX=y`，没有开启 `CONFIG_FUNCTION_TRACER`，也未见 livepatch 接口。Kprobe 的存在不等于存在一个支持替换 ARM64 KVM 后端的接口；本地参考源码没找到这种注册钩子，实机也未证实可用。此次未调用初始化、未卸载模块、未修改内核。
- 验收条件：未注册/初始化失败不发布设备；原生路径不受影响；软件路径启动不触碰物理 EL2 初始化；有 VM/vCPU 时不能卸载提供者；撤销设备发布、排空运行并清除后端引用后才拆卸。先在可重建的匹配内核上完成，不在正在运行的内核里改写 KVM 文本或全局能力探测。

### 明确不是 hcall，但接线时不能漏

- KVM 直接维护 S2 表：`mmu.c`、`hyp/pgtable.c`。**新建映射未必发刷新 hcall**；引擎要能读取同一份权威授权，或者从明确的发布点同步，不能只监听失效入口。
- `arm.c:kvm_arch_vcpu_load/put` 还调 `arch_timer.c`、FP、PMU、调试和 GIC 接口；`arch_timer.c:timer_restore_state/timer_save_state` 部分直接访问硬件。是否让 KVM 继续管理、接软件后端还是关闭，按配置单独定，不把它们误列成新增 hyp 指令。
- **已确认接线冲突：** `mmu.c:user_mem_abort()` 持 `mmu_lock` 读锁或写锁进入权限/映射操作，`hyp/pgtable.c:stage2_clear_pte` 可在持锁期间调用 A03；A04 的调用上下文则不能一概而论，例如 `kvm_mmu_wp_memory_region()` 在释放 `mmu_lock` 后调用。当前 `shadow.c:sh_el1_drain()` 含 `wait_event()`，不能直接用于持自旋锁的 A03 路径。须明确同步机制与锁顺序，不能延迟完成却提前向 KVM 返回。
- KVM 正常启动还要审核 capability/profile 的入口（`arm.c:kvm_set_ipa_limit`、`kvm_arm_init_sve`、`sys_regs.c` 的 ID 过滤等）。不要通过全局谎报 CPU 处于 EL2 触发其他子系统走错路径。
