# 表二：EL2 隐式保障 → 软件放行与接管规则

与[显式入口表](KVM-SOFT-HYP-ENTRIES.zh-CN.md)配套。源码基线为本地 Android 14 / Linux 6.1 普通 nVHE；源码路径相对 `arch/arm64/kvm/`，注明 `include/asm/` 的相对 `arch/arm64/`。这是源码与架构核对，不是软件后端已连到 Linux KVM，也不是隔离实机通过。范围外：pKVM 宿主隔离、嵌套、设备直通/IOMMU、微架构侧信道等价。

| ID / 原生保证及来源 | 触发事件 → 软件最迟接管点 | 快路放行条件 | 验收观察点 / 当前缺口 |
|---|---|---|---|
| B01 访存授权：`HCR.VM`、`hyp/nvhe/switch.c:__load_stage2`、`hyp/pgtable.c` | 首次取指/读/写，或影子授权欠缺、权限不符 → 操作发生前；客体关闭 S1 也不得取消 S2 限制 | 每页的访问方式、范围、有效 S1 与当前 KVM S2 权限均已验证，且绑定仍有效 | 同一 IPA 比较 X、R、W 与只读降级；MMU 开/关各测。现有影子 RAM 绑定不认 KVM S2 权威，不能视为通过。 |
| B02 页表遍历：`HCR.PTW`、`mmu.c:kvm_handle_guest_abort`、`hyp/include/hyp/switch.h:__populate_fault_info` | 每次读取 S1 描述符，若其 IPA 未获有效 S2 授权或落在原生禁止的 S2 Device 类型 → 不得实际读取描述符/执行更新 | 每次描述符读取和任何已承诺的硬件表更新，均受自身 IPA 的有效权限及内存属性约束；不能用最终数据页的授权代替 | 缺失 S1 描述符、S1 表页的 S2 缺失、正常数据的 S2 缺失必须可区分；校验 fault IPA、原始 VA、`S1PTW` 以及绝不能转成页表 MMIO。现有 walk 只认模块自有 memslot。 |
| B03 归属、综合与退休：`hyp/include/hyp/switch.h:__fixup_guest_exit`、`mmu.c:kvm_handle_guest_abort`、`mmio.c` | 取指/数据异常或内部 shadow miss → 在重试、写回、注入或向 KVM 退出之前分类 | 仅 shadow 未命中且 S1/S2 已授权，可以在软件 hyp 内建立映射后重试；无外部可见退出 | 分开：①客体 S1 fault；②提供给 KVM 的 S2 fault；③内部 miss；④后台错误。核对 exit code、ESR/FAR/IPA 有效字段、读/写/取指标志、PC 和写回。不能用模块旧的 `/dev/kvm` 退出代替。 |
| B04 撤销与可见性：`mmu.c:kvm_unmap_gfn_range/stage2_wp_range`、`hyp/pgtable.c:stage2_clear_pte`、`hyp/nvhe/tlb.c` | 宿主 unmap、换页、写降级、脏页重保护、可执行重映射 → 至迟在对应失效完成点前撤销旧授权并阻止旧授权重填；活跃 vCPU 不靠主动陷入才退出 | 可证明当前窗口、缓存和别名属于被允许的代际；无效期间不得重装旧绑定 | 双核热映射的跨 CPU 撤销；完成后的访问只见新页或新权限，涵盖数据与执行别名、脏页日志。现有 `sh_revoke/sh_el1_drain` 和 remap 回归仅覆盖自身模块，且要审计与 KVM MMU 锁的兼容性。 |
| B05 隐式访问标记：`mmu.c:handle_access_fault`、`hyp/pgtable.c:stage2_mkyoung/wrprotect` | KVM 把页标为 old 或降写权限 → 按 KVM 配置在首次再访问/写入时观察到应有的 fault 和状态迁移 | shadow 只能重用等价的访问标记和权限；标记从旧变新不能擅自跳过 KVM 的所需处理 | 除“能读写”外，查 age/test-age、写保护/脏记录；分清 S2 AF 与客体 S1 AF。核查此分支对各类更新是否同步刷 TLB、允许何种延迟，不要求超出原生承诺的即时可见性。 |
| B06 VM/vCPU/PE 归属：`vmid.c`、`arm.c:kvm_arch_vcpu_load`、`hyp/nvhe/tlb.c` | vCPU 改绑物理 CPU、换 vCPU/VM、VMID 更新或回卷 → 下一个窗口首次使用翻译/代码前 | 映射、执行副本与标签绑定到正确的 VM 和当前有效上下文；标签复用前完成必要清理 | 两个 VM 运行相同 VA/IPA 的不同内容、不同 vCPU 切换和 VMID 重用；进入后不可见前一上下文的翻译或代码。 |
| B07 EL1 特权状态与接管权限：`HCR_GUEST_FLAGS`、动态 `HCR.TVM`、`hyp/nvhe/switch.c` 与 `hyp/include/hyp/switch.h` 的 trap 装载 | 客体读写 TTBR/TCR/SCTLR/MAIR/VBAR、执行 ERET/AT，或访问需过滤的 ID/实现定义寄存器 → 在实际读写宿主状态或改变真实控制流之前 | 只对虚拟 EL1 生效，且对 KVM 所选 trap 控制等价；即使真 nVHE 不陷入，也不能直接污染共享的物理 EL1 | 每种状态写入后复核客体读回、真正观察到的权限和宿主状态不变；区分本地虚拟化、注入客体、KVM 的 SYS64 exit。`TVM` 的动态更改来自 `mmu.c`，不是固定逐条扫一次即可。 |
| B08 维护和属性的作用域：`HCR.FB/BSU_IS/TSW/SWIO`、条件 `HCR.FWB`、`hyp/nvhe/tlb.c`、`hyp/pgtable.c` | TLBI、IC/DC、DMB/DSB 或组合内存属性不确定 → 在效果落到错误域、放宽限制或错误重填之前 | 用经证明等价的重写、绑定授权和作用域；允许快路执行正确的屏障，不要求每条退出 | 跨核 guest TLBI、S2 撤销与 guest TLBI 交错；Normal/Device、共享域和代码更新分别核对。已有基础广播和屏障实现，不等于覆盖所有属性和维护操作。 |
| B09 物理事件与宿主世界归还：`HCR.IMO/FMO/AMO`、`hyp/nvhe/switch.c:__kvm_vcpu_run`、`handle_exit.c` | 宿主 IRQ/抢占/kick 或异常 → 有界收回窗口，交给宿主例程前完成 guest 状态保存和宿主状态还原 | 快路须能被宿主事件打断；真实 DAIF/向量/翻译、FP 等状态不能被客体控制 | 让 vCPU 执行普通指令期间触发 host kick、IRQ 和撤销；验证退出归属、响应上界及宿主状态。不是在 WFI 或 HVC 后才能接管。 |
| B10 虚拟中断/等待：`HCR.VI/VF/VSE`、`arm.c:kvm_arch_vcpu_load`、`handle_exit.c:kvm_handle_wfx` | 虚拟事件变为可交付，或 guest WFx 触发当前配置的接管条件 → 进入/恢复后的相应架构边界；不能让 host IRQ 误注入或让 guest DAIF 阻断 host kick | 只由虚拟 CPU 状态决定 guest 交付；需结合 KVM 动态 WFx 设置、已挂起事件、虚拟 DAIF；WFE 不一律等于 WFI | 屏蔽/解除屏蔽、同时 IRQ/FIQ 和等待唤醒；查虚拟 SError 挂起/消耗的边界。当前实现内部等待策略不直接等价于 KVM 的调度策略。 |
| B11 时钟与资源状态：`arch_timer.c:kvm_timer_vcpu_load/put`、`CPTR_EL2`、`MDCR_EL2`、`hyp/nvhe/switch.c` | 客体访问定时器/计数器、FP、调试/PMU，或宿主从客体收回 CPU → 资源所有权变动以及第一次可见访问前 | 客体只观察其时钟/偏移、权限和自己的 FP/可公开资源；未公开功能按 profile 处理。不得把真实 CPU 状态直接暴露给 guest 或残留给宿主 | 核对 host/guest 计数隔离、比较器和用户态 GIC 的线路、FP 状态归属及跨核。现有模块定时器测试不能覆盖原生 KVM 仍直接装卸 timer 的情况。 |

## 组合例：显式入口只是同步点

- A01（入客体）先建立 B01/B06/B07/B09 的安全不变量；B02/B03 会在 KVM 没有发起新调用时发生。
- A03/A04（失效）兑现 B04。**还要覆盖没有 A03/A04 的新授权发布与重新验证**：例如 KVM 首次安装 S2 映射后，下一次运行就应能查到它。
- A07（设置偏移）是显式请求；之后 B11 的计数推进、到期事件和中断是持续生效的约束，不是每次由 KVM 调用才更新时间。

建议顺序：先 A01～A04 + B01～B04 做一个 KVM 控制的 MMIO / S2 RAM / 跨核撤销闭环；同时把 A08/A09 的启动依赖列清。再做 CPU 上下文迁移、定时器和虚拟事件；最后扩展属性和动态 trap 组合。未审核的新配置拒绝启用，而不是接受后留给共享 EL1 直接执行。
