# 当前 EL1 引擎整批诊断

对象：手机内核 `6.1.157-android14-11-o-g7cdd565ce1ed`，正在加载的 Sparse-Henge Build ID `e938b154ba85b4314572efdf659fae1a3934a040`。设备由当前模块前端注册。离线、手机回归日志位于工作区 `results/diagnosis-e938b154/`。初次诊断没有重载模块；后续表页专项换载记录见下。没有使用 Ubuntu 光盘；EFI 测试使用已有的专用 `linux.qcow2`，双核镜像编译为 `CONFIG_NR_CPUS=2`。参考 DDK 构建不是同款设备的原生 EL2 差分。

## 逐项结论

| 契约 | 本轮证据 | 未闭环 |
|---|---|---|
| B01 访存授权 | 手机访存、AP/AF/XN、Device/Normal、RAM/MMIO 和高地址；隔离的影子映射路径检查通过 | 不是 Linux KVM 的独立 S2；所有跨页、内存类型、权限组合没有穷尽。 |
| B02 表遍历 | 手机 EPD、短根表、客体修改页表后 TLBI 重试；源码确认描述符从注册 RAM 读，不作为 MMIO | 没有原生 S2/MMIO 授权和 `S1PTW` 契约，guest walk 对只读/设备类型组合未覆盖全。 |
| B03 故障与退休 | 手机验证客体异常、PC/ESR/FAR、未对齐分支/ERET、MMIO/NISV 回填和取消；`parity.log` 与历史**同引擎**基线一致 | 不是原生差分；异常优先级和 Native KVM 的 S2 fault 交付未闭环。 |
| B04 同步撤销 | 两条并行 host 线程；代码页 15 次 HVA 替换、32 次脏页检查（普通与执行别名/TLS 变体）；新增数据用例见下 | 又实测了取消注册、以只读重建以及同一 HVA 的两个 IPA 别名（见下）。页表页更换、与 vCPU 迁核交错仍没有覆盖。 |
| B05 标记和权限 | 双核脏页重保护有手机证据 | 不提供 KVM S2 age/AF 对等证据。 |
| B06 上下文归属 | TCR.A1/AS 四组合，跨核广播和同物理核对照；1/2/4 核执行和 CPU_ON/OFF | VMID 回卷及所有跨 VM/迁核/复用组合未验。 |
| B07 特权状态 | ID/权限、虚拟 DAIF、CPACR/FP、SYS64/UNDEF、同版迁移；构建核对 gate 和仅含客体数据的 literal offsets | 不能从已测矩阵推导所有合法编码、异步组合或真实宿主状态的完整保全。 |
| B08 缓存和维护 | 双核 TLBI、ASID/LRU、执行页重写，离线指令重写检查 | 共享域、混合属性及并发交错仍有缺口。 |
| B09 物理事件和恢复 | gate 布局、TTBR1 detach 时的 E0PD1 检查；真机 IRQ/timer 延迟、活动窗口排空和同核对照 | 测量值不是最坏延迟上界；没有对每条异常退出和宿主上下文做完不可变性证明。 |
| B10 虚拟事件 | IRQ/FIQ、虚拟 DAIF、WFI/WFE、SEV、PSCI 唤醒，用户态 GICv2 | 复杂虚拟 SError、优先级与全部重入组合未验。 |
| B11 计时及状态 | 定时器权限 66 组合、虚拟计数事件流、FP 与 CRC32，QEMU 用户态 GIC 样例通过 | 无原生 timer 状态装卸差分；调试/PMU 扩展不在此验收基线。 |

## 异步撤销的新证据

`smp_memory.c --data`：两个绑不同物理核的客体线程使用正常数据指令，连续读取在用的数据页。宿主 `mremap` 替换该页，**系统调用返回后**才 release 发布新代数。每个客体线程 acquire 观察该代数后重新读取数据，只为该代数写出一次观测结果，避免后续读到正确值把第一次陈旧值掩盖。五次独立运行，每次 63 次替换、每次两个 vCPU，合计 630 次替换后首次观测均见新页；接入常规 SMP 回归后另一次 63 次也通过。这是模块当前 HVA notifier、排空和重新映射链路的可观察结果，不等于对任意调度的证明，也不是 KVM `mmu_lock` 下的 S2 同步契约。

## 撤销矩阵补测

- `smp_memory.c --slot`：两颗 vCPU 每次先对可写 backing 做真实写入、然后继续运行等待宿主发布新代。宿主删除 memslot，或删除后以 `KVM_MEM_READONLY` 重建；ioctl 完成后才发布新代。两核的第一次写都必须各产生且只产生一次正确 IPA、宽度与值的 MMIO 退出，VMM 只确认，不改 RAM。五轮共 80 次取消注册、80 次只读重建、320 次受限写；全部观察到 MMIO，且 backing 未被修改（`slot-revoke.log`）。这测的是现有 ABI 的删除/重建，不是原地修改只读标志。
- `smp_memory.c --data` 现已扩展为两个 IPA 槽对应一个 HVA，两核各用自己的 IPA 读。五轮共 315 次 HVA 替换、630 次替换后首次读取都看见新页（`alias-remap.log`）。两项都已并入 SMP 套件，回归 `smp2-extended.log` 另跑一轮并通过双核 EFI。
- **S1 表页替换已补专项，旧版确有缺陷。** `smp_memory.c --table` 把 L3 放进单独 memslot，只让软件 walk 读取，从未把 L3 当客体数据直接映射；替换 HVA 后才发布新代，不让客体做 TLBI 来掩盖宿主撤销。旧版第二代 CPU0 仍读到旧页（`table-before.log`）。原因是 notifier 原来只跟踪已 pin 的页；现在另外跟踪 S1 描述符的 IPA 页，读取时与 interval 序列核对，失效时排空和重建影子上下文。新版 Build ID `de7433cc81f299df64b9d52aa669732427c07768` 五轮共 315 次替换、630 次首次读取均正确（`table-after.log`），并通过双核 EFI/SMP 集成（`table-smp.log`）。这里仍不覆盖同一次操作中 vCPU 迁核的组合。
- **宿主上下文先验证用户态可观察部分。** 手机直接测试在 `KVM_RUN` syscall 前后比较宿主线程的 `TPIDR_EL0`、`FPCR`、`FPSR` 与 Q31 两半，已有的 MMIO、客体异常、WFI 等直接用例均通过（`table-functional.log`，含 11 项 QEMU 和迁移）。这不是对内核 TTBR、VBAR、DAIF、SP 或所有 IRQ/kick 退出分支的逐项证明。没有使用 Ubuntu 光盘。

## 功能结论与取舍

- 离线 ABI、两套构建、用户态 QEMU 11 项和同版在线迁移通过；单核 EFI Linux 启停 5.88 秒，双核 EFI Linux 在 4 GiB 下启停；四核专项通过 1,048,576 次原子递增及高于 4 GiB 的物理地址读回。四核是专项，不是四核发行版启动。
- 当前最有价值的问题在执行引擎的授权、撤销与恢复证据，不在谁注册设备。整套 KVM 源码回退仍保留，不认为它会自动填平上述缺口。
- **现阶段仍仅限可信客体。** 这是本轮现有能力的实机诊断，不是硬件 EL2/Stage‑2 等价认证。原生 KVM 接入、发行版整机和范围外的 pKVM/侧信道等不计入通过。
