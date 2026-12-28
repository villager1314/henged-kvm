# ARM64 幽灵页表架构可行性研究（二）：描述符语义、资源表示与一致性边界

承接[第一篇的表示下界](GHOST-PT-VMSA.zh-CN.md)。本文是研究记录，不改变[架构目标](../../ARCHITECTURE.zh-CN.md#privilege-space)。可机读索引：[ghost-semantics.tsv](ghost-semantics.tsv)。

## 1. 一份权威状态不等于一个权限值

考虑两个路径引用同一个 L3 表页，路径 A 的上级表只读，路径 B 的上级表不限制写入。叶项原文不变，同一个写操作在不同路径上可以得到不同结果。再考虑同一条路径上的读、写、取指：三者也不共享单一允许位。**即使后备页号完全可逆，只保存最终执行权限仍会丢失上下文。** 这与是否支持某一条写指令无关。

建议把单份表示的验收条件写成：每个逻辑事实只有一个权威来源；派生结果不能独立接受修改；在规定的同步点，清空可丢弃状态仍能恢复全部约定的客体观测。再单独核算派生页表的驻留量和生命周期。只有第一条而仍长期维护完整执行镜像，不能算通过项目的幽灵页表目标。

| 信息 | 权威来源 | 可否丢弃 | 为什么 |
|---|---|---|---|
| 客体描述符原文、无效项载荷、部分更新结果 | 客体逻辑内存语义 | 不可丢失，允许无损表示 | 原始读、交换返回值、导出均会观察 |
| 地址空间、根、配置及虚拟特性 | 已提交的虚拟 CPU / VM 状态 | 不可把运行快照当唯一来源 | 切换根、属性或权限控制会改变解释 |
| 槽位、后备身份、授权与有效期 | 宿主资源管理 | 不能从客体描述符推导授权 | 同一逻辑地址能在不同代次使用不同后备 |
| 遍历路径、有效权限、执行叶 | 上述来源共同派生 | 满足同步与失效要求后可重建 | 依赖根、上级、访问类型、状态和资源代次 |
| 未提交原子结果、在途撤销 | 事务或同步协议 | 未完成时不可当缓存丢弃 | 必须明确提交、取消或重试的可观察结果 |

冷重建是必要条件，不是并发证明。不能在一次未完成的维护序列中任意要求新旧翻译呈现同一结果，也不能把尚未完成的硬件副作用直接丢掉。

## 2. 描述符字段：先判类型，再判含义

范围：项目当前小端 AArch64 EL1/EL0、4 KiB 粒度、64 位描述符、至多 40 位 IPA。下表只列与实现对读的字段，**不是全位合法掩码**。不涵盖 LPA2、D128、间接权限、权限覆盖或所有保留位规则。位号均从 0 起。

| 字段 | 语义及保留理由 | 实现证据 |
|---|---|---|
| `[1:0]` 与遍历级别 | 第 0 位清零时其余信息仍可能被软件读回；同一类型编码在不同级别解释不同 | `memory.c:sh_walk_tables`、`AArch64_DecodeDescriptorType` |
| 地址部分 | 表指向下一层；块与页保留不同数量的偏移位。源码的 `[47:12]` 提取范围不等于支持 48 位 IPA | `SH_DESC_BASE`、`limit`、`base & mask` |
| 叶 `[4:2]`、`[9:8]` | AttrIndx 不是属性本身。两个 MAIR 槽此刻相同并不允许抹掉索引；将来只改一槽并完成必要同步，结果可分化 | `sh_par_success`，VM-09 |
| 叶 `[7:6]`、`[53]`、`[54]` | AP、PXN、UXN 分别参与数据访问及执行决定。最终权限不是原始字段的逆函数 | `sh_access_allowed`，VM-08 |
| 表 `[62:61]`、`[59]`、`[60]` | 本文配置下为 APTable、PXNTable、UXNTable，沿路径组合，不是对共享子页的永久修改 | `AArch64_S1ApplyTablePerms`、`tables` |
| 叶 `[10]`、`[11]` | AF 与 nG 分别涉及访问标志、翻译上下文。执行叶固定使用 AF/nG 不能反证原值 | `memory.c:SH_DESC_AF`、`shadow.c:SH_ATTR` |
| 叶 `[51]`、`[52]` | DBM 的效果受特性与控制约束；连续提示涉及一组条目。不能从单个执行叶推断整组语义 | DDK `pgtable-hwdef.h`；连续组尚未专项验证 |
| Linux 示例 `[55:58]` | 本地 6.1 定义 DIRTY、SPECIAL、DEVMAP、PROT_NONE；最后一项用于无效项。这是软件约定，不是所有 OS 的固定含义 | DDK `pgtable-prot.h`，VM-10 |

保留原文不意味着执行所有位的效果。非法、保留、忽略、软件自用和未支持是不同类别；不明确的组合要记为待核，不能自行赋予架构语义。

## 3. 实测：VM-08 直接权限差分

[离线 C 测试](../../el1kvm/tests/check_ghost_permissions.c) 直接包含项目 `memory.c`，调用当前静态函数 `sh_access_allowed()`。参考侧按独立读写集合求交，再计算执行权限。依据是[共享伪代码镜像](https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html) `2026-03_rel` 的 `AArch64_S1ApplyOutputPerms`、`AArch64_S1ApplyTablePerms`、`AArch64_S1DirectBasePermissions`、`AArch64_S1ComputePermissions` 和 `AArch64_S1CheckPermissions`。这是人工转写的受限参考，不是执行完整 ASL。

前提：普通 Normal 内存，合法叶、AF=1，普通 EL10 直接权限，层级约束生效，无 PAN、扩展权限覆盖、硬件脏状态更新及其他异常；不含特殊非特权访存指令。上级限制已合并，测试不走真实表遍历。枚举 4 种 AP × 4 种 APTable × 4 种叶 XN 组合 × 4 种表 XN 组合 × 2 种 WXN × 2 个 EL × 3 种访问，共 3,072 项。

| 差异数 | 取指 | 读 | 写 |
|---|---:|---:|---:|
| EL1 | 0 | 0 | 0 |
| EL0 | **96** | 0 | 0 |

96 项均为参考模型允许、项目函数拒绝。项目先检查 `el0 && !user`，再分取指和数据访问；参考模型的 EL0 取指不以数据可读为必要条件。最小对照：普通只读的特权数据页，叶 AP=`10`，上级无额外限制、UXN 与 UXNTable 均清零、WXN 关。参考侧 EL0 数据读写均拒绝而取指允许。Linux `PAGE_EXECONLY` 也说明有必要单独考察此类映射，但宏本身不是实机证据。

计数可以独立复核：16 种 AP 与 APTable 配对里 12 种没有 EL0 数据读取权限；要允许 EL0 执行，两级 UXN 均须为零，两个 PXN 各可取两值。此时 EL0 不能写，WXN 两值均不影响该执行决定。故 `12 × 4 × 2 = 96`。这不是 96 条不同指令，更不是压力测试回退原因。

在本工作区先加载 `buildtools/env.sh`，然后从 `refs/henged-kvm/el1kvm/` 执行：

```sh
out=$(mktemp -d)
clang -std=gnu11 -O2 -Wall -Wextra -Werror -Wno-unused-parameter \
  -DSH_TEST_LOCAL -DPAGE_SIZE=4096UL -ffunction-sections -fdata-sections \
  tests/check_ghost_permissions.c -Wl,--gc-sections -o "$out/permissions" && "$out/permissions"
```

原始记录在工作区 `results/vmsa-study.KRQcrH/permissions.log`，退出码为 **1**。随后核对 Arm ARM DDI 0487 N.a（官方 HTML `rev=2`，预览）D8.4.1.2.2–4、D8.4.4 和 J1.2.702：AP/APTable 直接限制的是数据读写，EL0 取指使用 UXN/UXNTable，WXN 依据执行层级的有效写权限。QEMU 的 AArch64 Stage-1 `get_S1prot()` 的直接权限路径也区分这两类访问。

[实现](../../el1kvm/memory.c)已将 EL0 的 AP 数据权限检查移至非取指分支；未改宿主 PTE、内存槽判断或执行副本绑定。3,072 项矩阵已纳入默认 `make check`，修正后差异为零。[离线 ioctl 路径](../../el1kvm/tests/stage1.h)同时验证叶 AP 和 APTable 可允许 EL0 取指但拒绝随后对同一页读写，并保留 UXN/UXNTable 的取指拒绝测试。`make check-kernel` 通过；这不是实机取指、原生 KVM 对照或宿主隔离证明。官方页面将 PDF 列为权威版本，仍待与 PDF 复核。

## 4. 给软件 KVM 和 vTEE 的共用契约

[语义清单](ghost-semantics.tsv) 延续第一篇 VM-01…07，新增 VM-08…10。`difference` 表示已有可复现实测差异；`partial`、`prototype-only`、`source-review`、`unresolved` 均不是通过。语义 ID 标识观测义务，不取代指令编码表。一个编码可涉及多项义务，同一项义务也可由隐式遍历、外部观察等非指令事件触发。

建议同一工作负载在三个观察点做对照：客体原始字节及指令返回值、架构翻译结果或异常、暂停后从外部观察的逻辑 RAM。对每一项另记执行路径与是否使用影子对照；不能用影子路径的通过证明单份表示成立。性能分别记客体异常、窗口进入、宿主恢复和用户态退出。

优先顺序：先确认 VM-08 的独立参考，再做 VM-09 的相同属性不同索引与 VM-10 的无效项原文恢复；VM-05 继续按页和代次做生命周期归因。它们分别检验权限解释、配置依赖、信息保真和并发有效期，不能用一个回退率代替。
