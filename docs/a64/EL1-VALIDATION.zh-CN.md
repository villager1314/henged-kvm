# EL1 后端：架构一致性与隔离证据

客体行为符合 Arm 规范，与宿主资源受到保护，是两项不同的验收。规范可定义前者，也可给出原生 EL2/Stage‑2 的参照；它不会替本模块证明后者。

## 本轮：同一批离线和手机回归

- 架构基线：[Arm ARM DDI 0487](https://support.arm.com/documentation/ddi0487/na/)，N.a 官方 HTML `rev=2`。D8.2.4、D8.4、D8.15 描述地址选择、权限、故障及其优先级；D8.17.2、D8.17.8–9 描述 BBM、广播和完成。HTML 是预览，权威 PDF 与适用勘误仍待逐条复核。QEMU TCG 用作独立行为对照，不替代规范或原生 EL2 实测。
- 从源码运行 `python3 tests/check.py --kernel --sanitize --qemu-run`：通过权限矩阵、C 后端与 TCG 对照、迁移、sanitizer 和隔离 DDK 构建。首次运行发现 QMP 回归还期待 170 个寄存器，而当前接口和原有 ioctl 用例均为 174；更新断言后全套通过。
- 手机测试均使用**原本已加载**的 `10c3145f4d75cf1e1bbe79c47cb06fbcd0a0e4b8`，未换模块。它与这次离线构建不是同一产物，尤其不含本地 `memory.c` 的两项新修正和现有源码中的 ERET 事件修正。不能合并成「当前源码已全部实机通过」。

| 验证 | 本轮结果 | 证据边界 |
|---|---|---|
| 双核块拆表、表合块；全局、按 VA（所有 ASID）、按 VA+ASID 广播 | MTTCG 与手机各通过 64/16/16 次；读端仍在后台采样，失效阶段两端读写均得到 L2 Translation fault，发布后读到新值，物理旧后备的写入标记未变 | 针对已同步的两端探针；不证明所有未完成写入、全部级别、全部 ASID 并发组合或全部物理核 |
| 功能、访存与事件 | 手机通过直接 ioctl、11 个 QEMU 用例和迁移 | 验证约定接口和状态，不证明执行路径全集 |
| SMP、槽回收、幽灵映射 | 手机通过活跃执行槽撤销/重绑、数据和页表后备重映射、ASID 广播、双 vCPU 及同核控制组；幽灵页表专项通过 | 不是任意调度下的撤销、别名、代次不变量证明 |
| 异常返回、重复 INIT、MMIO | 同 PC 权限变更和异常帧通过；旧模块仍观察到 ERET 本地事件未送达、重复 INIT 后未重送的 CPU IRQ 保留、提前改 X6 被随后 MMIO 完成覆盖 | ERET 已有源码修复，需同产物复测；INIT 尚缺原生 KVM 与 QEMU 重送顺序对照。MMIO 应先按 KVM ABI 的完成边界核对，不能仅凭寄存器被覆盖判错 |

工作区日志：`results/arm-contract.LYD5Wl/offline.log`、`results/arm-contract.kudNqe/device.log`、`results/arm-contract.qY25pS/bbm.log`、`results/arm-contract.4xhtD9/smp.log`、`results/arm-contract.BA35KS/{state,ghost}.log`。

## 同一产物的验收门槛

在 `el1kvm/` 下用目标机匹配的 DDK 构建；两个输出目录必须尚不存在：

```sh
KDIR=/path/to/target-ddk python3 tests/check.py --kernel --sanitize --qemu-run \
  --artifacts /path/to/candidate
# 在可恢复的目标机上，按设备流程单独加载经过审核的候选模块后：
python3 tests/check_candidate.py --artifacts /path/to/candidate \
  --results /path/to/device-result --cpus 6 7
```

第一步固定默认 EL1 产物，避免把后续的计时构建误当成默认构建。清单记录 Build ID、SHA‑256、vermagic、符号 CRC 数、源码、DDK 配置和符号表摘要。第二步比对源码、产物和已加载模块 Build ID，**从不加载或卸载模块**。运行内核版本作为证据记录，不要求与构建版本字符串相同：Android common 的 `kernel/module/version.c:same_magic()` 在存在版本节时不比较 release 前缀，加载器另外校验导入符号 CRC。正常加载成功不等于动态解析的非导出接口享有 KMI 保证。

早期脚本按 release 字符串拒绝跨版本候选；该拒绝并非内核结论。复核发现本地 DDK 的 `scripts/mod/modpost.c` 跳过了导出解析，旧产物的 `__versions` 为空。已恢复 Android common 上游的导出检查和所属模块赋值、重建本机 `modpost`；新产物有 96 个符号 CRC（含 `module_layout`），均与构建 DDK 的 `Module.symvers` 相符。

候选 `71ad8ff73d0baded15e2a889a60c2bd73718a3b1`（构建 `6.1.166-dirty`）在手机 `6.1.157-android14-11-o-g7cdd565ce1ed` 上经普通 `insmod` 加载，未强制跳过版本检查。**同一 Build ID 通过全部八项实机门槛**：Stage‑1、vTEE（含严格 ERET）、功能、SMP、幽灵映射、三种 BBM 广播。测试后恢复旧模块。证据见 `results/arm-kmi.Gbr5jt/{offline.log,artifacts/manifest.json,device/device.json}`；重复 INIT 的 IRQ 保留仍为待核观察。

两条针对性门槛已验证能区分新旧语义：[`check_stage1_contract.py`](../../el1kvm/tests/check_stage1_contract.py) 的 TCG 对照通过；旧模块把越界访存误报为 Address size fault，且将 EL0 只执行页误报为取指拒绝。`check_vtee_state.py --require-eret-event` 在旧模块四端点均拒绝了未设置本地事件的 ERET 结果。负对照位于 `results/arm-stage1-gate.kkB0Bc/legacy.log` 与 `results/arm-eret-gate.hZteKZ/strict.log`，不计作候选模块验证。

## 四条不变量：同一产物的测试结果

使用候选 `71ad8ff73d0baded15e2a889a60c2bd73718a3b1` 重跑，[独立探针](../../el1kvm/tests/check_isolation_contract.py)已加入 `check_candidate.py`。九项通过，测试后恢复原模块。原始输出及摘要在 `results/arm-four.dgFMPO/device/`；模块源码未变。

| 不变量 | 本轮观测到的通过条件 | 未覆盖的证明义务 |
|---|---|---|
| **映射来自授权** | 两个 VM 用相同 IPA 运行不同代码、读写不同后备，交错执行 64 轮；毗邻 RAM 但未注册的 IPA 读写都交给 VMM，宿主侧测试护页不变。幽灵映射专项同时覆盖走表、别名、护页和只读路径 | 不是对所有可达影子 PTE 的授权检查；异常、分配失败与内存布局变化须另证 |
| **客体不能改写执行边界** | 运行中的只读代码页，数据访问读到原始字；尝试写入触发只读槽处理且原字未变。功能/SMP 同时通过代码更新、分支、TLS、异常返回测试；离线有译码分类和 16 个向量槽布局校验 | 不是对全部可原生退休的指令及过渡特权状态的证明；分类覆盖不等于运行语义覆盖 |
| **撤销有完成点** | A 的后备撤销并重绑为只读后，A 的旧后备不变，B 的同 IPA 仍可写。SMP 又通过双核 HVA/IPA 后备重映射、执行槽撤销与重绑，以及全局／VA／VA+ASID 三组 BBM；新映射首次读写检查命中预期后备 | 没有证明所有在途访问的完成顺序，也没有证明任意引用重用、失败和跨核调度下都不会重新发布旧后备 |
| **宿主独立收回执行** | 宿主线程向仍在 `KVM_RUN` 的线程发 `SIGUSR1`；客体已在 DAIF 屏蔽的 `B .` 循环内。宿主信号处理器执行，`KVM_RUN` 返回 `EINTR`，客体 PC/PSTATE/通用寄存器检查通过。另有单/双 vCPU 各 256 轮撤销，双 vCPU 有 235 轮记录 drain kick，期间没有客体 IRQ 注入或系统指令陷入 | 检查的是可观察的宿主返回，不是对所有硬件上下文的逐寄存器证明；没有得到固定收回时限 |

本轮源码盘点将默认后端的影子叶项发布分成三类：`sh_shadow_fault()` 发布已绑定/持有的 RAM 后备（数据页 NX）；`sh_install_code()` 发布扫描后的只读执行副本；`sh_el1_add()` 在每个视图安装专用 gate 和只读、NX 的字面量页。`sh_leaf()` 分配下级表，不是客体后备发布点。归档 `SH_GHOST_LEAF` 入口 `sh_publish_data()` 未编入本轮默认产物，不能用本轮结果覆盖它。撤销链要分别审计 guest TLBI、宿主槽更新和 `sh_revoke()` notifier，不能从其中一个分支外推另两个。这是源码盘点，不是完备可达性证明。

## 扩展矩阵：候选模块驻留不回退

本轮只正常加载一次 `71ad8ff73d0baded15e2a889a60c2bd73718a3b1`，随后连续运行；最后复核手机仍在使用该 Build ID。未修改模块源码或回装旧模块。

| 扩展项 | 本轮结果 | 工作区证据 |
|---|---|---|
| A64 译码和页改写离线穷举 | 枚举全部 4,294,967,296 个 32 位编码；C 译码和页改写比对通过，含操作数检查得到 3,034,146,323 个 UNDEF。sanitizer、TCG 对照及 DDK 构建通过。这不是对硬件执行和所有状态组合的穷举 | `results/arm-full-decode.p5v2mK/offline.log` |
| HengeLab 直启 | 1/2/4/8 vCPU 普通启动各通过一次；同矩阵加本地 BusyBox、每次 288 个地址空间回收和 COW，也全部通过，模块模拟失败计数均为零 | `results/arm-full-linux.gHUgsq/` |
| 4 GiB、高地址与 EFI | 双核 EDK2/Linux 启动和关机通过；4/8 vCPU 裸机分别跑普通内存与 4 GiB，均通过。QMP 复核 4 GiB 配置的最后一页，EFI 镜像只支持双核，因此不把裸机 4/8 核结果算成 EFI 覆盖 | `results/arm-full-smp.htcchX/` |
| 幽灵后备与撤销压力 | 10 个固定散页种子在 TCG、KVM 和双核用例全部通过；另有双 vCPU 共 256 批，每批 33 次后备替换，两核每批首次读到的都是最终后备 | `results/arm-full-layout.bOIdqg/`、`results/arm-full-parity.CBa3gO/burst.log` |
| 状态与所有者边界 | 九项实机门槛在此 Build ID 上重跑通过。另确认 `fork()` 子进程即便继承 VM/vCPU FD，仍不能用它创建 vCPU、读寄存器或新建 run 映射；所有者本身也不能把 run 映射改成可执行。这不证明已有映射在 `fork()` 后被撤销 | `results/arm-full-boundary.gXqki8/`、`results/arm-full-owner.LZ36Cz/owner.log` |

本轮未验证完整 Debian/Ubuntu 发行版验收（工作区未找到就绪的完整镜像），也未取得原生 EL2 对照。重复 INIT 后 CPU IRQ 保留仍为待核观察。测试通过不能替代下面的路径论证。

## 仍需关闭的隔离论证

| 必须一直成立的不变量 | 还缺的证据 |
|---|---|
| 客体普通访存、隐式走表、取指都只能触及当前授权的客体后备或明确受控的过渡资源 | 逐条追踪原生快路径、慢路径和切换期间的映射来源，并证明失败不发布映射。客体 Stage‑1 许可不能充当宿主资源授权 |
| 可执行副本的译码与执行视图一致；异常和罕见状态切换不能绕过接管 | 固定实际承诺的 `FEAT_*`、控制位和执行状态；编码分类覆盖不等于运行路径覆盖。隔离论证须说明未建模状态何处被拒绝 |
| 旧翻译、执行副本与后备引用在撤销之后不能跨代重新使用 | 需要对多核在途访问、引用与重绑完成点逐路径作论证，不能以一次 TLBI 或 drain 计数代替证明 |
| 宿主能安全收回执行并恢复上下文，不依赖客体主动触发下一次异常 | 需覆盖异步通知与异常返回的边界、重入、失败恢复以及共享状态归属。已观察到有限次收回不代表存在固定上界 |

这些是软件隔离可被复核的条件，不是现有实现已经满足的结论。在同一 Build ID 上把规范、代码证据和实机回归对应起来，并完成上述论证前，运行边界仍是可信客体和可恢复设备。
