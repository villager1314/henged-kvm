# henged-kvm · Sparse-Henge

ARM64 同级虚拟化实验。原版 QEMU 通过 `/dev/kvm` 使用 `el1kvm.ko`，无需 EL2。客体内核运行在物理 EL1，应用运行在 EL0。**仅限可信客体和可恢复设备**：与宿主共享特权级，不具备硬件 EL2/Stage-2 等价隔离，模块错误可能导致宿主崩溃。

[架构与研发路线（唯一权威来源）](ARCHITECTURE.zh-CN.md#privilege-space) · [幽灵页表实验归档](ARCHITECTURE.zh-CN.md#ghost-pt-evidence) · [实机复测](docs/a64/HENGELAB.zh-CN.md)

## 当前主线

- **引擎**：[EL1 原生后端](el1kvm/)采用影子页表和幽灵内存，参考解释器只做对照，不自动回退。要求 4 KiB 宿主页、39 位宿主虚拟地址；最多 8 vCPU、8 个内存槽、40 位 IPA。GICv2 由 QEMU 模拟。
- **日常回归**：[HengeLab](docs/a64/HENGELAB.zh-CN.md)，256 MiB Linux 直接启动。先在双核验证改动，再跑 1/2/4/8 核矩阵。固定核数和负载做对照，不以发行版启动动画衡量性能。
- **发布前验证**：[设备与迁移](el1kvm/tests/check_device.py)、[SMP 与 IRQ](el1kvm/tests/check_smp.py)、[发行版](el1kvm/tests/check_distro.py)。[Ubuntu Desktop](examples/ubuntu-desktop/) 仅做端到端验收；已进入用户空间，尚未确认图形安装器。

## 构建与测试

ARM64 环境需要 Python 3.11+、GNU Make、Clang/LLVM 和 ARM64 KVM UAPI 头。模块需要匹配目标机的 DDK；HengeLab 首次构建还需内核源码。仓库不附带 DDK、固件或磁盘。

```sh
make check                         # 离线，不打开 /dev/kvm
export KDIR=/absolute/path/to/android14-6.1
make check-kernel                  # 隔离构建，检查 ABI、链接和入口布局
make modules                       # 生成 el1kvm/el1kvm.ko，不加载
```

实机测试需已加载匹配模块、可用的 `/dev/kvm` 和 `CAP_SYS_ADMIN`。模块占用该设备，不能与其他 KVM 实现同时注册。运行命令、结果格式和数据口径见 [HengeLab](docs/a64/HENGELAB.zh-CN.md)。

## 代码入口

从 [KVM_RUN](el1kvm/run.c) 进入，[幽灵内存](el1kvm/shadow.c) 保留客体可读的原始字节，另建按需改写的执行副本。[汇编入口](el1kvm/entry.S) 切换上下文，[退出处理](el1kvm/el1.c) 与[系统寄存器](el1kvm/traps.c) 维护客体语义。

[架构一致性与隔离验收](docs/a64/EL1-VALIDATION.zh-CN.md) · [KVM 差距](KVM-GAPS.zh-CN.md) · [历史实测（非当前配置）](docs/history/) · [原型与参考后端](RESEARCH.zh-CN.md)

源码许可见文件头及 [GPLv2](COPYING)。[el1kvm/kr](el1kvm/kr/) 包含 dere3046 的 KallRecon，保留原作者署名和许可标记。
