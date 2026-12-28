# 定时器第二阶段：减少采时和重复加锁

优化前的 Ubuntu 基线使用 `86de2747f07ee5b8503d2deca0ffd4139b0416a2`。后续已换载，实测见末节。证据位于工作区 `results/preubuntu-live/phase2-timer/`。`last-window.log` 的 5.038 秒内约 29,119 次/秒计数器 C 处理、18,202 次/秒其他定时器指令 C 处理，向量内读计数器约 41 次/秒。两种计数器的来源还不能从旧模块分开。这些事件不是独立的 CPU 时间样本。

## 修改与边界

- `timer.c` 按每 125 ns 三个 tick 进行 24 MHz 变换，分组余量在 42、84 ns 处进位。反向 deadline 在当前小组基准上向上取整，不直接乘绝对纳秒值。离线用 128 位表达式核对所有 125 个相位、跨秒、长时间、计数偏移和到期上界。
- `CNTFRQ`、`CVAL` 读取、`CTL` 和 `CVAL` 写入不再无条件调用采时函数。`TVAL`、计数器、`CTL` 读取仍用新样本；写入仍走原重设流程。
- `EL1KVM_LOCAL_TIMER=1`（默认关闭）只在已有 SMP 本地路径处理 EL1h 的 CNTFRQ、CNTPCT、两组 CTL/TVAL/CVAL 读取。仍由 `sh_sysreg` 执行，不能视为汇编零 C。CNTVCT 的轮询协议、EL0 权限、EL1t、写入、待处理中断和期限边界不变。共享时钟的用户态重设依赖 `uapi.c` 内的 `sh_el1_drain`；不得删除这个同步点。
- 计时构建新增 CNTPCT、CNTVCT、其他定时器读、本地读统计。按本机 QEMU virt `info mtree -f` 的 GICv2 CPU/Distributor 地址区间统计用户态 MMIO（不改变路由），IAR/EOIR 为 CPU 区间子集。`status.py profile` 对旧模块兼容。

## 单项验证

`tests/bench_timer.c` 链接待测 `timer.c`，在手机用户态用 `CLOCK_MONOTONIC` 代替内核时钟，按固定物理核轮换四个实现，每项 50 万轮、8 次取中位数。`variants.log` 的 `before` 为原版、`phase` 为采用版。数值为每次调用线程时间 ns，不是 KVM_RUN 耗时。

| 项目 | CPU7 | CPU4 | CPU0 |
|---|---:|---:|---:|
| deadline | 6.48 → 5.20 | 10.88 → 8.54 | 43.47 → 32.28 |
| levels | 63.94 → 64.03 | 66.26 → 63.89 | 98.46 → 92.84 |
| CVAL 读写均值 | 66.27 → 5.35 | 66.82 → 6.81 | 116.63 → 22.00 |
| CNTVCT | 63.97 → 63.41 | 66.82 → 65.66 | 119.30 → 111.55 |

旧模块真机基线 `live-baseline.log`：`smp-local --timer 6 7` 每轮共 32,768 次读，5 轮墙钟中位数 64.856 ms，本地完成 0。此负载与正在运行的 Ubuntu 共享设备，不能直接作为停机后的空载对照。双核分别核验独立 CVAL、CNTFRQ、CNTPCT 单调性与计数。已加入 `check_smp.py`。

## 候选构建与换载方法

`final-check.log`、`matrix.log` 为隔离构建和离线证据，并非新模块的运行结果。候选均开启分类缓存，`timing{0,1}-local{0,1}.ko` 的两个数字分别控制计时和本地读取。先在无其他 VM 的窗口使用 timing1-local0 / timing1-local1，依次运行相同的直接 ioctl、迁移、SMP、IRQ/timer 延迟和本地读取专项，确认计时版读数与状态正确。然后用 timing0 组合交错测性能；优先检查启动里程碑、长尾延迟和完整重锁次数，不用单项纳秒收益推算整机收益。若测试脚本默认读取 `el1kvm.ko`，应确保该文件与正在测试的模块 Build ID 一致。

## 实机 ABBA 与 Ubuntu 复测

原始证据：`results/preubuntu-live/phase2-timer/device/`。原 VM 通过 QMP 退出，退出前系统盘写入 0 字节，退出后校验一致。A 为 `timing1-local0.ko`（`d2a54ec4416cc9d720ca697a58d0f2288c29a0cd`），B 为 `timing1-local1.ko`（`b94ff32ff1dcfa430e3db9fa9efc37d08d817f92`）。两者均有计时和解码缓存，唯一构建开关差异是本地定时器读。均通过直接 ioctl、11 项 QEMU、在线迁移、双核 EFI Linux、同核对照与 SMP 测试。B 另通过八核和 4 GiB 高地址专项。

物理核 6、7，A1/B1/B2/A2 各 8 次，每组去掉首次预热，按版本合并 14 轮取中位数，未锁频。每轮 32,768 次读取。

| 指标 | A | B |
|---|---:|---:|
| 墙钟 ms | 96.006 | 53.155 |
| 线程 CPU 合计 ms | 108.701 | 76.419 |
| 本地读取 | 0 | 30,731.5 |
| 重获 VM 锁 | 32,878 | 2,127.5 |
| 窗口进入 | 32,811.5 | 32,819 |

节省的是重锁等成本，不是同步异常本身。中断延迟不一致：双核 WFI IRQ p99 从 3,294.74 降至 809.12 μs，忙核 PTIMER lateness p99 从 761.46 增至 1,915.62 μs，各 256 次，需复测。不能推断无长尾回退。

B 重新引导 Ubuntu，8 vCPU、4 GiB、VNC 5900。`linux-sample.json` 与 `linux-b.json` 两个窗口均有用户态 SVC，无模拟失败。合计 85,327 次用户态 MMIO 均在 QEMU virt GICv2 两个地址区间，其他设备负载变化时需重新核对。C 计数器读取 173,745 次均为 CNTVCT，非计数器定时器 MRS 52,482 次中本地完成 28,161 次。分类缓存命中约 76%。本地路径特意不拦截 CNTVCT，因此其优化仍未完成；未测得 Ubuntu 整机启动提升比例。
