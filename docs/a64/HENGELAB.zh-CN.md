# HengeLab：直接启动 Linux 的快速回归

用于已加载匹配 `el1kvm.ko` 的可恢复 ARM64 测试机。只用可信内核和客体程序。同级 EL1 不是安全隔离边界。脚本不装卸模块，不启动 VNC，不接入磁盘或网络，也不依赖 UEFI。现有 EFI、完整发行版与 Ubuntu 测试仍用于覆盖这里省略的设备和引导路径。

## 运行

在本工作区根目录执行（其他机器请按本项目 DDK 环境配置 `KDIR`、`KSRC` 和工具链）：

```sh
source buildtools/env.sh
cd "$BASE/refs/henged-kvm"
export LAB_DIR="$BASE/results/hengelab"
make -C el1kvm check-device-lab DEVICE_ARGS=--build  # 首次：构建并跑全矩阵
```

内核输出使用独立目录；首次构建耗时不计入引导时间。内核配置或源码变更后再次加 `--build`。仅修改 `tests/hengelab/init.c` 时无需重建内核。每次使用新结果目录。例如只测双核，重复五次：

```sh
make -C el1kvm check-device-lab DEVICE_ARGS='--cpus 2 --repeat 5'
make -C el1kvm check-device-lab  # 合入前：1/2/4/8 核
```

可加 `--busybox /path/to/static-aarch64-busybox`，脚本验证 ELF 架构与静态链接要求，将本地二进制装进本次 initramfs；客体执行 `sh`、`uname`、文件写入和读取。它不是常驻交互 shell。不要把包含本地 BusyBox 的产物提交到源码库。`--module` 可指定用于核对已加载 Build ID 的模块文件。单轮默认超时 40 秒。多轮按正序、倒序交替。

结果写入 `$LAB_DIR/run-时间戳/`，未指定 `LAB_DIR` 时默认使用 `el1kvm/.hengelab`。保留原始日志和 JSON 即可，日常迭代不另开报告。

### 固定物理核与线程 PMU

`--cpus 1 2 --pmu-cpus 7 6` 将 vCPU0 固定到 CPU7、vCPU1 固定到 CPU6，单核只用列表首项。需有读取目标线程 PMU 的权限，物理核数须覆盖最大客体核数。每次启动在 `summary.json` 的 `runs[].vcpu_pmu` 保存各 vCPU 的 `host`、`cpu_ns`、`cycles`、`instructions`，不对计数器复用样本做外推；缺失或复用会报错。不加此选项保持原有调度与统计方式。生成的 `/init` mtime 固定为零，批次间仍应核对内核、initrd 哈希与 QEMU 版本。见[驻留读配对实验](VTEE-RESIDENCY.zh-CN.md)。

## 幽灵页表专项（历史实验，不属于主线回归）

以下独立裸机与内存槽测试不切换宿主后端。`EL1KVM_GHOST_AUDIT` 和 `EL1KVM_GHOST_LEAF` 已在源码中停用，关于这两种构建的说明仅供核对历史日志。

项目根目录执行 `python3 el1kvm/tests/check_ghost_pt.py --device`；不加 `--device` 仅跑 TCG。`--seed` 指定散页布局，`--pair` 追加双核测试（KVM 两线程分别绑到亲和集中编号最高的两核）。复现当前矩阵：

```sh
for seed in 0 1 2 3 4 5 6 7 42 2026; do
    taskset -c 6,7 python3 el1kvm/tests/check_ghost_pt.py --device --pair --seed "$seed" || break
done
```

`--device` 还会编译并运行 `tests/ghost_slots.c`，检查实际内存槽替换、宿主重映射、别名与可执行页上的 STNP/LDNP。已加载模块若以 `EL1KVM_GHOST_AUDIT=1` 构建，应另见 `audit verified=...`，且 `mismatch=0`。若改用 `EL1KVM_GHOST_LEAF=1`（不要同时指定审计开关），还应见 `active unique leaf publications=`。Linux 矩阵会自动校验覆盖数及唯一发布数。可在 `el1kvm/` 下用 `clang -O2 -pthread tests/smp_memory.c -o "$TMPDIR/smp-memory"` 编译，再用 `"$TMPDIR/smp-memory" 6 7 --data` 运行，依次换为 `--table`、`--slot` 和 `--mixed`，核对 `mismatch=0` 并记录 `retries`。发布版另跑 `--burst`，必须观测到 `retries>0` 且两核每批首次读取都正确。正常裸机运行应见 `operations=256`，双核另见 `commit=busy-stale-retry`。每个布局应有 TCG、KVM 各 7 条裸机 PASS。核对 Live Build ID；双核用例须有 `reuse=ABA-ok`。双核 KVM 的 `overlap` 和 `merge_retries` 分别记录执行窗口重叠和合并重试，若为零不能据此宣称观测到并行或争用。架构定义、结果与适用范围只在[幽灵页表实验归档](../../ARCHITECTURE.zh-CN.md#ghost-pt-evidence)维护。

## 验证和读数

- 原版 QEMU `virt`、GICv2、用户态中断控制器、KVM、256 MiB，`-kernel` + 未压缩 `-initrd`。PID 1 是无 libc 的独立程序。
- 覆盖 2,048 次原始 `getpid` 系统调用、8,192 次带 ISB 的 CNTVCT 读取及单调性、8 次 1 ms 睡眠、每个 vCPU 创建一个独立子进程并绑核校验 128 次 `getcpu`。仅验证调度和亲和性，不证明多核同时执行。进程数随核数变化，不可当作固定工作量扩展性测量。
- 成功必须满足：真 KVM、CPU 掩码完整、每个 vCPU 有执行记录、模拟失败为零、串口成功标记、客体主动关机并收到 STOP。失败时保留该轮 `uart`、`trace.log` 和已获取的 `stats.json`。
- `summary.json` 记录模块 Build ID、Image/initramfs 哈希、QEMU 版本、每轮宿主经过时间以及客体分项耗时和 KVM 汇总。`seconds` 从 QMP `cont` 前至关机并确认停止，不含编译和 QEMU 进程创建。客体 `*_ns` 取 `CLOCK_MONOTONIC`，不能独立证明虚拟时钟准确。KVM 统计覆盖整个启动过程，不等同于某一项循环的开销。
- 比较版本时固定同一核数、内核和 initramfs，交替换载、预热并重复。注意手机调频与温度。不要依据单轮差值或跨核启动时间宣称吞吐提升。
