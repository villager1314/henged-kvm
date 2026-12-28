# Ubuntu Desktop 启动前的实机回归

工作区证据：`results/preubuntu-live/`。Android 14，宿主 `6.1.157-android14-11-o-g7cdd565ce1ed`，QEMU 11.1.4。DDK vermagic 为 `6.1.166-dirty`，与原模块一致，不是与宿主发行号完全匹配的构建。仅供可恢复设备上的可信客体实验。

## 换载与修正

- `original.ko` 对应 `de7433cc81f299df64b9d52aa669732427c07768`。在引用计数为零时，正常卸载并装入计时版 `ff06b57e0004009522a83e5d5a3b486572abc4cf`，测试后再次正常卸载、装入默认版。默认版与备份 SHA-256 相同。见 `to-timing.log`、`to-default.log`。
- `SH_TICKS` 从 64 修正到 72，避免与 `align` 共用偏移。原先静态断言拒绝构建，未加载错误版本。`make check-kernel` 新增计时版编译和入口检查，见 `check-fixed.log`。
- 真机 ID 矩阵由 56 增到 61 项，新增 MIDR、MPIDR、REVIDR、CLIDR、AIDR。检查 ONE_REG、EL0 和 EL1t/h 寄存器访问权限、异常向量、ELR、SPSR、ESR 与目标寄存器。EL1h MPIDR 多一次快速读取，单独核验其增量。
- TLBI 严格计数曾出现 7 次而非 6 次。`trace-10-direct.log` 同时记录宿主失效 1 次。宿主失效会重建影子映射，不能仅据此推断客体 TLBI 行为。测试保留架构结果检查，遇宿主失效至多重采一次，必须有无失效且正好 6 次的数据异常样本。`retest-1..10-direct.log` 全部通过，其中 5、7、9 轮发生重采。未判定宿主失效的底层原因。

## 实机结果

| 负载 | 结果 | 日志 |
| --- | --- | --- |
| 默认版直接 ioctl、11 项 QEMU、同版在线迁移 | 通过 | `default-functional.log` |
| 双核同物理核对照、S1 表页重映射、4 GiB 高地址、EFI Linux | 同核无重叠，63 次替换后首次访问正确，双核 init 后关机 | `default-2.log`、`default-efi.uart` |
| 八核专项 | 2,097,152 次原子递增、SGI、TLBI、核启停、高地址读回通过 | `default-8.log` |
| 计时版双核 EFI Linux | 664 / 385,209 次重新获取 VM 锁发生竞争，竞争耗时合计 2.239 ms | `timing-smp.log` |
| 计时版四核、八核专项 | 分别 37 / 263、108 / 1,502 次竞争，累计 1.302、1.516 ms | `timing-4.log`、`timing-8.log` |

上述计时为单次观测，分母是重获 VM 锁的次数，不代表整机时间占比。EFI 使用项目自带的 `results/linux.qcow2`，校验前后一致。八核专项不是八核发行版启动。

## 停止点

已检查 Ubuntu 26.04.1 LTS arm64 卷标并记录本地 SHA-256（`iso.sha256`），未核对发布者签名。`desktop/disk.qcow2` 是新建无 backing 的 64 GiB 空盘。仅用无机器、暂停的 QEMU 块设备任务创建；未挂载 Ubuntu ISO，未启动 Ubuntu。启动前需重新检查可用内存；`RAM_GIB=4` 可降低压力，默认仍为 6 GiB。
