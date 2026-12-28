# 用原版 Ubuntu ARM64 ISO 复现图形启动

此前用此配置看到固件与 GRUB，Linux 7.0.0-30-generic 读取 `AIDR_EL1` 时发生未定义指令异常。当前虚拟 CPU 将该寄存器实现为固定值 0，离线与手机专项已通过，后来使用 8 vCPU、4 GiB RAM 和同版 ISO 实测，已看到 Ubuntu 标志与加载动画，尚不能据此确认桌面安装器可用。内核 panic 之后，QMP 仍可能报告 `running`，VNC 则显示 `Display output is not active`。细节见[架构文档](../../ARCHITECTURE.zh-CN.md)。

在已加载项目模块、能访问 `/dev/kvm` 的 ARM64 测试机上，准备 QEMU、EDK2 和可信 ISO。脚本使用当前目录保存虚拟机状态。请在私有空目录中操作，以下示例新建一块空盘。

```sh
# 从仓库根目录开始
scripts="$PWD/examples/ubuntu-desktop"
mkdir -m 700 ubuntu-vm && cd ubuntu-vm || exit 1
export ISO=/absolute/path/to/ubuntu-26.04.1-desktop-arm64.iso
qemu-img create -f qcow2 disk.qcow2 64G
sh "$scripts/start.sh" install
python3 "$scripts/status.py"
```

- 使用 8 个 vCPU、默认 6 GiB RAM（可设 `RAM_GIB=4` 或 `5` 减轻宿主内存压力；这会改变复现条件，不保证安装器内存充足）、用户态 GICv2、VirtIO GPU、USB 键盘和平板、IPv4 NAT。光盘只读，系统盘直接读写。`DISK` 可指定已有的 qcow2，安装时格式化会覆盖盘内数据。
- `QEMU` 可指定模拟器路径，`FIRMWARE_DIR` 可指定包含 `edk2-aarch64-code.fd` 和 `edk2-arm-vars.fd` 的目录。脚本使用独立的 `vars.fd`。
- VNC 监听 `127.0.0.1:5900`，无密码，允许本机客户端输入。请勿转发给不受信任的客户端。`*.uart` 保存串口输出，`python3 "$scripts/status.py" screen` 保存当前帧。
- `status.py` 在查询 QMP 前显示文件名时间戳最新的串口日志摘要。`python3 "$scripts/status.py" uart` 只读日志，无需 QMP；可追加 `--log PATH` 指定历史文件。摘要仅报告最后一个可见 Linux 启动以来的标记；无 panic 标记不代表客体正常，启动 init 也不能证明图形界面可用。离线自测：`python3 "$scripts/test_status.py"`。
- `Display output is not active` 也可能只是固件退出后 Linux 尚未启用显示。实测串口最后停在 GRUB，GPU 从驱动未就绪到控制队列 `used-idx=4` 时仍无画面，之后 `used-idx=680` 时已显示 Ubuntu 启动画面。可重复运行 `status.py` 对照 GPU 和磁盘活动；队列索引会回绕，不是帧数。用 `screen` 核实画面，勿仅凭 `running` 或短暂没有 I/O 判断死机。
- 在 VM 目录运行 `python3 "$scripts/status.py" profile --seconds 15 --save sample.json` 只读采样本项目 EL1 模块的退出频率和线程调度时间。输出文件必须不存在；采样期间占用 QMP 连接，不暂停客体。详见[Ubuntu 快路径审计](../../docs/history/UBUNTU-FASTPATH.zh-CN.md)。
- 虚拟机完全关机后，使用 `sh "$scripts/start.sh" disk` 从系统盘启动，不挂载安装光盘。
