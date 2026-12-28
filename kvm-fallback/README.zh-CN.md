# 回退路线：复用整份 Linux ARM64 KVM 源码

`vendor/arch/arm64/kvm/` 和 `vendor/virt/kvm/` 是本地 DDK Android 14 / Linux 6.1 对应目录的完整副本（132 个文件，含 VHE/nVHE、公共 KVM 核心及其 Kbuild/Kconfig）。逐目录比对相同；`vendor/SHA256SUMS` 用于复核。仍依赖 DDK 的通用内核头文件和构建环境，不是一个独立的 Linux 源码发行包。保留原许可证和版权声明。

这条路线不重写 KVM UAPI：目标是让这一份 KVM 上层拥有 `/dev/kvm`，由 Sparse-Henge 取代普通 nVHE 的客体运行与隔离后端。旧模块和当前运行内核不受本次源码导入影响。

## 隔离构建

从工作区执行：

```sh
source buildtools/env.sh
python3 refs/henged-kvm/kvm-fallback/audit-module.py --objects-only
python3 refs/henged-kvm/kvm-fallback/audit-module.py
```

脚本在临时目录中校验、复制并用原 Kbuild 的对象列表编译；仅在临时副本里去掉启动参数的注册和生效的模块初始化入口。保留入口函数供链接审计。它不尝试链接真正硬件 hyp，也不加载任何产物。

当前 DDK 上所有配置选中的 generic + ARM64 host 对象已编译并合并为一个可重定位对象；以现有 `CONFIG_KVM=y` 对应的 DDK 继续跑 `modpost` 遇到 77 个重复导出。独立 `nm` 对照还发现 161 个 DDK 未导入项，包含未链接的硬件 hyp 和非导出的宿主依赖（两类不能混算成 GKI 导出数）。见工作区 `results/kvm-fallback-module.log`。没有生成可运行的回退 `.ko`，也未做手机运行验收。

接入工作应以这份量化结果为准：先在只有一个 KVM 实现的测试内核中建立模块生命周期，再以软件后端替代实际 EL2 依赖，并保留 KVM 的 MMIO、memslot 与 VMM 管理。仅移除重复导出不能满足后端契约。
