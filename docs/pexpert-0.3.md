# 0.3.0 · 在 DarwinBoot 交接后运行 XNU 解析代码

这次实验回答一个具体问题。UniXNU 和 DarwinBoot 准备的启动参数、设备树和 RAMDisk，能否由目标配置选用的 XNU 解析代码正确读取？在下面两种 QEMU 虚拟 CPU 上，答案都是可以。

[运行报告](../reports/pexpert.json) · [回归结果](../reports/tests-0.3.txt) · [客户端代码](../guest/pexpert/lab.c) · [构建脚本](../tools/build-pexpert.sh)

## 三次独立启动

每次使用 QEMU 10.0.13、TCG、virt、4 个同型号虚拟 CPU、6144 MiB RAM、只读临时 ESP。DarwinBoot 分配的 640 MiB 窗口取自平板配置。只有启动核运行本实验，其他核心的可用性未测。

| 场景 | 启动核 | 输入 | 交接后的实际结果 |
|---|---|---|---|
| a710 | Cortex-A710 | t970lab=970 | 参数、640 MiB 窗口与 16 KiB RAMDisk 检查通过 |
| a55 | Cortex-A55 | t970lab=970 | 同上 |
| bad-arg | Cortex-A710 | t970lab=971 | 解析出 971，测试程序拒绝继续，未输出成功标记 |

反向用例只改临时 ESP 中的启动参数。三个场景使用相同的测试程序。971 是合法整数，拒绝决定由测试程序作出。报告中 bad-arg 的 passed 表示拒绝行为符合预期，parser_pass_marker 为 false。

加载路径为 EDK II → UniXNU.efi → DarwinBoot.efi → 退出 UEFI 启动服务 → 自有 ARM64 入口 → 两个 XNU 组件。日志按顺序核对交接、入口、寄存器和解析结果。测试程序在最后等待，由宿主结束对应的 QEMU 子进程。超时、异常、多个入口、缺失结果或混合成功和拒绝标记均不能通过。

## 使用哪些源码

[UniXNU 的 macOS 27.3 配置](https://github.com/UniXNU/UniXNU/blob/259c9acd044f58fecffc9ff9d530de89bfdf34a5/profiles/os/macos-27.3-26C5035r/profile.toml) 选用 XNU 12377.121.6 作为移植基础。实验固定到该源码提交，校验归档 SHA-256，在本地直接编译两个原始 C 文件。没有应用完整内核补丁集。

- [bootargs.c](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/pexpert/gen/bootargs.c) 提供 PE_parse_boot_argn。测试入口通过 x0 收到 boot_args，核对结构版本、窗口和 MMU 状态，向解析器提供 CommandLine。
- [device_tree.c](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/pexpert/gen/device_tree.c) 提供 SecureDTInit、SecureDTLookupEntry 和 SecureDTGetProperty。测试程序检查设备树在窗口内，比较 /chosen 的 darwinboot-memory-size，读取 /chosen/memory-map 下的 RAMDisk，核对范围、长度及前 8 字节标记。未挂载文件系统。
- 保留上游 arm64/boot.h 和 device_tree.h。[适配层](../guest/pexpert/compat.h) 提供独立环境所需的类型和函数声明，构建时为未使用的内核依赖生成占位头文件。分配路径会触发 panic。测试范围仅限这里调用的函数路径。
- 每个源文件生成 arm64 和 arm64e 两种 Mach-O 目标文件并检查 CPU subtype。**只链接、执行了 arm64**。[打包工具](../tools/pack_pexpert.py) 只处理这里生成的独立静态测试程序，生成两个内存段和 LC_UNIXTHREAD 入口。它不处理三星固件或苹果系统镜像。

## SM8250 仍缺哪些证据

两个虚拟启动核都能运行 arm64 代码，但 CPU 特征不同。A710 的 API 和 GPI 分别为 5 和 1，A55 在所查的六个指针认证特征字段中均为 0。这里只读了架构特征寄存器，未验证实际指针认证操作。两个模型都无法代表 [SM8250 的异构 CPU 组合](https://github.com/rui12366B/UniXNU-gts7xlwifi/blob/c7e2944c15122790c0bf8bcef392e2e7f3686793/porting.toml)。

[上游 arm64e 要求](https://github.com/UniXNU/UniXNU/blob/259c9acd044f58fecffc9ff9d530de89bfdf34a5/docs/porting/arm64e.md) 涉及每个启用核心、不同异常级和页表配置。若已有平板导出的 /proc/cpuinfo，可以离线汇总 Linux 暴露给用户态的特征。

```bash
python3 -B lab.py cpuinfo ./cpuinfo.txt
```

只有平板已正常进入 Android、授权过 ADB 且只连接这一台 USB 设备时，才可选择在 Mac 上通过管道传入。下载模式和固件更新错误界面均无需尝试。实验室程序本身只读标准输入或文件。

```bash
adb -d shell cat /proc/cpuinfo | python3 -B lab.py cpuinfo -
```

工具统计各 Features 行的 paca、pacg，报告不包含序列号或原始文本。Linux 可能按系统统一能力展示，各行不能当成每颗 CPU 的独立实测。缺少标记也不能断定硬件不支持。参阅 [Linux 指针认证文档](https://docs.kernel.org/arch/arm64/pointer-authentication.html) 和 [用户空间 CPU 特征寄存器](https://docs.kernel.org/arch/arm64/cpu-feature-registers.html)。

## 复现

在 Linux 上按 [0.2 的依赖说明](handoff-0.2.md#在-linux-重建) 准备工具，确保 PATH 包含 clang、ld64.lld 和 llvm-nm，T970_EFI 指向 AArch64 EDK II 固件。在仓库根目录执行。

```bash
bash tools/build-pexpert.sh
mkdir -p results
python3 -B lab.py --json "results/pe-$(date +%s).json" pexpert --case all
T970_TEST_PEXPERT=1 T970_TEST_HANDOFF=1 T970_TEST_QEMU=1 \
    python3 -B -m unittest discover -s tests -v
```

如无 out/current，将自动构建 0.2 的基础 ESP。已有基础目录时会验证原始文件清单，再复制到独立目录。新目录由 out/pe-current 指向。首次构建需要下载源码，缓存放在 vendor/cache。Git 仓库不包含 XNU 源文件、编译产物或固件。

复测可信的已有构建可使用 `python3 -B lab.py pexpert --case all --bundle ./local/pe`。目录中需要 esp、manifest.json 和 build-info.json。清单只能发现文件变更。Mac 上的 TCG 路径尚未实测。

## 后续工作

本次使用的 Debian Clang 19.1.7 缺少 [上游工具链检查](https://github.com/UniXNU/UniXNU/blob/259c9acd044f58fecffc9ff9d530de89bfdf34a5/scripts/linux/setup-toolchain.py) 要求的 __builtin_xnu_type_summary。下一步应先在隔离目录构建或取得匹配的编译器，复核编译器特性并处理 [板级配置差异](../reports/macos-inputs.json)，再尝试完整 XNU 构建。尚未启动完整内核、驱动或 macOS 用户空间。实验未模拟三星安全启动、DTBO 授权、UFS 或硬件故障，不能预测实机刷写是否成功。
