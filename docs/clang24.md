# v0.4 进展 · 在 QEMU 联合执行四个 XNU 目标文件

## 启动测试覆盖了什么

在 Linux 云主机上使用 QEMU 10.0.13 TCG、virt、Cortex-A710 和 EDK II。UniXNU 经 DarwinBoot 交接到 EL1 的独立 Mach-O 测试程序。程序从同一份启动参数中读值，用两个解析器交叉核对。没有用 GitHub Actions、USB 或平板。

| 场景 | BSD 的 memchr 和 strsep | pexpert 的 PE_parse_boot_argn | 最终观察 |
| --- | --- | --- | --- |
| bsd-970 | 970 | 970 | SecureDT 读取 640 MiB 窗口和 16 KiB RAMDisk，输出通过标记 |
| bsd-971 | 971 | 971 | 测试程序按预期拒绝，未输出通过标记 |

[两次运行](../reports/kernel-objects.json)共用一个镜像。将其中 bsd_objects 和 pexpert_objects 的 SHA-256 与[编译记录](../reports/xnu-clang24.json)对照，可核实 memchr.o、strsep.o、bootargs.o 和 device_tree.o 直接来自同一轮 XNU 构建。另两个输入是实验的入口汇编和测试程序。后者为原有栈保护代码提供运行时接口，计时器值仅供仿真。测试同时检查串口标记顺序、拒绝路径和实际使用的组件。

[标准 Clang 19](../reports/bsd.json) 的六个输入 caps 均为 0，ld64 报告六条 ARM64e ABI 警告。[定制 Clang 对照组](../reports/bsd-clang24.json)和四对象实验中，六个输入的 caps 均为 0x80，这类警告均为零。Linux 缺少系统 Frameworks 目录的搜索路径警告仍然存在。没有链接系统框架。上述结果只覆盖已执行的函数，完整 ABI 与指针认证运行时仍待验证。

## 编译过程

- [归档锁](../tools/xnu/inputs.lock)固定 12 份源码，包括 XNU 12377.121.6 和 LLVM 58c46bae。按 UniXNU 的 macOS 27.3 配置构建。BCM2837 是上游构建配置名。实验保留 0.2 的 EFI 基础，未加载 macOS 系统盘。
- 首先将 UniXNU 的 [XNU 类型补丁](https://github.com/UniXNU/UniXNU/blob/259c9acd044f58fecffc9ff9d530de89bfdf34a5/scripts/linux/llvm-xnu-builtin-type.patch)用于 AArch64 后端的 Clang 24.0.0git。三种内建函数通过实编译。[首轮](../reports/clang24-first.json)仍无法编译四参数 __ptrauth。报告中的缓存哈希只代表采集时文件已下载。
- 追加固定版本的[空指针认证限定符补丁](https://github.com/AnnibaleK90-RunIOS/UniXNU-annibale/blob/425c68930035a45b4ee455e0911afb224fc49115/patches/toolchain/clang-ptrauth-auth-null.patch)，下载和应用前验证 SHA-256。重建 Clang 并编译包含指针读取的 ARM64e 探针。两组检查均通过。随后重建 SDK 和两个内核库。
- 多组件构建中，OSFMK 报告缺少 amcc_rorgn_ppl.c 和 CPMU_PMC_COUNT。确认错误后停止其他并行编译任务。此时记录到 117 个 ARM64e 目标文件，分布在 BSD、IOKit、libkern、libsa、pexpert 和 security。数量随调度改变，不代表内核完成比例。

## OSFMK 单独构建

machine 阶段从已准备的 XNU 树复制一份源码，使用单独的输出目录，只编译 OSFMK，保留全部组件的头文件导出步骤。补丁来自固定版本的 [UniXNU](https://github.com/UniXNU/UniXNU/tree/259c9acd044f58fecffc9ff9d530de89bfdf34a5/patches/xnu-12377)。

第一轮采用 no-apple-cpu-counters 和 source-machine-layer，遇到五个未定义的 MPIDR_CORETYPE 常量，见[第一轮报告](../reports/machine-first.json)。再应用 apple-only-core-type 和 apple-only-cpu-tunables，优先构建上轮失败的 sleh.o 和 machine_routines_common.o，然后继续 build_all。

应用四个补丁后，[按默认顺序构建](../reports/machine-unordered.json)在 240 秒内生成 130 个 OSFMK ARM64e 目标文件，尚未轮到上述两个目标。为排除编译顺序的影响，另用干净副本修改子 Makefile 的目标顺序。[优先复测报告](../reports/machine-clang24.json)的 machine_checks 包含两个文件的 SHA-256 和 Mach-O 元数据，均已实际生成。两次都以超时结束，OSFMK 没有完整编译或运行。两次构建的文件可能重叠，不能累加。多组件构建也尚未应用这一组补丁。

下一步将同一组机器配置用于隔离的多组件构建，持续到首个明确的编译或链接错误，再按组件复现。即使生成内核，也需要另行检查 DarwinBoot 入口和启动串口输出。

## 在 Linux 复现

先按[依赖说明](xnu-0.4.md#复现)准备宿主工具、PATH 和 T970_EFI。使用独立空目录，以下命令在仓库根目录运行。首次编译 LLVM 耗时较长，-j 可按主机内存调整。两个构建共用临时 SDK，应顺序执行。

```bash
bash tools/build-pexpert.sh
X=tools/xnu/bootstrap.py
python3 -B "$X" fetch
python3 -B "$X" host -j3
python3 -B "$X" prepare
python3 -B "$X" compiler -j7
python3 -B "$X" headers -j7
python3 -B "$X" libs -j7
python3 -B "$X" build -j7 >out/xnu/custom.log 2>&1
```

当前多组件构建预期非零退出。检查首个错误并核对以下报告里的 bsd_dependencies、pexpert_dependencies 是否各有两个文件。若文件缺失，先解决构建错误，不能用空文件代替。诊断脚本只摘录已识别的错误类别，空的 diagnostics 不能证明构建成功。

```bash
python3 -B tools/xnu/evidence.py --log out/xnu/custom.log
python3 -B tools/xnu/bsd.py --custom
python3 -B lab.py bsd --bundle out/xnu/bsd-custom --case all --seconds 150
python3 -B tools/xnu/bsd.py --kernel-objects
python3 -B lab.py bsd --bundle out/xnu/kernel-objects --case all --seconds 120
T970_TEST_BSD=out/xnu/kernel-objects T970_TEST_HANDOFF=1 T970_TEST_PEXPERT=1 T970_TEST_QEMU=1 \
    python3 -B -m unittest discover -s tests -v
```

[完整回归记录](../reports/tests-clang24.txt)包含启用 QEMU 的集成测试。两种模式要求使用新输出目录。单独复测 OSFMK 时，工作目录中不应保留旧版 xnu-machine 副本。

```bash
timeout 90s python3 -B tools/xnu/bootstrap.py machine -j7 >out/xnu/machine.log 2>&1
echo "machine exit=$?"
python3 -B tools/xnu/evidence.py --machine --log out/xnu/machine.log
```

timeout 返回 124 表示达到时限。完整内核的链接、入口和 Darwin 启动日志仍需分别验证。QEMU virt 没有仿真 SM8250 的 UFS、GPU 或三星下载模式，不能预测真机 DTBO 签名检查结果。实验不生成可刷入的镜像。
