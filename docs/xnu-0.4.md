# 0.4 · Linux 构建 XNU 与 ARM64e 组件实验

本文保留标准 Clang 19 基线。使用定制编译器和四个内核目标文件的实验见 [Clang 24 复现指南](clang24.md)。

## 确认了什么

实验用上游 macOS 27.3 配置选用的 XNU 12377.121.6。实际调用 XNU 自己的 Makefile 完成 installhdrs，再调用 build。标准 Debian Clang 19.1.7 在编译阶段停止。这次工作目录中共留下 15 个有效 ARM64e 内核目标文件，数量会随并行调度和编译顺序改变。

从 BSD 构建目录直接取 memchr.o 和 strsep.o，配合 0.3 的 XNU 启动参数和设备树解析器，用 ld64-956.6 链接独立测试程序。程序由 QEMU virt 的 EDK II、UniXNU 和 DarwinBoot 加载。它在退出启动服务后检查参数缓冲区终止符，再用 strsep 拆分副本，并让 PE_parse_boot_argn 独立解析原始缓冲区。未使用平板、固件镜像或 GitHub Actions。

| A710 虚拟启动核 | BSD 结果 | pexpert 与测试程序结果 |
|---|---|---|
| bsd-970 | 970 | 970，随后核对 640 MiB 窗口和 16 KiB RAMDisk |
| bsd-971 | 971 | 读出 971，按预期停止，未输出成功标记 |

两次启动共用一个测试镜像。可将 [构建报告](../reports/xnu-baseline.json) 中 bsd_dependencies 的 SHA-256 与 [两次启动记录](../reports/bsd.json) 中 bsd_objects 逐一对应。[37 项回归结果](../reports/tests-0.4.txt) 包括负例、清单检查和 QEMU 集成测试。

**不能据此判断完整 ARM64e ABI 兼容。** 六个输入文件的 Mach-O CPU subtype 均为 2，caps 均为 0。ld64 对六个文件均发出 incompatible arm64e ABI 警告。实验保留这些元数据与警告计数。只执行了独立测试路径，没有验证其他 CPU、完整内核、Apple 驱动或用户空间。BCM2837 是 UniXNU 选用的构建配置名。QEMU virt 未模拟 SM8250 的 UFS、GPU 或三星安全启动。

## 同一主机的独立重建

用两个不同的工作目录、相同的源码归档和基础 EFI 目录进行重建。第二次从空目录重新编译宿主工具、SDK 和 XNU 对象。并行构建停止前留下了 14 个 ARM64e 文件，包含同样的两个 BSD 对象。

原始对象含调试信息，路径不同会改变哈希。ld64 加入 -S 后省略调试符号，保留用于核对的函数名。两次生成的 kernel.macho 逐字节一致，且各自的 970 与 971 测试都通过。对照 [独立重建记录](../reports/bsd-rebuild.json) 可见输入对象、输出镜像和 ABI 警告。该结果仅限同一主机、相同工具版本和共享 EFI 基础的实验。

## 工具链与边界

- [输入锁](../tools/xnu/inputs.lock) 固定 12 个源码包和 SHA-256。LLVM 对应 58c46bae，安装过程只使用工作目录。上游 [Linux 构建脚本](https://github.com/UniXNU/UniXNU/blob/259c9acd044f58fecffc9ff9d530de89bfdf34a5/scripts/linux/setup-toolchain.py) 提供 cctools、MIG、IIG 及宿主工具编译函数。实验未调用系统安装入口。
- [内核脚本](../tools/xnu/kernel.sh) 的基线构建仅应用两个机器配置补丁和公开的 CoreEntitlements V2 不透明类型声明，补齐上游指定的 TrustCache 头文件，调整 Linux 主机工具路径。Linux SETUP 程序的检查只接受 ELF，不生成 Apple 签名。未套用整个系统移植补丁系列。
- 完成临时 SDK、MIG 生成、IIG 生成、libcc_kext.a 与 libfirehose_kernel.a 构建。标准 Clang 的错误涉及 __builtin_xnu_type_summary、__builtin_xnu_type_signature 和 __builtin_xnu_types_compatible。缺失的 CoreEntitlements/V2/API.h 已在复测中解决。
- [LLVM 补丁](https://github.com/UniXNU/UniXNU/blob/259c9acd044f58fecffc9ff9d530de89bfdf34a5/scripts/linux/llvm-xnu-builtin-type.patch) 修改的四个 C++ 翻译单元均已生成宿主 ELF 对象。基线报告中的 not_installed 表示采集当时尚无可执行的定制 Clang。完整编译器必须通过三项内建函数的实际编译检查，内核链接与启动需分别验证。

## 复现

使用 Linux x86_64、Python 3.11 以上、GNU tar 和 [0.2 的构建依赖](handoff-0.2.md#在-linux-重建)。本次使用 Debian 13、Clang/LLD 19、CMake 3.31、Ninja 1.13、QEMU 10.0.13 TCG。除基础依赖外还需要以下软件包。

```bash
sudo apt-get install git patch flex bison cpio rsync tcsh unifdef cmake ninja-build m4 \
    libbsd-dev libmd-dev libclang-19-dev llvm-19-dev libssl-dev zlib1g-dev pkg-config
export PATH="/usr/lib/llvm-19/bin:$PATH"
export T970_EFI=/usr/share/qemu-efi-aarch64/QEMU_EFI.fd
```

在仓库根目录执行。仅在可信、独立、路径无空格的目录中构建。归档通过校验后才解包，后续阶段会复用已解包和修改的源码。不要复用他人的工作目录。更换锁文件后请使用新目录。

```bash
bash tools/build-pexpert.sh
X=tools/xnu/bootstrap.py
python3 -B "$X" fetch
python3 -B "$X" host -j3
python3 -B "$X" prepare
python3 -B "$X" headers --baseline
python3 -B "$X" libs --baseline
python3 -B "$X" build --baseline -j4 >out/xnu/baseline.log 2>&1
```

最后一条在标准 Clang 19 下预期非零退出。保留日志并检查实际产物。并行构建若过早停止，可能没有产生两个所需文件。确认已生成后继续。实验不会把失败伪装成完整构建成功。

```bash
python3 -B tools/xnu/evidence.py --baseline --log out/xnu/baseline.log
python3 -B tools/xnu/bsd.py
python3 -B lab.py bsd --case all --seconds 120
T970_TEST_BSD=out/xnu/bsd T970_TEST_HANDOFF=1 T970_TEST_PEXPERT=1 T970_TEST_QEMU=1 \
    python3 -B -m unittest discover -s tests -v
```

bsd.py 要求新输出目录。可通过 --output 指定另一路径，运行 lab.py bsd 时用 --bundle 对应选择。生成的测试程序仅用于模拟器。

## 完整编译器与下一轮内核构建

```bash
X=tools/xnu/bootstrap.py
python3 -B "$X" traits -j4
python3 -B "$X" compiler -j4
python3 -B "$X" headers
python3 -B "$X" libs
python3 -B "$X" build -j4 >out/xnu/custom.log 2>&1
python3 -B tools/xnu/evidence.py --log out/xnu/custom.log
```

traits 可独立验证四个补丁对象。compiler 通过 Ninja 增量构建完整 Clang，使用 AArch64 后端及低优化宿主编译，降低构建资源开销。首次构建耗时较长。定制编译器与标准编译器使用不同的对象目录，共用临时 SDK，请按顺序运行。构建产物和完整日志留在本地，提交前只选取汇总报告。
