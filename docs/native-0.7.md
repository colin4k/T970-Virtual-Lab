# 0.7 · 在 QEMU 中执行 XNU 冷启动汇编

## 这次执行到了哪里

DarwinBoot 进入 XNU 12377.121.6 的 `__start`。启动核执行了页表初始化，切换到高位虚拟地址并在 XNU 定义的栈上运行独立的参数解析测试。两个场景都从测试函数返回。[运行报告](../reports/native.json)保留了地址、执行次数、寄存器、地址转换结果和解析输出。

**原生执行范围止于汇编向 C 移交控制权的位置。** 在这个测试镜像中，[独立测试程序](../guest/native/boundary.S)提供 `_arm_init` 符号，读取寄存器并调用 `_kernel_test`。没有链接 XNU 的 arm_init.o。报告中 `arm_init_c_executed`、`xnu_booted` 和 `full_kernel` 均为 false。

本次使用 8 个 Cortex-A710 vCPU、8 GiB 内存和 640 MiB 引导交接窗口。只有启动核进入这条路径。七个从核的启动与同步由[独立的 0.6 实验](smp-0.6.md)覆盖。两项结果不能合并解释为 XNU 调度器已经工作。实验没有运行 macOS，也没有模拟三星验签、SM8250 外设或物理分区写入。

## 如何验证执行路径

[构建器](../tools/xnu/bsd.py)从 entry 构建目录取出 start.o、data.o、machine_routines_asm.o、memchr.o、strsep.o、bootargs.o 和 device_tree.o。七个文件的 SHA-256 与[入口链接记录](../reports/entry-link.json)一致。拓扑解析沿用 tablet 目录中的 topology_probe.o。链接器入口指定为 `__start`，只保留可达代码。实验程序另外提供页表存储、异常向量和未使用路径的停止点。完整内核链接单独统计。

[宿主检查器](../native.py)从 Mach-O 符号表计算观察地址，并与 DarwinBoot 当次报告的物理基址、虚拟基址、入口和参数核对。QEMU TCG 仅在选定的翻译块入口记录 CPU 状态。下表列出本次实测值。

| 执行点 | PC | 检查内容 |
|---|---|---|
| __start | 0x49009488 | X0 指向物理启动参数 |
| _start_first_cpu | 0x4900b05c | 保留同一参数地址 |
| common_start | 0x4900b278 | 进入公共汇编路径 |
| _set_mmu_ttb | 0x4900b464 | X0 指向首张引导页表 |
| _arm_init | 0xfffffff00700c814 | 进入实验程序，X0 已转换为高位地址 |
| _kernel_test | 0xfffffff00700ee30 | 在高位地址上运行解析器 |
| _lab_done | 0xfffffff00700c87c | 解析器返回，栈指针恢复 |

启动核在 EL1 读取 SCTLR、TCR、TTBR0、TTBR1、VBAR 和 SP。SCTLR 的 M 位为 1，两张表的基址分别为 0x49011000 和 0x49012000。检查器还核对 VBAR、栈顶和每个转换结果的错误位及物理页。转换指令使用 AT S1E1R，栈可写性使用 AT S1E1W。

| 查询对象 | 虚拟地址 | 实测物理地址 |
|---|---|---|
| boot_args | 0xfffffff00703c000 | 0x4903c000 |
| 实验入口代码 | 0xfffffff00700c814 | 0x4900c814 |
| Apple 设备树 | 0xfffffff007040000 | 0x49040000 |
| 栈顶下方一字节 | 0xfffffff007023fff | 0x49023fff |

早期页表没有映射 PL011 串口。引导器日志仍来自串口，后续字符通过 `_lab_put` 执行时的 X0 采集。判断成功还要求相应的 XNU 函数实际执行、顺序正确、实验函数正常返回。超时、异常路径、错误的栈或地址转换均使命令失败。

- 参数 970 下，BSD 与 pexpert 解析一致，设备树包含 640 MiB 交接窗口、八核三簇和 16 KiB 的合成 RAMDisk。
- 参数 971 下，解析器按预期拒绝参数，未进入设备树属性读取和拓扑解析。两组的 EFI 目录仅 unixnu.toml 不同。镜像 SHA-256 同为 `ac823d6e8ec0264fda37fb6cbb8dfdc27c2e12d06041366b109af23e34fbc94b`。

## 完整内核的独立构建

从 0.6 的 247 个目标文件续编。[首次采样](../reports/kernel-0.7-before.json)记录了 395 个 ARM64e 目标文件。BSD 的 necp_client.c 在第 79 行找不到 CodeSignature/Entitlements.h。其他子任务仍在运行，540 秒时限到达后进程退出，退出码为 124。诊断工具已排除编译器回显的源码字符串，避免将 IOLog 中的文字计作第二个错误。

针对这个缺失的头文件，kernel 阶段使用固定版本 UniXNU 的 public-entitlements-header.patch。补丁将 necp_client.c 和 kern_exec.c 中的包含路径改为 CoreEntitlements/CoreEntitlements.h，并提供四个浏览器权限常量。原来的权限检查调用保持不变。构建器检查补丁正向或反向是否能完整应用，支持从 0.6 的目录续编。entry 和 tablet 的实验镜像使用各自的独立源码目录。

[适配后的全量构建采样](../reports/build-kernel-0.7.json)在 145 秒时限结束时共保留 399 个 ARM64e 目标文件。这个阶段没有记录编译错误，但 necp_client.o 尚未生成，因而单独增加 network 阶段来检查受影响的两个文件。完整内核尚未到达链接阶段。

[独立编译](../reports/network-0.7.json)退出码为 0，生成了 necp_client.o 和 kern_exec.o 两个 ARM64e 目标文件。两个源文件和头文件的哈希均与适配后的完整构建一致。测试中仍有编译警告，不能据此确认运行时行为。这两个文件保留在独立构建目录，未计入上面的 399 个文件。

本次从 367 个清单外文件中找到 47 个候选文件，覆盖 598 个缺失符号中的 153 个。arm_init.o 在严格链接清单中有 18 个直接缺失引用，4 个已有候选定义，其余 14 个包括早期随机数、线程启动、计时器和控制台依赖。这里只统计目标文件导入的符号，不能据此断定首次冷启动会调用整个集合。

[符号来源](../reports/providers-0.7.json)以 0.6 的 52 文件严格链接结果为基准。direct_references 将各目标文件的直接引用与严格链接的缺失清单取交集，再查找其余目标文件中的可见定义。候选集合只说明某个文件导出了同名符号。新增对象还会引入其他依赖，不能据此推算完整链接的缺失总数。

## Linux 复现

使用[定制工具链](clang24.md#在-linux-复现)完成 EFI 和 libs，并准备 llvm-nm。复用已完成的 entry 和 tablet 时跳过前两条构建命令。bsd.py 需要新输出目录，lab.py 的 JSON 输出要求文件尚不存在。

```bash
X=tools/xnu/bootstrap.py
python3 -B "$X" entry -j8 >out/xnu/entry.log 2>&1
python3 -B "$X" tablet -j5 >out/xnu/tablet.log 2>&1
python3 -B tools/xnu/bsd.py --osfmk native
python3 -B lab.py --json out/native.json native --case all --seconds 150
```

本实验锁定 QEMU 10.0.13 TCG 的 CPU 日志格式与当前 DarwinBoot 装载地址。若替换固件或加载器导致基址变化，先独立核对实际地址与符号表。只使用自己构建的可信测试目录。

在[0.6 的完整内核目录](smp-0.6.md#linux-复现)中继续构建，记录退出状态后再扫描文件。下列命令使用 0.7 的头文件适配。复现首次缺失头文件的日志需使用 [0.6 版本](https://github.com/colin4k/T970-Virtual-Lab/tree/cfcbb2d7979fdaf377a02a8831483cb2e91ef425) 和 540 秒的采样时限。

```bash
rc=0
timeout -k 20 145 python3 -B "$X" kernel -j8 >out/xnu/kernel07.log 2>&1 || rc=$?
python3 -B tools/xnu/evidence.py --kernel --log out/xnu/kernel07.log --exit-code "$rc" >out/kernel07.json
python3 -B tools/xnu/providers.py reports/entry-link.json >out/providers07.json
python3 -B "$X" network -j3 >out/xnu/network.log 2>&1
python3 -B tools/xnu/evidence.py --network --log out/xnu/network.log --exit-code "$?" >out/network.json
```

[完整回归](../reports/tests-0.7.txt)需要另外准备 0.5 的 tablet 和 0.6 的 smp 测试目录。没有这些目录时可直接运行最后一行进行离线单元测试，实时 QEMU 用例会跳过。

```bash
T970_TEST_NATIVE=out/xnu/osfmk-native T970_TEST_SMP=out/xnu/osfmk-smp \
T970_TEST_BSD=out/xnu/osfmk-smp T970_TEST_TABLET=out/xnu/osfmk-tablet \
T970_TEST_HANDOFF=1 T970_TEST_QEMU=1 T970_TEST_PEXPERT=1 \
python3 -B -m unittest discover -s tests -v
```
