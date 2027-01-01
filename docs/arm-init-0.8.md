# 0.8 · 执行 XNU 的 C 入口

## 结论

在 Linux 云主机上，QEMU 通过 UniXNU 和 DarwinBoot 把控制权交给了 XNU 的启动汇编。启动核在开启 MMU 后进入原始 arm_init.o 的 `_arm_init`，遍历 Mach-O 段，执行静态条件初始化、复制启动参数并调用 `cpu_data_init`。随后控制流到达 `PE_init_platform(FALSE, args)` 的调用边界。

[0.7 的实验](native-0.7.md)在进入 C 函数前接管。本次由 [XNU 入口目标文件](../reports/entry-link.json)提供 `_arm_init`、`_BootArgs` 和 `_const_boot_args`，其 SHA-256 与 0.6 的记录一致。[观察程序](../guest/arm-init/observe.S)提供 `_PE_init_platform`，只记录寄存器并停机。尚未执行真正的 PE_init_platform，未完成 arm_init 的后半段，也没有启动调度器或 macOS。

## 云端实测

[三次运行](../reports/arm-init.json)使用 QEMU virt、TCG、8 个 Cortex-A710 vCPU 和 8 GiB 虚拟内存。本实验只跟踪启动核。引导参数描述 640 MiB 的窗口，设备树长度为 2384 字节。

| 实验 | 变化 | 观察结果 |
|---|---|---|
| arm-970 | 使用 t970lab=970 | 原始启动参数与内核副本 1152 字节全部相同 |
| arm-971 | 只修改 EFI 目录中的 unixnu.toml | 同一个 Mach-O 复制了新参数，哈希随输入改变，副本仍逐字节相同 |
| arm-trap | 观察程序在同一边界主动跳转到未实现路径 | 命中 _lab_unavailable 和 _lab_failed，未命中 _lab_done |

这里的 971 是复制对照。0.7 的命令行解析测试会拒绝它，本次运行停止得更早，尚未调用该解析器。正常组和保护测试使用不同的观察程序，13 个 XNU 目标文件保持相同。保护测试通过只表示观察到了预期的失败路径。

### 验证依据

1. [构建程序](../tools/xnu/arm_init.py)核对 ARM64e 类型，并用 llvm-nm 检查关键定义的唯一来源。入口来自 start.o，参数复制来自 bcopy.o，CPU 数据初始化来自 cpu.o。十个 OSFMK 文件来自 entry 构建目录，三个 libkern 文件取自同一工具链的 kernel 构建目录。这里的混合链接只用于测试镜像，完整内核仍由 XNU Makefile 独立构建。
2. [运行程序](../arm_start.py)把 DarwinBoot 的装载信息与选定的 QEMU 翻译块入口、寄存器和函数顺序交叉检查。正常组在 0xfffffff00700d848 进入 C 函数，观察到七次 nextsegfromheader 调用，与该 Mach-O 的七个段对应。函数调用顺序、参数、栈和停止点都必须符合预期。
3. 测试在停止点通过临时命名管道连接 QEMU 监视器。只读取三个虚拟机物理内存范围，分别为加载器参数、内核参数副本和 BootArgs 全局指针。宿主程序比较完整字节，再检查 ABI、窗口、指针和命令行。报告仅保留摘要与必要的测试字段。
4. [未实现引用清单](../guest/arm-init/unused.list)中的 155 个名字共用一个停止地址，不能计为补齐的内核依赖。执行到该地址时正常组必须失败。这只能检测控制流进入停止地址，不能排除所有未实现数据符号的读写。页表存储、异常向量及部分全局存储由观察程序提供。未验证设备签名、真机硬件或其他启动路径。

## 独立构建和全量构建

[独立 runtime 阶段](../reports/runtime-0.8.json)只编译 OSRuntime.cpo、kernel_mach_header.o 和 stack_protector.o。初次尝试的板级声明与 entry 不同，跟踪记录缺少段遍历，因此检查器拒绝了该镜像。现已统一 BCM2837.h 的 ARM64e 声明，并在链接前用 llvm-objdump 检查两处段遍历调用。没有修改 arm_init.c 或 OSRuntime.cpp。

[独立构建的运行记录](../reports/arm-init-runtime.json)可与[全量目录提供运行库的记录](../reports/arm-init.json)按场景比较。三个中间目标文件的哈希不同，最终两个 Mach-O 镜像分别逐字节相同。正常镜像 SHA-256 为 `aa5aa79a357f18e0b6367c9146c95504724cae80c5c1adc67c4d01de6cc65868`，保护测试镜像为 `2b95a4d07880e969daa3b68a435e842593bf17ade722b85e7a06dab0e06b43fa`。

[全量构建](../reports/build-kernel-0.8.json)从上一轮的 399 个 ARM64e 目标文件增至 456 个，已包含 necp_client.o。520 秒采样结束时命令退出码为 124，日志有警告，未记录编译错误。没有生成完整内核，也未到最终链接步骤。

[依赖扫描](../reports/providers-0.8.json)继续使用 0.6 的 52 文件严格链接作为固定基准。598 个缺失符号中，177 个找到了同名候选定义，上一轮为 153 个。arm_init.o 的 18 个直接缺失引用中有 5 个找到了候选。候选定义和实验停止地址均不计作完整链接成功。

## Linux 复现

依照[工具链文档](clang24.md#在-linux-复现)准备 EFI、定制 Clang、headers 和 libs。要求有 llvm-nm，QEMU 支持 TCG 的 CPU 日志过滤和管道式 QMP。构建器要求新输出目录，报告文件同样不会覆盖。

```bash
X=tools/xnu/bootstrap.py
python3 -B "$X" entry -j8 >out/xnu/entry.log 2>&1
python3 -B "$X" runtime -j3 >out/xnu/runtime.log 2>&1
python3 -B tools/xnu/arm_init.py --lib-stage runtime
python3 -B tools/xnu/arm_init.py --lib-stage runtime --trap-control
python3 -B lab.py --json out/arm-init.json arm-init --case all --seconds 150
```

已有 0.7 的完整构建目录，且其中包含 OSRuntime.cpo、kernel_mach_header.o 和 stack_protector.o 时，也可省略 runtime 构建，并去掉两次 `--lib-stage runtime`。使用自定义输出时，两份目录分别命名为 arm-init 和 arm-init-trap，向 `--bundle` 传入它们的共同父目录。两套实验都只挂载临时只读 FAT 目录。

以下命令独立采样完整内核的续编结果。退出码 124 表示达到采样时限，不能作为成功依据。不同主机的对象数会变化。

```bash
rc=0
timeout -k 20 520 python3 -B "$X" kernel -j8 >out/xnu/kernel08.log 2>&1 || rc=$?
python3 -B tools/xnu/evidence.py --kernel --log out/xnu/kernel08.log --exit-code "$rc" >out/kernel08.json
python3 -B tools/xnu/providers.py reports/entry-link.json >out/providers08.json
```

[回归测试](../reports/tests-0.8.txt)还依赖 0.5、0.6 和 0.7 的镜像。仅运行最后一行会跳过缺少环境变量的实时用例。

```bash
T970_TEST_ARM_INIT=out/xnu T970_TEST_NATIVE=out/xnu/osfmk-native \
T970_TEST_SMP=out/xnu/osfmk-smp T970_TEST_BSD=out/xnu/osfmk-smp \
T970_TEST_TABLET=out/xnu/osfmk-tablet T970_TEST_PEXPERT=1 \
T970_TEST_HANDOFF=1 T970_TEST_QEMU=1 python3 -B -m unittest discover -s tests -v
```
