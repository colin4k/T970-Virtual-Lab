# 0.9 · 让 XNU 从设备树读取时钟参数

## 实验结论

在云端 Linux 的 QEMU 10.0.13 中，UniXNU 和 DarwinBoot 已将控制权交给 XNU 启动核。[上一版](arm-init-0.8.md)在第一次调用 `PE_init_platform(FALSE, args)` 时停下。这次由原始 `pe_init.o` 执行该函数，完成设备树初始化、机型识别和启动参数解析后，返回 `arm_init`。随后执行了当前配置下仅含返回指令的 `configure_timer_apple_regs`。在即将执行 `wfe_timeout_configure` 时，[观察程序](../guest/arm-init/observe.S)接管。

[三次运行](../reports/platform.json)使用同一份 Mach-O、同一套 EFI 和相同的启动命令行，仅替换 Apple Device Tree（ADT）。虚拟机使用 QEMU virt、TCG、8 个 Cortex-A710 vCPU 和 8 GiB 内存。这里仅跟踪启动核。

| 用例 | ADT 字节数 | XNU 读到的 CPU 频率 | 总线频率 | 时基频率 | 目标名称 |
|---|---:|---:|---:|---:|---|
| pe-base | 2384 | 0 | 0 | 0 | 空 |
| pe-clock | 2720 | 1.2 GHz | 200 MHz | 19.2 MHz | T970LAB |
| pe-alt | 2720 | 1.6 GHz | 200 MHz | 19.2 MHz | T970LAB |

频率是人为设定的测试输入。表中的数值来自 XNU 在内存中保存的字段，不能用来推断真机主频、QEMU 实际运行速度或定时器精度。

### 为什么基线为零

在本次使用的 XNU 中，`pexpert/arm/pe_identify_machine.c` 会先检查 SoC 基址。基线树缺少 `arm-io`，基址为零时函数在填写默认时钟之前就返回，跟踪中也没有访问 CPU 的迭代器。所以仅看函数是否返回，会漏掉平台参数为空的情况。

[构造程序](../tools/xnu/pe_fixture.py)从已有的八核树生成两个对照输入。根节点增加 `target-type`，`arm-io/ranges` 使用模拟基址 `0x09000000` 和长度 4096，标为 running 的 CPU0 增加三个频率属性。这里仅检查解析得到的地址，未验证该处的外设行为。两个扩展输入之间只变更了 CPU0 的 `clock-frequency` 值，[测试](../tests/test_platform.py)逐字节核对这项差异。

## 如何判断执行成功

1. [构建程序](../tools/xnu/arm_init.py)检查 ARM64e ABI 和符号定义来源。平台初始化、机型识别和设备树解析来自 [0.6 入口构建](../reports/entry-link.json)的 `pe_init.o`、`pe_identify_machine.o` 和 `device_tree.o`。回归测试核对了三份目标文件的 SHA-256。
2. [启动检查](../arm_start.py)保留了 0.8 对页表、段遍历和 1152 字节启动参数副本的检查。[平台检查](../platform_check.py)另外检查执行顺序和调用参数。三个连续调用入口的栈指针一致，链接寄存器依次为 `0xfffffff007010ed8`、`0xfffffff007010edc` 和 `0xfffffff007010ee0`。末次记录是进入观察程序时的返回地址，不能据此认定 WFE 配置已运行。
3. 通过 QMP 读回 `PE_state` 的前 176 字节、时钟结构的前 200 字节、SoC 基址和目标名称各 8 字节。检查初始化标志、像素格式、设备树指针及长度、启动参数指针、频率及其上下限。偏移量绑定本次 XNU 版本和开发配置，换版本需重新核对。
4. 反例在临时副本中将 pe-clock 的输入替换成 pe-alt，并同步该副本的输入清单。检查器必须在读取虚拟机内存后报告实际 1600000000 Hz 与预期 1200000000 Hz 不符。清单校验失败、意外退出或超时均不能让该测试通过。

### 实验边界

实验采用 DEVELOPMENT_ARM64_BCM2837 构建配置。[辅助代码](../guest/platform/strings.c)提供三个字符串和内存函数。页保护类型查询从固定版本的 machine_routines.c 单独提取编译，构建时核对文件摘要和原始 machine_routines.o 的该函数指令。其余 [161 个未实现名称](../guest/platform/unused.list)共用停止地址，执行跳转到此会导致失败。这种做法无法检测所有数据读取，不能计为实现了对应内核服务。

未完成整个 `arm_init`，未启动完整 XNU 或 macOS。没有模拟 SM8250 的所有外设、三星引导链或签名检查，无法预测 DTBO 是否会被真机接受。基线的零时基仅用于当前停止点。继续测试 WFE 之前，需要先保证时基有效，单独验证事件位和计数器行为。

## 下一步验证 WFE 事件

下表是根据 `osfmk/arm64/machine_routines.c` 的 `wfe_timeout_configure` 算出的预期值，尚未在本轮执行。原始目标文件在此处调用 `PE_parse_boot_argn` 和 `flsll`，将结果写入 `arm64_eventi`。时基选用本轮已经读回的 19.2 MHz。先整除得到每个事件的计数，再向上取二的幂，并为下降沿调整位号。

| 启动参数 | 每个事件的整数计数 | 预期 EVENTI |
|---|---:|---:|
| 缺省，每秒 100 万次 | 19 | 4 |
| wfe_events_sec=600000 | 32 | 4 |
| wfe_events_sec=500000 | 38 | 5 |

下一次实验需要把计算位号和启用事件分开观测。先核对 `arm64_eventi`，再读回 `wfe_timeout_init` 设置的 `CNTKCTL_EL1`。即使两者相符，仍需单独验证 WFE 唤醒和计时。零时基组不应继续到该阶段。

## Linux 复现

按[工具链文档](clang24.md#在-linux-复现)准备 EFI、定制 Clang、headers 和 libs。需要 llvm-nm、llvm-objdump，以及支持 CPU 日志过滤和 QMP 管道的 QEMU。已有 0.8 的 entry 和 runtime 时，可直接从构建 platform 开始。使用新的输出目录和报告路径。

```bash
X=tools/xnu/bootstrap.py
python3 -B "$X" entry -j8 >out/xnu/entry.log 2>&1
python3 -B "$X" runtime -j3 >out/xnu/runtime.log 2>&1
python3 -B tools/xnu/arm_init.py --platform --lib-stage runtime
python3 -B lab.py --json out/platform.json platform --case all --seconds 150
T970_TEST_PLATFORM=out/xnu python3 -B -m unittest discover -s tests -p test_platform.py -v
```

自定义目录时用 `--bundle` 指向 platform 的父目录。完整回归沿用 [0.8 的环境变量](arm-init-0.8.md#linux-复现)，再设置 `T970_TEST_PLATFORM=out/xnu`。本次也重新构建了旧版普通镜像和新版平台镜像，分别与各自的首次构建逐字节比较。

## 完整内核的独立构建进度

[420 秒续编](../reports/build-kernel-0.9.json)将 ARM64e 目标文件从 456 个增加到 565 个。命令到时退出，退出码为 124。编译器错误计数为零，尚未生成完整内核。[符号扫描](../reports/providers-0.9.json)仍以 0.6 的 52 个入口目标文件为固定基准。598 个缺失符号中有 287 个找到了同名候选定义，上一轮为 177 个。arm_init.o 的 18 个直接缺失引用中有 7 个找到了候选。该统计没有执行最终链接。

```bash
rc=0
timeout -k 20 420 python3 -B tools/xnu/bootstrap.py kernel -j8 >out/xnu/kernel09.log 2>&1 || rc=$?
python3 -B tools/xnu/evidence.py --kernel --log out/xnu/kernel09.log --exit-code "$rc" >out/kernel09.json
python3 -B tools/xnu/providers.py reports/entry-link.json >out/providers09.json
```
