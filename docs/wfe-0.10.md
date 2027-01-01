# 0.10 · XNU 事件流与 WFE 返回

## 在 QEMU 中能观察到什么

启动核从 [0.9 的平台初始化](platform-0.9.md)继续执行原始 XNU 的 `wfe_timeout_configure` 和 `wfe_timeout_init`。两个函数均已返回，实验读到了预期的事件位和控制寄存器。**尚未证明定时事件能把睡眠中的 CPU 唤醒。**

[四次独立运行](../reports/wfe.json)使用同一个 ARM64e Mach-O、同一份八核设备树和同一套 EFI。命令行通过 unixnu.toml 传入，进入内核后逐字节核对了 1152 字节启动参数。运行环境为 Linux、QEMU virt、TCG、八个 Cortex-A710 vCPU 和 8 GiB 虚拟内存。本轮只跟踪启动核。

| 用例 | wfe_events_sec | 每个事件的整数计数 | EVENTI | CNTKCTL_EL1 | 清除 EVNTEN 后 |
|---|---:|---:|---:|---|---|
| wfe-default | 缺省 1000000 | 19 | 4 | 0x4f | 0x4b |
| wfe-600k | 600000 | 32 | 4 | 0x4f | 0x4b |
| wfe-500k | 500000 | 38 | 5 | 0x5f | 0x5b |
| wfe-slow | 600 | 32000 | 14 | 0xef | 0xeb |

前两组得到同一位号。为区分默认值和参数没有生效的情况，[检查器](../wfe_check.py)还跟踪传给 `flsll` 的参数，分别为 19 和 32。计算从 19.2 MHz 时基整除请求频率开始，向上取二的幂，再按下降沿选择低一位。请求频率不能当作实际唤醒速率。

### 为什么需要关闭事件流的对照

最初的 QEMU CPU 计数器报告 62.5 MHz，合成设备树声明 19.2 MHz。正式实验把 CPU 参数设置为 `cortex-a710,cntfrq=19200000`，同时核对 `CNTFRQ_EL0` 和 XNU 读回的时基。[反例](../tests/test_wfe.py)保留设备树、将模拟计数器改为 62.5 MHz，要求检测出不匹配。

[观察程序](../guest/arm-init/observe.S)先读出 XNU 配置的寄存器，在两次连续 WFE 前后读取虚拟计数器。然后只清除 EVNTEN，再执行一组相同操作，最后恢复并核对寄存器。每组都返回了。记录中的 falling_edges 为两个读数之间该位的下降沿数量，关闭事件流时依然可以计算位变化。

慢速组选择第 14 位，下降沿每 32768 个计数出现一次。开启时计数从 645393331 增至 645393513，间隔 182，期间没有下降沿。关闭时为 172 个计数，也没有下降沿。这个样本说明 WFE 返回可以发生在下一次预期下降沿之前。测试没有观察到 CPU 的睡眠状态，不能排除待处理事件或模拟器调度行为。计数包含观测开销，复测对时长和跨越的下降沿数不设固定阈值。

## 代码来源与停止位置

- 原始 `machine_routines.o` 的 SHA-256 与 [0.6 入口目标清单](../reports/entry-link.json)一致，提供时钟事件配置、初始化、`arm64_eventi` 和页保护类型查询。构建时从固定摘要的 XNU `loose_ends.c` 单独编译 `flsll`。
- [构建器](../tools/xnu/arm_init.py)和[运行器](../arm_start.py)核对关键符号来源、控制流、返回地址和栈指针。通过 QMP 读取 `arm64_eventi`，并与寄存器值交叉检查。观察程序在 XNU 完成两次平台寄存器辅助调用及 /chosen 查询后，于 `check_for_failure_injection` 入口接管。没有执行该函数。
- [178 个未实现名称](../guest/wfe/unused.list)共享失败停止位置。执行跳转到此会使检查失败，未覆盖对这些名称的全部数据访问。实验镜像没有进入完整调度器，没有启动 macOS，也不判断真机的签名、分区或唤醒行为。

## Linux 复现

按 [0.9 的构建步骤](platform-0.9.md#linux-复现)准备工具链、EFI、entry 和 runtime。需要新的输出目录和报告路径。

```bash
python3 -B tools/xnu/arm_init.py --wfe --lib-stage runtime
python3 -B lab.py --json out/wfe.json wfe --case all --seconds 150
T970_TEST_WFE=out/xnu python3 -B -m unittest discover -s tests -p test_wfe.py -v
```

完整回归沿用 [0.8 的实时测试变量](arm-init-0.8.md#linux-复现)，再设 T970_TEST_PLATFORM、T970_TEST_WFE 和 T970_TEST_TARGET 为 out/xnu。云端使用独立临时目录，按模块运行并汇总[全部用例](../reports/tests-0.10.txt)。本次重建的 platform 和 wfe 二进制均与各自的基准镜像逐字节一致。

## 全量构建遇到的两个问题

1. [初次续编](../reports/build-kernel-0.10-before.json)在 722 个 ARM64e 目标文件处退出，三份源文件报告 10 个编译错误。当前构建同时使用嵌入式配置、较小的内核地址空间和 XNU_TARGET_OS_OSX。该组合缺少压缩器状态、三个交换空间常量和 MAP_32BIT。
2. [构建适配程序](../tools/xnu/macos_target.py)在单独的 xnu-kernel 目录应用 UniXNU 固定 macOS 配置的 macos-target-kernel.patch。该补丁同时处理系统调用 435 的配置分支。上游补丁新增的局部变量初始化可能被前面的两条 goto 跳过，因此将它移到函数开头，保留原来的条件。程序核对补丁和四份输出文件的哈希，已应用时保持时间戳。此改动只覆盖实验构建，不验证运行中的换页策略。
3. [中间一次重编](../reports/build-kernel-0.10-unifdef.json)生成了两份压缩器目标文件，但环境未加载 unifdef，系统调用表为空，sysproto.h 缩短至 44 行，出现 41 条编译错误。[构建入口](../tools/xnu/kernel.sh)现先检查工具路径，明确传给 Make。若缓存中存在零字节表，则更新临时源树中 syscalls.master 的时间戳，触发原有生成规则。

使用[构建依赖清单](xnu-0.4.md)准备 Linux 开发环境。以下步骤适用于已完成 entry 和 runtime 的同一构建目录。采样时间不作为编译成功条件，退出码 124 表示达到时限。

```bash
command -v unifdef
rc=0
timeout -k 15 160 python3 -B tools/xnu/bootstrap.py kernel -j8 >out/xnu/kernel10.log 2>&1 || rc=$?
python3 -B tools/xnu/evidence.py --kernel --log out/xnu/kernel10.log --exit-code "$rc" >out/kernel10.json
python3 -B tools/xnu/providers.py reports/entry-link.json >out/providers10.json
T970_TEST_TARGET=out/xnu python3 -B -m unittest discover -s tests -p test_macos_target.py -v
```

### 修复验证

[单独复编](../reports/target-replay-0.10.json)在系统调用头恢复到 3158 行后执行。读取本机同一次 XNU 编译生成的三份 Clang .o.json，保留原工作目录和编译选项，仅将 -o 改到单独的临时目录。kern_mman.c、vm_compressor.c 和 vm_compressor_backing_store.c 均生成 ARM64e 目标文件，编译器退出码均为 0，仍有警告。三份临时输出没有加入全量构建，也不额外计入对象数。

[最后一次全量续编](../reports/build-kernel-0.10.json)在 160 秒时停止，退出码 124，本次日志中没有编译器错误。系统调用头所用的 bsd/sys/bsd.syscalls.master 已重新生成。时限内尚未执行另一份 bsd/bsd.syscalls.master 的生成步骤，因此停机后单独运行了固定版本 makedefs/MakeInc.rule 第 553 至 559 行的 Make 规则。两份表均为 59141 字节，cmp 逐字节一致。报告的文件大小采集于这次补生成之后。后续续编仍需验证依赖这些表的所有目标文件。

全量构建目录现有 753 个 ARM64e 目标文件，上一轮为 565 个。[符号扫描](../reports/providers-0.10.json)以 0.6 的 52 个目标文件为固定基准。598 个缺失符号中，找到同名候选定义的从 287 个增加到 379 个。候选定义尚未通过完整链接。下一步将核对 CPU 拓扑的原生解析路径和进入线程初始化前的依赖。
