# v0.17 · 启动 CPU 的缓存识别与调度器状态

在云端 Linux 上用 QEMU TCG 启动两份 ARM64e 实验镜像。XNU 构建目标为 `DEVELOPMENT_ARM64_BCM2837`，板级环境由实验代码提供。每份分别运行 Cortex-A710 和 Neoverse-N2，沿用 4＋3＋1 的虚拟拓扑和 19.2 MHz 时基。四次都从上次的 `do_cpuid` 入口继续，完成 `cpu_init`，经 `arm_init` 进入 `processor_bootstrap` 和 `processor_init`。当前只跟踪启动核，尚未验证其他核上线。

## 为什么两个对照组都能通过，但容量明显偏小

[四组实测](../reports/cpuid.json)的容量单位均为字节，顺序为 L1 数据、L1 指令、L2 统一缓存。对照组的通过条件是稳定复现旧读法。判断容量时看 `cache_matches_registers`。

| 场景 | MIDR | XNU 缓存容量 | 与寄存器一致 | 缓存颜色数 |
| --- | --- | --- | --- | ---: |
| cpuid-a710 | 0x412fd471 | 256 / 256 / 512 | 否 | 0 |
| ccidx-a710 | 0x412fd471 | 65536 / 65536 / 524288 | 是 | 16 |
| cpuid-n2 | 0x410fd493 | 256 / 256 / 512 | 否 | 0 |
| ccidx-n2 | 0x410fd493 | 65536 / 65536 / 524288 | 是 | 16 |

[采样代码](../guest/cpuid/boundary.inc)独立读取虚拟 CPU 寄存器，保存并恢复 CSSELR_EL1。[主机检查器](../cpuid_check.py)用 QMP 读回采样区及 XNU 的内存结果。每种 CPU 在两份镜像中的十个寄存器采样值逐项相同。两个模型的 ID_AA64MMFR2_EL1.CCIDX 都为 1。

- L1D、L1I 的 CCSIDR_EL1 均为 `0xff0000001a`，即 64 字节行长、4 路、256 组。L2 为 `0x3ff0000003a`，即 64 字节、8 路、1024 组。
- 原始 `machine_read_ccsidr` 只返回低 32 位。扩展格式把组数减一放在位 55 到 32，旧格式从位 27 到 13 取值。这三次旧读法都得到一组。4 KiB 页下，XNU 计算出的颜色数由 0 变为 16，符合 1024 组乘以 64 字节再除以 4096。
- [转换代码](../guest/cpuid/ccidx.inc)只在独立的 ccidx 构建目录里替换返回语句。格式 0 透传，格式 1 将路数减一和组数减一重新编码为原调用者可用的 10 位和 15 位，保留行长。遇到未知格式、字段越界或容量超过 32 位立即停止。该转换只适用于本次验证的容量字段。

寄存器格式参见 Arm 的 [CCSIDR_EL1](https://documentation-service.arm.com/static/6166bf63e4f35d248467c9c0#page=161) 和 [ID_AA64MMFR2_EL1](https://documentation-service.arm.com/static/665741bb876c8d213b78610b#page=422)。这些容量都来自虚拟 CPU，不能当作 SM-T970 实测参数。CPU 子类型 2 来自本次 ARM64e 构建，也不能用来判定平板支持该构建。

## 如何确认执行进度

1. 主机核对 `cpu_init` 与 `processor_bootstrap` 入口的 SP 相等、X30 相差 4 字节，再核对尾调用进入 `processor_init` 时的处理器地址、编号 0 和处理器集指针。CPU 数据结构中的 `cpu_running` 已经为 1。
2. [实验注册代码](../guest/cpuid/dispatch.inc)按目标 ABI 创建只填充一个回调的调度表，供处理器集初始化调用。[源码选择器](../tools/xnu/cpuid_source.py)保留了该非 AMP 路径的原始空回调。当前只观察到一个处理器集。表中没有完整的 Clutch 调度实现。
3. 检查时间片计时器的锁和处理器参数后，在首次进入 `running_timer_clear` 时截停。此时 `processor_online` 仍为 0，`processor_bootstrap` 尚未返回。未执行该清理函数，也未证明线程调度、中断或计时器到期有效。

[函数对比](../reports/cpuid-compare.json)覆盖五个目标文件中选定的 15 个函数，比较重定位前的指令字节和直接分支目标。对照组与完整构建中的相应函数全部一致，适配组仅 `_machine_read_ccsidr` 有差异。该检查不覆盖所有数据重定位或间接调用。分别重新链接 cpuid、ccidx 和上一版 timers 镜像，三份产物均与各自初次构建逐字节一致。

## 在 Linux 复现

先按 [v0.16](timers-0.16.md) 准备工具链、runtime 和 timers 阶段。函数对比和实测测试还需完整构建目录已有上述五个目标文件。两个新阶段互相独立。在仓库根目录执行以下命令。

```bash
set -e
for mode in cpuid ccidx; do
  python3 -B tools/xnu/bootstrap.py "$mode" -j4 >"out/xnu/$mode.log" 2>&1
  python3 -B tools/xnu/arm_init.py --"$mode" --lib-stage runtime
done
python3 -B lab.py --json out/cpuid.json cpuid --case all --seconds 180
python3 -B tools/xnu/cpuid_compare.py >out/cpuid-compare.json
T970_TEST_CPUID=out/xnu python3 -B -m unittest discover -s tests -p test_cpuid.py -v
```

[测试](../tests/test_cpuid.py)在主机编译字段转换逻辑，覆盖原格式、扩展格式、未知格式和溢出。实测后对内存及寄存器采样副本逐项引入错误，检查能否拒绝错误的 CPU 标识、缓存布局、处理器集、计时器及返回路径。[回归记录](../reports/tests-0.17.txt)来自云端本地运行。没有使用 GitHub Actions 或连接平板。

## 完整内核和下一步

[完整内核构建](../reports/build-kernel-0.17.json)续编 340 秒达到时限，退出码 124，ARM64e 目标文件从 1,055 增至 1,073。日志有警告，编译器错误计数为零。[固定入口扫描](../reports/providers-0.17.json)在 52 个入口对象缺少的 598 个符号中找到 589 个同名候选。这不代表链接成功。当前没有完整内核或可刷入的 macOS 镜像。

下一步接入 `kern/timer_call.c` 的原始 `running_timer_clear`。按 `kern/timer_call.h` 的枚举和当前 KPERF 配置核对每个运行计时器的截止值是否为 EndOfAllTime。然后跟踪 `kern/processor.c` 中的可用核心锁和处理器集锁，分别记录推荐掩码与离线状态。源码在同一段初始化中设置这两种标志，单凭推荐位无法判断处理器已经上线。
