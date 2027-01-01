# v0.18 · 从处理器计时器到完整内核的 InitIOKit

本轮在云端 Linux 上直接运行 QEMU TCG。所有启动使用临时目录、只读虚拟磁盘和禁用网络的虚拟机。没有运行 GitHub Actions，没有连接平板。仓库只提交源码和结果摘要，内核、SDK、运行时随机种子和原始寄存器日志均留在提交之外。

## 两种实验分别验证了什么

- **可观察的精简镜像**沿用 v0.17 的 CCIDX 适配和调度表注册代码，能在指定位置停止，通过 QMP 读取内存。用于逐项核对启动核的四个运行计时器及持锁状态。
- **完整链接的 XNU 可执行文件**直接替换临时 ESP 中的 kernel.macho，复用实验加载器、合成设备树和占位 ramdisk。它不含精简镜像的实验停止函数、注册表和 CCIDX 适配。主机只观察执行路径，不能把精简镜像的缓存或持锁读数套到完整内核上。

[完整构建记录](../reports/build-kernel-0.18.json)中共 1,091 个 ARM64e 目标文件，构建退出码为 0。未剥离的独立内核有 22,298,184 字节，入口为 `0xfffffff007540488`，llvm-nm 未列出未定义符号。编译时使用 XNU_TARGET_OS_OSX 和 DEVELOPMENT_ARM64_BCM2837，Mach-O 的 LC_BUILD_VERSION 仍标为 iOS。该结果仅证明这个混合配置能链接并执行部分 XNU 启动路径，不能证明 macOS 或三星硬件兼容性。

## 链接阶段

首次链接在缺少 libBCM2837.os.DEVELOPMENT.a 时停止。按固定的 UniXNU arm64e 配置应用三个校验过 SHA-256 的补丁。板级支持库存在时保留原有加载行为。库缺失时，链接器报告以下四个未解决的符号。

| 符号 | 上游非 Apple 目标适配 |
| --- | --- |
| CleanPoC_DcacheRegion_Force_nopreempt_nohid | 复用非 Apple 缓存清理入口 |
| ml_enable_monitor | 仅在启用 XNU_MONITOR 的配置中引用 |
| ml_device_is_prod_fused | 采用上游非 Apple 构建的固定值，不读取三星硬件 |
| pmap_pending_preemption | 采用公开源码中的待抢占检查 |

[构建脚本](../tools/xnu/kernel.sh)为独立启动选择本地经典链接器生成的 `__TEXT,__thread_starts`。保留 `XNU_KERNEL_CHAINED_FIXUPS=1` 作为[对照](../reports/chained-0.18.json)。XNU 的 arm_init 对独立内核和内核集合走不同的重定位路径。直接启动带 LC_DYLD_CHAINED_FIXUPS 的集合输入会在 static_if_init 中读取异常地址。独立格式在同一加载器下越过了该位置。没有改写已生成的可执行文件。

[入口符号扫描](../reports/providers-0.18.json)仍只检查固定的 52 个入口对象。其余 1,039 个对象提供了 595 个同名候选。该扫描未计算静态库解析，不能用 598 与 595 的差值判断完整链接结果。

## 九次完整内核冷启动

使用 Cortex-A710、8 个虚拟 CPU、19.2 MHz 时基。加载器交给内核的物理窗口从 `0x49004000` 开始，大小 640 MiB。该窗口不代表平板的物理内存总量。各组使用相同的加载器。除 chained 外，所有记录的内核哈希一致。

| 记录 | 输入变化 | 观察到的首个异常或 panic |
| --- | --- | --- |
| [chained](../reports/linked-0.18/chained.json) | 直接启动集合输入 | static_if_init + 0x40，数据访问异常 |
| [base](../reports/linked-0.18/base.json) | 独立格式，原设备树 | 处理器初始化后缺少 /chosen/dram-base |
| [dram](../reports/linked-0.18/dram.json) | 补入窗口基址和大小 | 进入 arm_vm_init，缺少 random-seed |
| [seed](../reports/linked-0.18/seed.json) | 每次生成 256 字节新随机种子 | pmap_bootstrap + 0x624，查找 /defaults 未成功 |
| [defaults](../reports/linked-0.18/defaults.json) | 增加空 /defaults，保留内核默认 ASID 数 | 进入 kernel_bootstrap_thread 后超时 |
| [progress](../reports/linked-0.18/progress.json) | 机器超时倍率设为 100，保留进度条 | PE_init_iokit + 0x244 的进度条坐标断言 |
| [headless](../reports/linked-0.18/headless.json) | 默认超时，使用 -noprogress | 进入 InitIOKit 后发生数据访问异常 |
| [scaled](../reports/linked-0.18/scaled.json) | -noprogress 和超时倍率 100 | crypto_random_kmem_ctx_size + 0xc |
| [repeat](../reports/linked-0.18/repeat.json) | 同一配置，用新种子重新启动 | 同一指令、ESR 和故障地址 |

虚拟机没有显示缓冲区。PE_init_iokit 的进度条布局依赖非零显示尺寸，故使用内核提供的无进度条参数。TCG 运行时间受宿主负载影响，默认超时的早期试跑也遇到过超时。不能据一次超时判定具体函数存在死锁。

[完整内核观察器](../linked_boot.py)检查加载器报告、入口 PC、物理到虚拟地址转换、页表基址、栈和参数。第一个异常向量或 panic 之后的诊断代码不计入启动进度。每次从入口开始最多观察 8 秒。没有命中结束点时只报告观察时限。命令执行成功表示采集到记录，报告中的 `boot_complete_verified` 一直为 false。

## 当前断点

两次 scaled 实验均进入 kernel_bootstrap、vm_mem_bootstrap、sched_init、kernel_bootstrap_thread、PE_init_iokit 和 InitIOKit。观察到 8 次 processor_init 调用，不能由此推断 8 个核已同时执行或上线。两次均未观察到 StartIOKitMatching 和 bsd_init。

首个异常的 ELR 是 `0xfffffff007a9b0d0`，ESR 是 `0x96000005`，FAR 是 `0x150`。本次内核中该指令为 `ldr x0, [x8, #0x150]`。前一条指令加载 g_crypto_funcs。结合 libkern/crypto/corecrypto_rand.c 的调用和两次记录均未命中 register_crypto_functions，当前判断是调用时函数表尚未注册。还需区分提供组件未被链接、未加载和初始化顺序三个原因。下一步核对 UniXNU 原有的服务注册流程和 osfmk/vm/vm_map_store.c 的调用顺序。没有提供替代随机数实现，也未改动内核的检查逻辑。

## 精简镜像的运行计时器和锁

[两组读数](../reports/running.json)分别来自 Cortex-A710 和 Neoverse-N2。两组都执行四次 timer_call_setup 和 running_timer_clear，参数索引从 0 到 3，覆盖 quantum、preempt、kperf、perfcontrol。主机读回的四个 deadline 均为 EndOfAllTime。未测试真实到期回调。首次进入 sched_processor_change_mode_locked 时观察到以下状态。

- 可用核心自旋锁持有者是启动线程，处理器集票据锁的持有者是该线程的紧凑 ID。抢占计数为 2，DAIF 为 0x3c0，进入时中断已经屏蔽。
- 处理器集的 CPU、推荐、离线掩码均为 1。CPU 0 正在运行，但 processor_online 仍为 0。此时还没有执行模式变更和解锁。锁竞争和未接入的回调都会触发实验停止。
- [函数比较](../reports/running-compare.json)覆盖 13 个函数，11 个函数的重定位前指令和直接分支目标与完整构建一致。中断调试和抢占测量函数由于精简镜像不含完整统计路径而有差异。测试覆盖本次无竞争、未开启测量的执行路径。

## 在 Linux 复现

先按 [v0.17](cpuid-0.17.md) 准备工具链和各阶段对象，完成完整内核的前置构建。使用新的输出目录，避免覆盖上次记录。运行时需要 llvm-nm、llvm-objdump、QEMU TCG 和 AArch64 EFI。

```bash
set -e
python3 -B tools/xnu/bootstrap.py running -j4 >out/xnu/running.log 2>&1
python3 -B tools/xnu/arm_init.py --running --lib-stage runtime
python3 -B lab.py --json out/running.json running --case all --seconds 200
XNU_KERNEL_CHAINED_FIXUPS=1 python3 -B tools/xnu/bootstrap.py kernel -j4 >out/xnu/chained.log 2>&1
python3 -B linked_boot.py --case chained --json out/chained.json
XNU_KERNEL_CHAINED_FIXUPS=0 python3 -B tools/xnu/bootstrap.py kernel -j4 >out/xnu/standalone.log 2>&1
python3 -B tools/xnu/running_compare.py >out/running-compare.json
for c in base dram seed defaults progress headless scaled; do
  python3 -B linked_boot.py --case "$c" --json "out/$c.json"
done
python3 -B linked_boot.py --case scaled --json out/repeat.json
T970_TEST_RUNNING=out/xnu python3 -B -m unittest discover -s tests -p test_running.py -v
```

[回归记录](../reports/tests-0.18.txt)包含 22 个模块共 124 项。首次调用旧版 native 测试时选到了过时的构建目录。换回与 reports/native.json 的镜像哈希相同的目录后，该模块全部通过。T970_TEST_LINKED 用于精确复核本次云端构建的哈希和函数比较结果。其他主机重新构建后可能出现不同的链接地址和哈希，应以新生成的启动记录为准。
