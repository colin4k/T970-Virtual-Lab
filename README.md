# T970 Virtual Lab

在电脑上预检三星 Galaxy Tab S7+ Wi-Fi（SM-T970）的固件和 UniXNU 启动目录。工具不访问 USB，不生成刷写命令。

[AI Agent 交接手册 · 2027-01-01](docs/T970_Virtual_Lab_Agent_Handoff_2027-01-01.md) 包含版本索引、构建步骤、当前故障证据和下一轮验收清单。

## v0.29 · 启动观察与可信输入管理（P1 · 设计 r6 / 规格 r5 · 实现 r7 返工）

实现 r5 在规格 r5 / Plan r6 下补齐三臂观察中性对照（A/B/C，固定 6 次启动；B 与 C 的探针点须零命中，命中即 `probe-point-hit` 退出 4 且禁止冻结与会话；C 臂其余 p1-call 新增点命中次数照实列出）、三份摘要逐臂绑定与 `--observation-check`（`observation-unverified` 退出 3）、`private-id-missing` 与 B-3b 并发、旧入口与新入口共用的固定缓存锚点。实现 r6 按上轮评审修复：冻结入口强制校验对照记录与全部固定输入、从启动边界实际 watch 映射还原臂摘要、对照记录按 BR-13 全量重验结构/顺序/计数/停止/投影/两份历史引用、公开状态补 C 臂其余新增点逐次计数，并分列自检注入与正式扫描结果。实现 r7 按代码评审意见修复 F3a、F3b：两次 C 臂启动在对照记录中保留各自历史口径投影（`r4_projection` 与自身摘要），共用复核重算其摘要、与公共投影逐帧核对并分别与两份实现 r4 历史引用比较、重算匹配结论；逐次命中计数按所属臂清单逐点核对名称、相对位置与计数一一对应且无重复，再核对探针汇总（仅保留探针计数、同点重复覆盖、错名与同步改写两份历史引用均按 `observation-unverified`/退出 3 拒绝，冻结与 run 均零启动、不写矩阵）。LABVM 私有重跑（冻结实验提交 `b3d43190…`）：step-0 沿用同一启动的复核回执，`preflight` 准入，三组构建各 3 个候选（同一摘要）与五类观察集合（每组 108 点），**观察中性对照 `neutral`**（退出 0，两次 C 历史口径投影与两份 r4 引用一致），旧入口冒烟 2 + 1 次真实启动，标定 3/3 after-entry timeout（1000 ms），矩阵冻结，两个独立会话各 10 次冷启动并完成全部十行、四类覆盖齐全，`repeat` 为 `repeatable`（退出 0）；实现 r4 的两会话因观察清单不完整作废，实现 r5、r6 的两会话为前序实验提交记录只读保留。P1 尚待独立测试与评审，**P1 未完成**。

[研究与复核](docs/startup-0.29.md) · [状态](reports/startup-0.29/status.json) · [测试记录](reports/tests-0.29.txt)

## v0.28 · TrustCache 可变运行时 ABI 诊断与隔离布局对照（私有实验完成）

在隔离的 Debian 13 实验虚拟机中完成主机/虚拟机准备、冻结 B0、普通/观测冷启动、来源审计、三候选构建/配平/观测与布局对照。来源判定 `supported`：AMFI 在静态信任缓存查询时以 `mutableRT`（8 字节声明）与 `mutableRT+8` 两次读取，第二次越界读到相邻的 `_trust_cache_rt_lock` 初值，随后以该值加 9 触发数据中止并 panic。启动前配平 C1–C6 全部通过；`rebuild` 已加载段与 B0 逐字节一致并复现相同故障；`shift` 第二读仍命中锁并复现旧故障；`reserve` 第二读落入零值预留区（对象内），越过旧故障点后静态加载返回、目标模块返回 0，随后在另一相对偏移发生不同异常。布局判定 `isolated-layout-effect`。按 Q3 决定，v0.28 里程碑已完成。

[研究与复现](docs/trustcache-0.28.md) · [状态](reports/trustcache-0.28/status.json) · [来源判定](reports/trustcache-0.28/origin.json) · [布局对照](reports/trustcache-0.28/layout.json) · [测试结果](reports/tests-0.28.txt)

## v0.27 · Image4 和 AMFI 注册已返回

云端 QEMU 加载六个 25F71 扩展，启动回调均返回 0。提供完整实验设备树并启用 UniXNU 的早期 AMFI 注册后，XNU 进入静态信任缓存加载，随后在 AMFI 查询链表时发生数据访问异常。尚未启动 macOS 用户空间。

[研究与复现](docs/image4-0.27.md) · [七次对照](reports/image4-0.27/controls.json) · [两次早期注册](reports/image4-0.27/early.json) · [测试结果](reports/tests-0.27.txt)

## v0.26 · IOKit 目录可见性与扩展启动状态

云端 QEMU 的 12 次冷启动中，有 4 次在扩展连续三次启动失败后仍查到它的驱动描述。重试成功且允许单独发布时，三次提交只触发了一次新驱动通知。实验使用无实际设备的合成描述，尚未验证设备匹配。所有启动仍停在 Image4 接口缺失处。

[研究与复现](docs/catalogue-0.26.md) · [96 次查询汇总](reports/catalogue-0.26/summary.json) · [目录观察代码](tools/xnu/catalogue.inc) · [回归测试](reports/tests-0.26.txt)

## v0.25 · XNU 在扩展启动失败后保留哪些状态

云端 QEMU 的八次冷启动共发出 40 次加载请求。StartProbe 启动失败后仍处于已加载状态，重试能读到前一次留下的计数。它一旦启动成功，重复请求就不再执行启动回调。TickSource 每次冷启动只启动一次。八次启动最终均停在信任缓存初始化，仍缺少 Image4 接口。

[研究与复现](docs/lifecycle-0.25.md) · [八次冷启动对照](reports/lifecycle-0.25/summary.json) · [内核状态观察代码](tools/xnu/lifecycle.inc) · [回归测试](reports/tests-0.25.txt)

## v0.24 · XNU 按依赖顺序启动两个实验扩展

云端 QEMU 的六次冷启动验证了正常调用、依赖版本不兼容和提供方启动失败。正常组中，XNU 先启动 TickSource，再启动 StartProbe。StartProbe 跨扩展传入 970，取得 993。两个失败组都没有执行调用方的启动函数。所有启动仍因缺少 Image4 接口停在信任缓存初始化。

[研究与复现](docs/duo-0.24.md) · [六次冷启动对照](reports/duo-0.24/summary.json) · [提供方源码](tools/xnu/tick_source.c) · [回归测试](reports/tests-0.24.txt)

## v0.23 · XNU 成功启动自编译 ARM64e 实验扩展

云端 QEMU 中，实验内核显式请求加载 StartProbe。提供 Mach KPI 资源记录时，两次冷启动都执行了扩展回调，成功读取内核时钟并返回 0。省略这条记录时，两次都在解析依赖时返回 `0xdc00800e`，回调未执行。四次启动最终都因缺少 Image4 接口停在信任缓存初始化。

[研究与复现](docs/module-0.23.md) · [四次冷启动对照](reports/module-0.23/summary.json) · [启动回调源码](tools/xnu/start_probe.c) · [回归测试](reports/tests-0.23.txt)

## v0.22 · XNU 以单内核集合启动，登记无代码扩展

云端 QEMU 的四次集合冷启动都越过了 `_static_if_init`，进入 InitIOKit 并读取预链接字典。加入一条实验记录后，两次初始化都返回成功。尚未加载可执行扩展，仍因缺少 Image4 接口停在信任缓存初始化。

[研究与复现](docs/fileset-0.22.md) · [对照结果](reports/fileset-0.22/summary.json) · [扩展记录跟踪](reports/fileset-0.22/probe.json) · [回归测试](reports/tests-0.22.txt)

## v0.21 · 找到与本地 XNU 版本一致的三份内核集合

macOS 26.5 的三份样本中，AppleImage4、AMFI 及其依赖引用的 743 个内核目标均能按名称匹配。两种布局参数下，10 个非空内核段的位置和范围保持一致。独立启动 chained 内核仍停在 `_static_if_init+0x40`，异常地址与尚未应用重定位的磁盘值吻合。尚未生成组合内核或启动 macOS。

[研究与复现](docs/pairing-0.21.md) · [三组对比](reports/pairing-0.21/summary.json) · [QEMU 故障分析](reports/pairing-0.21/stop.json) · [回归测试](reports/tests-0.21.txt)

## v0.20 · 定位 Image4 加载中断，核对 macOS 组件接口

两次 QEMU 冷启动都进入安全扩展枚举，未启动 Kext，停在 Image4 接口缺失。另从 Apple 的 26C5035r 恢复包提取内核集合，核对了 14 项组件及依赖。750 个内核引用目标中有 10 个无法按名称匹配，AMFI 权限接口的字段布局也与本地 XNU 冲突。当前版本仅做离线核对，未加载这些 Apple 扩展。

[实验与复核步骤](docs/extensions-0.20.md) · [接口和依赖报告](reports/extensions-0.20/audit.json) · [双次冷启动对照](reports/extensions-0.20/summary.json) · [回归测试](reports/tests-0.20.txt)

## v0.19 · XNU 完成 CoreCrypto 注册，进入信任缓存初始化

两次云端 QEMU 冷启动都观察到 19 项内核自检入口，自检、注册和模块启动均返回 0。虚拟内存初始化已能调用注册的组件，原来的 0x150 异常消失。两次都在 trust_cache_runtime_init 报告 Image4 接口不可用，尚未进入 IOKit 驱动匹配或 BSD 初始化。仓库只提供验证工具和记录，没有可刷入平板的系统。

[实验与复现](docs/provider-0.19.md) · [构建摘要](reports/provider-0.19/build.json) · [对照](reports/provider-0.19/control.json) · [首次长测](reports/provider-0.19/first.json) · [重复长测](reports/provider-0.19/repeat.json) · [回归测试](reports/tests-0.19.txt)

## v0.18 · 完整 ARM64e XNU 内核已链接，在 QEMU 中进入 InitIOKit

云端直接构建了 1,091 个 ARM64e 目标文件。独立内核在两次无显示器冷启动中都经过内存映射初始化、内核引导线程和 InitIOKit。随后在 `crypto_random_kmem_ctx_size+0xc` 读取地址 `0x150` 时异常。尚未进入 IOKit 驱动匹配或 BSD 初始化。当前没有 macOS 用户空间或可供真机刷写的系统。

[实验与 Linux 复现](docs/linked-0.18.md) · [完整内核构建](reports/build-kernel-0.18.json) · [首次记录](reports/linked-0.18/scaled.json) · [重复记录](reports/linked-0.18/repeat.json) · [计时器和锁](reports/running.json) · [回归测试](reports/tests-0.18.txt)

## v0.17 · XNU 完成 cpu_init，进入 processor_init

QEMU 的 Cortex-A710 和 Neoverse-N2 均复现了缓存容量误读。实验镜像适配 CCIDX 后，XNU 读出的一级数据、一级指令和二级缓存分别为 64 KiB、64 KiB 和 512 KiB，与虚拟寄存器一致。四次冷启动均停在首次调用 running_timer_clear 的入口。启动 CPU 已标记为运行中，调度器尚未将它设为在线。完整内核还未链接，未启动 macOS。

[实验与 Linux 复现](docs/cpuid-0.17.md) · [四组读数](reports/cpuid.json) · [15 个函数对比](reports/cpuid-compare.json) · [内核续编](reports/build-kernel-0.17.json) · [回归测试](reports/tests-0.17.txt)

## v0.16 · XNU 完成计时器初始化，进入 cpu_init

云端 QEMU 的三次冷启动均完成长期计时器和启动 CPU 的本地队列初始化。指定 37 毫秒后，读回阈值 710,400 个计数，余量 71,040 个计数。当前停在 do_cpuid 入口，尚未测试中断和回调。完整内核未链接，尚未启动 macOS。

[实验与 Linux 复现](docs/timers-0.16.md) · [三组实测](reports/timers.json) · [函数对比](reports/timer-compare.json) · [完整内核续编](reports/build-kernel-0.16.json) · [回归测试](reports/tests-0.16.txt)

## v0.15 · XNU 完成锁初始化并返回 arm_init

云端 QEMU 三次冷启动都执行了 16 条锁初始化记录。主机读回七个锁组和六把互斥锁，确认 kernel_startup_bootstrap 返回到了 arm_init。当前停在 timer_call_init 入口，仍依赖实验注册代码。完整内核尚未链接，尚未启动 macOS。

[实验与 Linux 复现](docs/locks-0.15.md) · [三组读数](reports/locks.json) · [16 个函数对比](reports/lock-compare.json) · [内核续编](reports/build-kernel-0.15.json) · [回归测试](reports/tests-0.15.txt)

## v0.14 · XNU 超时换算和锁参数覆盖

四次 QEMU 冷启动均完成 18 条启动参数记录和 6 条超时记录，停在 LOCKS 阶段的第一条记录。实测显示，设备树和命令行配置的票据锁超时还会被后续的锁参数计算改写。两个超时函数的编译指令和直接分支目标与完整构建目录中的对象一致。完整内核仍未链接，尚未启动 macOS。

[实验与 Linux 复现](docs/timeouts-0.14.md) · [四组读数](reports/timeouts.json) · [函数对比](reports/timeout-compare.json) · [内核续编](reports/build-kernel-0.14.json) · [回归测试](reports/tests-0.14.txt)

## v0.13 · XNU 启动表排序与参数覆盖

在实验注册代码配合下，XNU 进入 kernel_startup_bootstrap，对 51 条记录排序并完成 17 条 TUNABLES 记录。在同一镜像的四次 QEMU 冷启动中，启动参数按预期覆盖了设备树中的值。当前停在第一条超时初始化记录，尚未从 kernel_startup_bootstrap 返回。没有启动完整 XNU 或 macOS。

[实验与 Linux 复现](docs/startup-0.13.md) · [初次异常](reports/startup-control.json) · [四组实测](reports/startup.json) · [内核续编](reports/build-kernel-0.13.json) · [回归测试](reports/tests-0.13.txt)

## v0.12 · XNU 早期时钟初始化已返回

同一个 ARM64e 实验镜像在 QEMU 的 19.2、24、62.5 MHz 三组时基下完成了 24 组双向换算。下一步需要接入启动表中的 8 个回调函数。当前尚未启动调度器、完整 XNU 或 macOS，不能据此判断刷机包能否在真机上启动。

[实验与 Linux 复现](docs/clock-0.12.md) · [时钟实测](reports/clock.json) · [启动表清单](reports/startup-inventory.json) · [内核续编](reports/build-kernel-0.12.json) · [回归测试](reports/tests-0.12.txt)

## v0.11 · 启动核完成拓扑解析并设置初始线程

原始双簇解析将 CPU7 与 CPU4–6 合并。三簇适配版在同一份设备树上得到 4＋3＋1，指定 cpus=7 时得到 4＋3。三组均从 XNU 的 thread_bootstrap 返回，TPIDR_EL1 与初始线程地址一致。实验止于 rtclock_early_init 入口，尚未启动调度器或 macOS。

[实验与 Linux 复现](docs/bootcpu-0.11.md) · [三组运行记录](reports/bootcpu.json) · [内核续编](reports/build-kernel-0.11.json) · [符号扫描](reports/providers-0.11.json) · [回归测试](reports/tests-0.11.txt)

## v0.10 · 验证 XNU 事件流和 WFE 返回

启动核执行了原始 XNU 的 WFE 配置和初始化函数，四组参数的事件位和寄存器值均符合预期。慢速组在下一次预期触发前就返回，关闭事件流后也能返回，尚不能证明定时事件唤醒了 CPU。完整 XNU 和 macOS 仍未启动。

[实验与 Linux 复现](docs/wfe-0.10.md) · [四组运行记录](reports/wfe.json) · [内核续编](reports/build-kernel-0.10.json) · [符号扫描](reports/providers-0.10.json) · [回归测试](reports/tests-0.10.txt)

## v0.9 · XNU 读到设备树中的时钟参数

云端 QEMU 执行了 XNU 原生 `PE_init_platform` 并返回。只改设备树中的 CPU 频率，XNU 读回值从 1.2 GHz 变为 1.6 GHz，总线和时基保持不变。频率为合成测试值。实验停在配置 WFE 之前，完整内核和 macOS 仍未启动。

[实验与 Linux 复现](docs/platform-0.9.md) · [三组运行记录](reports/platform.json) · [内核续编](reports/build-kernel-0.9.json) · [候选符号](reports/providers-0.9.json) · [回归测试](reports/tests-0.9.txt)

## v0.8 · 进入 XNU 原生 C 启动函数

QEMU 启动核进入原始 arm_init.o，复制了 1152 字节的启动参数，并从 cpu_data_init 返回。通过 QEMU 监视器读回的两份数据逐字节相同。实验在调用 PE_init_platform 时由观察程序接管。完整 XNU、macOS 和真机兼容性仍未验证。

[实验与 Linux 复现](docs/arm-init-0.8.md) · [C 入口记录](reports/arm-init.json) · [独立运行库复测](reports/arm-init-runtime.json) · [完整构建进度](reports/build-kernel-0.8.json) · [回归测试](reports/tests-0.8.txt)

## v0.7 · 从 XNU 冷启动汇编进入高位虚拟地址

云端 QEMU 已执行 XNU 的 `__start` 和页表切换代码。启动参数、代码、设备树和栈的四项地址转换全部通过，参数解析测试也在新地址空间中返回。实验程序在 `arm_init` 处接管，尚未执行完整 XNU 的 C 初始化或启动 macOS。

[实验与复现](docs/native-0.7.md) · [两组运行记录](reports/native.json) · [完整构建进度](reports/build-kernel-0.7.json) · [符号来源](reports/providers-0.7.json) · [回归验证](reports/tests-0.7.txt)

## v0.6 · 八个虚拟 CPU 均已执行代码

云端 QEMU 启动了七个从核。八个核分别报告了自身编号和所在簇，分组为 4＋3＋1。保留八核设备树、仅提供七个 vCPU 时，测试明确定位到 CPU7 启动失败。另行编译的 52 个 XNU 入口相关目标文件已通过部分链接，严格链接仍缺少 598 个符号。完整 XNU 和 macOS 尚未启动，无法据此判断真机刷写结果。

[实验与复现](docs/smp-0.6.md) · [八核运行](reports/smp.json) · [七核反例](reports/smp-negative.json) · [链接检查](reports/entry-link.json) · [内核续编](reports/build-kernel-resume.json) · [回归测试](reports/tests-0.6.txt)

## v0.5 · 在 QEMU 验证 SM-T970 的八核分组

启动核在 8 vCPU、8 GiB 的 QEMU virt 环境中执行 XNU 拓扑解析代码，读出了 4＋3＋1 三个簇。将 CPU7 错分到第二簇后，程序识别到簇数异常并拒绝继续。另有独立的引导内存统计对照测试。仅验证了设备树和启动核执行路径，未启动其他核心、完整 XNU 或 macOS，无法预测三星真机验签结果。

[实验和 Linux 复现步骤](docs/osfmk-0.5.md) · [八核结果](reports/osfmk-tablet.json) · [CPU7 错分反例](reports/cluster-negative.json) · [多组件编译记录](reports/build-combined.json) · [回归测试](reports/tests-0.5.txt)

## 以往实验

**v0.4 已在 QEMU 联合运行 XNU Makefile 编出的 4 个 ARM64e 目标文件。** 定制 Clang 24 编译的 BSD 和 pexpert 组件都读出了启动参数，两个场景结果符合预期。ld64 的 ARM64e ABI 警告从 6 条降至 0 条。完整 XNU 内核尚未链接，未启动 macOS，不能判断真机能否接受刷机包。

[Clang 24 实验与复现](docs/clang24.md) · [内核编译](reports/xnu-clang24.json) · [四个目标文件的 QEMU 记录](reports/kernel-objects.json) · [42 项回归测试](reports/tests-clang24.txt)

以下保留标准 Clang 19 的对照实验。

[0.4 Linux 构建与复现](docs/xnu-0.4.md) · [编译记录](reports/xnu-baseline.json) · [QEMU 启动结果](reports/bsd.json) · [测试记录](reports/tests-0.4.txt)

**v0.3 已在 QEMU 中运行 XNU 的启动参数和设备树解析代码。** 两个虚拟 CPU 型号均通过，错误参数也按预期被拒绝。运行的是独立 arm64 测试程序。完整 XNU 内核、macOS 和 SM8250 真机兼容性仍待验证。

[0.3 实验与复现指南](docs/pexpert-0.3.md) · [三次启动记录](reports/pexpert.json) · [回归结果](reports/tests-0.3.txt)

在 Linux 上准备好下文的构建依赖后运行以下命令。脚本会复用或自动生成 DarwinBoot 基础环境。

```bash
bash tools/build-pexpert.sh
python3 -B lab.py pexpert --case all
```

[0.2 实验与复现指南](docs/handoff-0.2.md) · [启动证据](reports/handoff.json) · [macOS 配置差异](reports/macos-inputs.json) · [0.1 固件测试](docs/cloud-test.md) · [固件设计](docs/design.md)

## 运行 DarwinBoot 实验

Linux 构建依赖和 Mac 复测方式见 [复现指南](docs/handoff-0.2.md)。此实验只使用开源组件和合成测试载荷。故障用例要求加载器拒绝损坏的设备树并返回菜单。

```bash
bash tools/build-handoff.sh
python3 -B lab.py handoff --case all
```

## 先跑一次离线回放

Python 3.11 或更新版本即可。以下命令不需要固件、平板、网络或 QEMU。

```bash
python3 -B lab.py boards
python3 -B lab.py replay
python3 -B lab.py replay --fail-at DTBO
```

注入故障后，最后一项应显示 DTBO、代码 -5 和 rollback True。恢复的是内存中的模拟记录。实际平板上的分区不会随之恢复。

交叉比较港版 DWB2 与国行 DVK5 时，下面的命令应当退出并返回 2。SUPER 与 PRISM 的展开尺寸均超出目标容量。

```bash
python3 -B lab.py --layout DVK5 replay --source DWB2
```

## 在 Apple 芯片 Mac 上运行 UEFI 测试

```bash
brew install qemu lz4
python3 -B lab.py smoke --negative
```

默认使用 TCG。也可试用 `smoke --accel hvf --negative`，本次云端没有验证 HVF。工具自动查找 Homebrew 的 edk2-aarch64-code.fd。若本机路径不同，用 `--efi` 指定可信的 AArch64 EDK II 固件。Linux 上可设置 `T970_EFI=/usr/share/qemu-efi-aarch64/QEMU_EFI.fd`。正例应打印 FIXTURE_OK，负例应打印 PROBE_FAILED。两次都有预期结果才算通过。请勿把 guest 下的 EFI 探针安装到平板。

## 预检真实固件

仅 scan、--pit 和 OdinMac 集成测试需要 [OdinMac 的 CDC 分支](https://github.com/colin4k/OdinMac/tree/feature/native-cdc-transport)。设置 ODINMAC_ROOT 指向可信的本地仓库。也可把该分支检出到 vendor/OdinMac。程序只调用 PIT 解析、归档校验和流式解压模块。无需启动 OdinMac、安装 pyserial 或接入设备。

```bash
export ODINMAC_ROOT="$HOME/src/OdinMac-CDC"
FW="$HOME/firmware/DVK5"
mkdir -p results
python3 -B lab.py --json "results/ap-$(date +%s).json" scan \
  --ap "$FW"/AP_T970ZCU2DVK5_*.tar.md5 --uefi --negative
```

只做静态扫描可省去 --uefi 和 --negative。检查完整包时可指定此前保存的 PIT，核对条目表。旧 PIT 只描述当时的设备状态。

```bash
python3 -B lab.py --layout DVK5 --pit /path/to/device.pit scan \
  --bl "$FW"/BL_T970ZCU2DVK5_*.tar.md5 \
  --ap "$FW"/AP_T970ZCU2DVK5_*.tar.md5 \
  --csc "$FW"/CSC_CHN_T970CHN2DVK5_*.tar.md5
```

支持 .tar.md5 和普通 .tar 内的已知分区文件名，可带 .lz4。普通 tar 没有包尾 MD5。扫描可以只提供部分包，报告列出缺失项。镜像摘要与参考不同会在 matches_reference 标出。它可能是用户自己的构建物，需人工复核。退出码 0 仅表示指定实验满足预期。分区溢出、解析错误、UEFI 结果不符合预期等返回 2。--json 必须位于子命令之前，文件名需未被占用。

## 检查 UniXNU 构建产物

```bash
python3 -B lab.py --tablet-repo ../UniXNU-gts7xlwifi --qemu-repo ../UniXNU-qemu boards
python3 -B lab.py esp qemu /path/to/staged-qemu-esp
python3 -B lab.py esp tablet /path/to/staged-tablet-esp
```

输入是包含 EFI 子目录的已展开目录。程序只做结构检查，不执行其中的代码。boards 不提供路径时使用仓库内已提取的配置。提供路径时会读取两个 board.toml 并比较版本。构建与启动环境的差异见 [实现与限制](docs/design.md)。

## 复测与重建

```bash
python3 -B -m unittest discover -s tests -v
T970_TEST_QEMU=1 python3 -B -m unittest discover -s tests -v
```

缺少 OdinMac 或未开启虚拟机测试时，相关用例会明确显示 skipped。仓库包含 guest/probe.zig 和测试过的 BOOTAA64.EFI。使用 Zig 0.13.0 可在本地重新构建。

```bash
zig build-exe guest/probe.zig -target aarch64-uefi -O ReleaseSmall -femit-bin=guest/BOOTAA64.EFI
```

测试只在本地运行。请将个人日志、设备 PIT 和所有固件放在版本库外，或使用已忽略的 local、results 目录。
