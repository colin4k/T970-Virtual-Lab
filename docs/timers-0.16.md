# 0.16 · XNU 计时器初始化和启动 CPU 队列

三次云端 Linux QEMU TCG 冷启动都从 `timer_call_init` 返回了 `arm_init`，随后进入 `cpu_init` 并初始化启动 CPU 的计时器队列。当前观察点是 `do_cpuid` 入口。CPU 识别和后续调度器初始化尚未执行。

## 同一镜像上的三个场景

[逐次记录](../reports/timers.json)使用同一份 ARM64e Mach-O，SHA-256 为 `afc62a559b279cabacff54b59d300f398d5aaae79f50c354efe23e1c10e903e3`。实验拓扑沿用 4＋3＋1，虚拟计数器频率为 19.2 MHz。表中斜线左侧为启动参数或默认值，右侧是 QMP 从虚拟机内存读回的计数。

| 场景 | longterm（毫秒） | 长期阈值（计数） | 余量（计数） | 扫描时限（微秒 / 计数） | 扫描间隔（微秒 / 计数） |
| --- | ---: | ---: | ---: | ---: | ---: |
| timers-default | 省略 | 关闭 | 0 | 400 / 7,680 | 40 / 768 |
| timers-off | 0 | 关闭 | 0 | 0 / 0 | 1 / 19 |
| timers-37ms | 37 | 710,400 | 71,040 | 701 / 13,459 | 33 / 633 |

- ARM 源码中默认阈值为 EndOfAllTime。显式设置 longterm=0 得到相同的哨兵值。两种情况下都会初始化长期队列。
- 37 毫秒场景同时开启 lcks=1，六把互斥锁的 PROFILE 位均已设置。阈值的十分之一是预留余量。扫描参数按微秒值乘以 96 再除以 5 取整，701 微秒对应 13,459 个计数。零时限仅用于检查初始化阶段的换算，未测量实际扫描行为。
- 检查器还会核对逾期调整量、三项阈值、五种调度策略和六个 QoS 档位。本构建的空闲、合并中断和重新排序阈值分别为 96,000、576 和 960,000 个计数。参数表与 arm_timer.c 的 XNU_TARGET_OS_OSX 分支相符。不能据此认定已运行 macOS。

## 启动表和返回路径

1. [源码选择器](../tools/xnu/timer_source.py)复用上一阶段的锁代码，核对 timer_call.c、arm_timer.c 和 lock_ticket.c 的哈希，再分别截取初始化代码。三个计时器锁组和两条扫描参数使启动表增至 60 条。原始 BSD qsort 改变了部分同优先级项的顺序，因此单独验证本阶段的锁组 ID 和参数指针。
2. 初始化完成 21 条 TUNABLES、6 条 TIMEOUTS、19 条 LOCKS。主机读取游标、排序后的表、十个锁组及其计数。计时器相关的三个组分别为 timer_call、timer_longterm、timer_queue，前两组各有一把票据锁。
3. [主机检查器](../timer_check.py)核对 timer_call_init 和 cpu_init 入口的 SP 相同，X30 相差 4 字节，符合 arm_init 的连续调用。另核对长期队列全局指针、CPU 类型、传给 timer_call_queue_init 的队列地址、两个空链表的首尾自指、优先队列、票据锁和初始截止时间。
4. [对象对比](../reports/timer-compare.json)覆盖 11 个目标文件中的 22 个函数，共 623 条指令。未链接指令字节和 BRANCH26 直接分支目标与全量编译目录中的对应函数一致。此对比不覆盖所有数据重定位、链接后地址或设备行为。另用相同目标文件重新生成 startup、timeouts、locks 和 timers 镜像，分别与基准镜像逐字节相同。

实验继续使用启动回调注册代码。两个静态变量保留存储供主机读取。printf、kprintf 只记录调用并返回，不提供控制台。延迟回调 timer_longterm_callout 在此镜像中会触发失败观察点，三个场景均未调用它。没有验证计时器到期、中断送达、回调调度或多核争锁。do_cpuid 处执行观察代码后停车，cpu_init 尚未返回。

## Linux 复现

沿用 [上一阶段的准备步骤](locks-0.15.md#linux-复现)准备 entry、runtime、bootcpu 产物。timers 使用单独的输出目录。对象比较需要 kernel 目录中已有 [对比清单](../tools/xnu/lock_compare.py)列出的对象。

```bash
python3 -B tools/xnu/bootstrap.py timers -j4 >out/xnu/timers.log 2>&1
python3 -B tools/xnu/arm_init.py --timers --lib-stage runtime
python3 -B lab.py --json out/timers.json timers --case all --seconds 180
python3 -B tools/xnu/lock_compare.py --timers >out/timer-compare.json
T970_TEST_TIMERS=out/xnu T970_TEST_TIMER_COMPARE=out/xnu \
  python3 -B -m unittest discover -s tests -p test_timers.py -v
```

[回归测试](../reports/tests-0.16.txt)按模块在云端运行。[反例测试](../tests/test_timers.py)会修改采样副本中的队列、阈值、参数、SP 和 X30，确认错误能被识别。未使用 GitHub Actions，未连接平板。

## 完整内核与下一步

[完整内核](../reports/build-kernel-0.16.json)续编 400 秒后达到时限，退出码为 124。日志有警告，编译器错误计数为零。ARM64e 目标文件由 1,048 增至 1,055。[固定入口扫描](../reports/providers-0.16.json)仍在 598 个缺失符号中找到 589 个同名候选定义。该统计只覆盖固定的 52 个入口目标文件，完整内核尚未链接。

下一步接入 arm/cpuid.c 和 arm/machine_cpuid.c，分别记录 QEMU 暴露的处理器与缓存寄存器、XNU 解析出的 CPU 子类型，以及启动 CPU 的在线状态。虚拟 CPU 读数不能替代 SM-T970 的实机测量。
