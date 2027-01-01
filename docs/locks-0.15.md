# 0.15 · XNU 启动锁初始化与返回路径

在云端 Linux 的 QEMU TCG 中，三组冷启动都从 `kernel_startup_bootstrap` 返回了 `arm_init`。证据包括启动表游标、锁对象的内存状态，以及下一次调用时的返回地址和栈指针。下一次调用落在实验观察点 `timer_call_init`，真正的计时器初始化尚未执行。

## 三次冷启动

[逐次记录](../reports/locks.json)使用同一个 ARM64e Mach-O，SHA-256 为 `4f29990cc9672bccfa55b0fb853acabf3bd905949b4ece6dd4cdbbf99e1c1134`。设备树采用 4＋3＋1 实验拓扑，时基为 19.2 MHz。

| 输入 | 普通锁超时（微秒） | 票据锁超时（计数） | 设置 PROFILE 位的互斥锁 | startup_phase |
| --- | ---: | ---: | ---: | ---: |
| 默认参数 | 312,500 | 3,000,000 | 0 / 6 | 3 |
| lcks=1 | 312,500 | 3,000,000 | 6 / 6 | 3 |
| lcks=1 加上上一版的旧参数覆盖 | 1,250 | 7,200 | 6 / 6 | 3 |

前两组只改变 lcks。调试标志从启动参数传入默认属性、任务锁属性和锁组，再进入互斥锁的标志位。第三组同时使用[上一版的设备树和超时参数](timeouts-0.14.md)，超时值发生变化，锁组与互斥锁的对应关系保持不变。这里仅检查初始化后的状态，未运行争锁、阻塞或多核调度测试。

## 如何确认已经返回

1. [准备阶段](../tools/xnu/lock_source.py)核对五个 XNU 源文件的哈希。保留 lock_group.c 并追加实验注册函数，另外四个文件分别截取头部和所需函数，保留源码行号。各自编译可避免合并文件导致跨文件内联。另用原始 refcnt.o 和 compact_id.o。
2. 这份独立镜像的静态表回调槽初始为空。[实验注册](../guest/locks/install.inc)在排序前按固定表位置填入类型匹配的回调。主机先核对记录的参数符号、处理函数名和顺序。这里仍依赖实验注册和精简的目标文件集合，不能据此推断完整内核启动表的大小或同优先级记录的排序。
3. 原始 startup.o 和 BSD qsort.o 排序 55 条记录，执行 19 条 TUNABLES、6 条 TIMEOUTS 和 16 条 LOCKS。主机读取排序后的表，核对每条锁记录的参数及其顺序，确认 startup_phase 为 3，游标指向下标 41，后 14 个回调槽仍为空。
4. [QMP 检查](../lock_check.py)读取七个锁组的名称、ID、引用计数和锁数量。兼容组保留 ID 0，发布表的第零槽已清空。ID 1 到 6 依次对应 compact_id、cpu_lck_grp、pset、task、processor_updown、thread。检查包括两张 compact ID 表内的互斥锁、四把外部互斥锁、CPU 状态读写锁和处理器启动简单锁。
5. 在 `timer_call_init` 观察点，SP 与进入 `kernel_startup_bootstrap` 时相同，X30 恰好增加 4 字节，符合 arm_init 中两条相邻调用指令。该观察点执行实验采样后停车。[回归用例](../tests/test_locks.py)还修改采样副本中的锁数据、SP、X30、后继回调槽及输入记录，确认检查器会拒绝这些错误。

[目标文件对比](../reports/lock-compare.json)覆盖七个目标文件中的 16 个函数。327 条未链接指令的字节和 BRANCH26 重定位目标逐函数一致。比较范围不包括全部数据重定位、链接后地址或整个文件。另从同一批目标文件重新生成 startup、timeouts 和 locks 三份镜像，分别与各自的实验镜像逐字节一致。

## Linux 复现

沿用 [0.13 准备步骤](startup-0.13.md#linux-复现)生成 entry、runtime 和 bootcpu。使用新的 locks 构建目录。若需要与全量编译对象对比，还需先在 kernel 构建目录中生成 [对比工具](../tools/xnu/lock_compare.py)列出的七个目标文件。

```bash
python3 -B tools/xnu/bootstrap.py locks -j4 >out/xnu/locks.log 2>&1
python3 -B tools/xnu/arm_init.py --locks --lib-stage runtime
python3 -B lab.py --json out/locks.json locks --case all --seconds 180
python3 -B tools/xnu/lock_compare.py >out/lock-compare.json
T970_TEST_LOCKS=out/xnu T970_TEST_LOCK_COMPARE=out/xnu \
  python3 -B -m unittest discover -s tests -p test_locks.py -v
```

[云端回归记录](../reports/tests-0.15.txt)按模块运行。其余模块使用 0.14 的测试环境。未使用 GitHub Actions，未连接平板或写入固件。

## 完整内核和下一个检查点

[完整构建](../reports/build-kernel-0.15.json)续编 440 秒，达到时限后以 124 退出。日志有警告，编译器错误计数为零。ARM64e 目标文件从 1,016 增至 1,048。[固定入口扫描](../reports/providers-0.15.json)中，598 个缺失符号有 589 个找到同名候选定义，仍有 9 个未找到。扫描只覆盖固定的 52 个入口目标文件，不能用来估算完整内核的链接进度。

下一步接入 timer_call.c 中的 timer_longterm_init 和 timer_call_init_abstime。前者需检查长期计时器队列、longterm 参数及阈值，后者需验证纳秒到计数器刻度的转换。完整内核仍未链接。当前实验无法验证 SM-T970 的引导链、驱动或 macOS 真机启动。
