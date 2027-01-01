# 0.14 · XNU 超时初始化及锁参数覆盖

云端 Linux 上的 QEMU TCG 完成了四次冷启动。四组均到达 LOCKS 阶段的第一条记录。实验中最值得注意的现象是，设置 ticket-lock 后，内核最终使用的票据锁超时还会改变。调试启动问题时，必须区分首次计算结果和后续锁参数计算结果。

## 同一镜像的实测结果

[四组记录](../reports/timeouts.json)使用同一个 4＋3＋1 实验镜像，计数频率为 19.2 MHz。表中微秒值来自 LockTimeOutUsec，其余为计数器刻度。虚拟机内的观察代码在 ml_init_lock_timeout 前暂存两个原值，主机随后通过 QMP 读取原值和最终值。

| 输入 | 普通锁初值 | 普通锁终值 | 普通锁终值（微秒） | 票据锁初值 | 票据锁终值 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 默认值 | 6,000,000 | 6,000,000 | 312,500 | 3,000,000 | 3,000,000 |
| 设备树 | 172,800 | 172,800 | 9,000 | 76,800 | 86,400 |
| 命令行覆盖 | 57,600 | 57,600 | 3,000 | 115,200 | 28,800 |
| 旧参数再次覆盖 | 57,600 | 24,000 | 1,250 | 115,200 | 7,200 |

- 默认值已使用内核内部单位。600 万个计数在本次实验时基下对应 312.5 毫秒。不能把源文件注释中的 250 毫秒直接套到这组时基。
- 设备树提供的普通锁超时以皮秒为单位。/chosen 中的 1.5 毫秒覆盖根节点的 1 毫秒，再乘以单项倍率 3 和全局倍率 2，得到 9 毫秒。
- 命令行用 0.25 毫秒、单项倍率 4 和全局倍率 3 覆盖设备树设置，得到 3 毫秒。若没有 tlto_us 且普通锁超时非零，ml_init_lock_timeout 会将票据锁超时改成普通锁超时的一半。因此第三组读数从 115,200 变为 28,800。
- 最后一组的 slto_us 和 tlto_us 分别设为 1,250 和 375 微秒，覆盖前一阶段的结果。mtxspin 的 70,000 微秒被限制到 62,500 微秒，得到 1,200,000 个计数。

另外，1 皮秒的正超时在单位换算后先保留至少一个计数，再应用倍率。IPI 超时以毫秒表示，7,599,999,999 皮秒先截为 7 毫秒，再乘 2 或 3。以上是实测配置值，未测量真实超时触发或多核争锁行为。

## 执行范围和可核查证据

- [源码选择](../tools/xnu/timeout_source.py)核对固定版本 machine.c 的 SHA-256，保留头文件、wdt 注册项和两个超时函数。新增的 wdt 记录使表从 51 项增至 52 项。实验没有引入 machine.c 的其他设备和 I/O 子系统。
- [对比工具](../tools/xnu/timeout_compare.py)从两个未链接目标文件中提取函数。首次对比发现六处诊断行号不同。保留原源码行号后重新编译并运行四组场景。[最终记录](../reports/timeout-compare.json)中，machine_timeout_init 的 4 条和 machine_timeout_init_with_suffix 的 433 条指令均与完整内核构建目录中的对应函数一致，按顺序提取的直接分支重定位目标也一致。此检查不覆盖整个目标文件、最终链接地址或运行时依赖。
- [实验注册代码](../guest/startup/register.inc)仍负责在 QEMU 内准备回调。[字符串支持](../guest/timeouts/concat.c)补充 strlcat。主机检查排序、调用序列、18 条 TUNABLES 和 6 条 TIMEOUTS 记录的推进、启动阶段和 13 个读数。此时 startup_phase 为 2，游标指向第 25 条记录。首条 LOCKS 回调由观察点接管，尚未执行真实锁初始化，kernel_startup_bootstrap 尚未返回。
- 串口回归中，UniXNU 菜单的“0 failed”曾在“fail”后被分段读取，导致 BSD 测试提前终止。实时读取现等待完整的 FAIL 单词边界，最终日志仍检查末尾的独立 FAIL。新增分段回归，重新运行 BSD 与交接测试。

## Linux 复现

先按 [0.13 准备步骤](startup-0.13.md#linux-复现)生成 entry、runtime 和 bootcpu 产物。使用新的镜像输出目录。函数对比还需要完整构建目录中的 osfmk/DEVELOPMENT/machine.o。

```bash
python3 -B tools/xnu/bootstrap.py timeouts -j4 >out/xnu/timeouts.log 2>&1
python3 -B tools/xnu/arm_init.py --timeouts --lib-stage runtime
python3 -B lab.py --json out/timeouts.json timeouts --case all --seconds 180
T970_TEST_TIMEOUTS=out/xnu python3 -B -m unittest discover -s tests -p test_timeouts.py -v
python3 -B tools/xnu/timeout_compare.py >out/timeout-compare.json
T970_TEST_COMPARE=out/xnu python3 -B -m unittest discover -s tests -p test_timeout_compare.py -v
```

云端按模块执行[回归测试](../reports/tests-0.14.txt)。全量测试沿用 0.13 的环境变量，另加 T970_TEST_TIMEOUTS 和 T970_TEST_COMPARE。独立输出目录中的 startup 和 timeouts 两份 Mach-O 均与各自基准逐字节相同。

## 完整内核构建

[完整构建](../reports/build-kernel-0.14.json)续编 360 秒后到时退出，退出码 124。日志中有警告，编译器错误计数为零。ARM64e 目标文件从 1,011 增至 1,016。[固定入口扫描](../reports/providers-0.14.json)的 598 个缺失符号中，579 个已找到同名候选定义，新增的 64 个均来自 kern_mib.o。仍有 19 个未找到候选。这一统计只针对固定的 52 个入口目标文件，不能据此估算完整内核链接进度。实验未连接真机，也没有执行刷写或启动 macOS。
