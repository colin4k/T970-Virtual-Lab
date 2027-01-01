# 0.12 · 从启动线程到 XNU 早期时钟

云端 Linux 上的 QEMU TCG 运行同一份 ARM64e 实验镜像三次。每次都从冷入口到达三簇拓扑和初始线程，随后从 `rtclock_early_init` 返回。当前的实验终点是 `osfmk/arm/arm_init.c` 中紧随其后的 `kernel_debug_string_early` 调用处。完整内核构建另行进行。实验未连接平板，未执行固件刷写。

## 计数和纳秒如何换算

[三组实测](../reports/clock.json)使用相同的 4＋3＋1 拓扑，每组同步修改虚拟 CPU 的 CNTFRQ 和合成设备树 cpu0 的 timebase-frequency。频率是实验输入，没有测量 SM-T970 硬件。以下数据来自虚拟机内存。

| 计数频率 | 每个计数的纳秒数 | 1 个计数转整数纳秒 | 再转换回计数 | 每微秒整数除数 |
| --- | --- | ---: | ---: | ---: |
| 19.2 MHz | 625/12 | 52 | 0 | 19 |
| 24 MHz | 125/3 | 41 | 0 | 24 |
| 62.5 MHz | 16/1 | 16 | 1 | 62 |

前两行的往返结果来自两次向下取整。例如 52 纳秒乘以 19,200,000 再除以十亿，结果小于 1。验证程序按两步分别取整，避免把预期的精度损失误报成时钟错误。

1. [构建器](../tools/xnu/arm_init.py)沿用 0.11 三簇适配，加入原始 rtclock.o。平台注册和回调分别由 pe_init.o、rtclock.o 提供。特性查询函数取自校验过的 debug.c，实验镜像内的特性覆盖变量初始为零。
2. [观察点](../guest/arm-init/observe.S)接管下一处调试输出调用。它调用[测量代码](../guest/clock/probe.c)，随后在实验终点停止。未运行真实的调试记录函数或后续启动表。此前的线程、事件流及平台状态校验仍然生效。
3. [主机检查](../clock_check.py)比对回调顺序、返回地址、栈指针、RTClockData 和 256 字节的结果表。每组 8 个输入，每个输入调用一次计数转纳秒、两次纳秒转计数，共 72 次换算。实时测试逐项破坏读回数据的副本，检查是否能拒绝错误值。
4. 本次只检验整数换算和初始化状态，未测量计时精度、定时器中断、线程调度或次级 CPU 上线。独立目录重建的 Mach-O 与初次构建逐字节一致。

## 下一阶段的实际依赖

`osfmk/kern/startup.c` 中的 `kernel_startup_bootstrap` 会排序并执行到 LOCKS 阶段。[静态检查工具](../tools/xnu/startup_inventory.py)核对本地构建清单中各目标文件和镜像的摘要，读取 __BOOTDATA 中的 __init_entry_set，比较链接前后各子系统和排序等级的数量。回调名来自各输入目标文件的重定位表。未接入表示该名称列在实验镜像的 unused.list 中，调用时会进入实验停止点。

| 阶段 | 记录数 | 尚未接入的记录 | 涉及的缺失函数数 |
| --- | ---: | ---: | ---: |
| TUNABLES | 15 | 14 | 2 |
| TIMEOUTS | 6 | 5 | 1 |
| LOCKS | 14 | 13 | 5 |
| 合计 | 35 | 32 | 8 |

[完整清单](../reports/startup-inventory.json)还包含 14 条后续阶段记录。此表仅涵盖当前实验镜像。接入更多目标文件时可能出现新的注册项。下一步先接入启动表调度函数和两个 tunable 处理函数，再验证启动参数是否确实改变对应变量。其余 3 条早期记录尚未在启动表中执行。

## Linux 复现

沿用 [0.11 的准备步骤](bootcpu-0.11.md#linux-复现)，完成 entry、runtime 和 bootcpu 目标文件构建。使用新的输出目录，并确保 llvm-objdump、llvm-nm 和 QEMU 可用。

```bash
python3 -B tools/xnu/arm_init.py --clock --lib-stage runtime
python3 -B lab.py --json out/clock.json clock --case all --seconds 180
python3 -B tools/xnu/startup_inventory.py >out/startup-inventory.json
export T970_TEST_CLOCK=out/xnu
python3 -B -m unittest discover -s tests -p test_clock.py -v
python3 -B -m unittest discover -s tests -p test_startup_inventory.py -v
```

云端按模块运行[全部 92 项测试](../reports/tests-0.12.txt)，沿用 0.11 的环境变量并加上 T970_TEST_CLOCK。仅运行默认离线测试会跳过依赖本机构建物的用例。

## 独立内核构建

[首轮续编](../reports/build-kernel-0.12-before.json)记录了 80 条汇编操作数错误。Linux Clang 没有 Apple 版本宏，导致兼容头选择旧语法。[构建脚本](../tools/xnu/kernel.sh)仅在独立内核源码树内选用已有的向量操作数语法。第二轮生成了 sha256_compress_arm64.o。

[第二轮](../reports/build-kernel-0.12-asm.json)因 mawk 将括号前的反斜杠写入 init_sysent.c 而失败。脚本现在修正 makesyscalls.sh 中两处格式串，保留有误的旧表并交给原 Make 规则重新生成。两项兼容修改均检查修改前后的文件摘要。生成表只需将旧表的 1,338 处转义类型转换恢复即可逐字节匹配。独立编译生成表通过，临时输出未计入内核目标文件数量。

[单项核对记录](../reports/build-checks-0.12.json)中，独立生成的 C 文件与 Make 生成的 C 文件仅在文件头注释里的源路径不同。独立复编复用了本次构建输出的 init_sysent.o.json 中的 Clang 参数和工作目录，将输入与输出指向独立测试目录。

修正后的两轮续编分别限时 140 秒和 95 秒，均以 124 退出，有警告，未记录编译器错误。两次[内核构建快照](../reports/build-kernel-0.12.json)内容相同。最后一轮未增加对象数，全量目录仍缺 init_sysent.o，尚未完成链接。ARM64e 目标文件总数从 0.11 的 824 增至 1,010。[符号扫描](../reports/providers-0.12.json)沿用固定的 52 个入口目标文件。598 个缺失符号中有 515 个找到同名候选定义，上一轮为 445 个。候选定义是否可用还需验证。

```bash
rc=0
timeout -k 15 140 python3 -B tools/xnu/bootstrap.py kernel -j8 >out/xnu/kernel12.log 2>&1 || rc=$?
python3 -B tools/xnu/evidence.py --kernel --log out/xnu/kernel12.log --exit-code "$rc" >out/kernel12.json
python3 -B tools/xnu/providers.py reports/entry-link.json >out/providers12.json
```
