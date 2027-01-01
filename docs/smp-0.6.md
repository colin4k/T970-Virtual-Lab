# 0.6 · 让八个虚拟 CPU 分别执行代码

[0.5](osfmk-0.5.md) 由启动核读取整棵设备树。这次增加了一个独立检查。即使设备树声称有八个 CPU，测试也要求每个虚拟 CPU 都亲自报到。另一路实验检查通往完整 XNU 启动入口还缺哪些组件。两路使用独立构建目录，只有前一路的程序交给 DarwinBoot 运行。

## 云端实测

| 场景 | 串口观察 | 判定 |
|---|---|---|
| [八核，参数 970](../reports/smp.json) | CPU0 到 CPU7 均处于 EL1，逻辑编号和簇编号符合预期，七个从核确认放行 | 多核测试通过 |
| [八核，参数 971](../reports/smp.json) | 启动参数检查拒绝请求，没有 SMP 记录 | 按预期提前停止 |
| [七核，参数 970](../reports/smp-negative.json) | 拓扑解析仍得到八核三簇，随后 CPU7 的 CPU_ON 返回 −2，紧接着出现 PE: FAIL CPU_ON | 准确识别少一个 CPU 的情况 |

第三组保持与第一组相同的 EFI 文件、Mach-O、参数和 Apple 设备树。两份报告的 inputs 哈希逐项相同。仅将 QEMU 提供的 vCPU 数减到 7。超时、缺少固件、提前退出或其他错误都不能满足反例判定。

[从核入口](../guest/pexpert/entry.S)为每个从核分配独立的 16 KiB 栈。[测试程序](../guest/pexpert/smp.c)在 QEMU virt 上通过 HVC 调用 PSCI CPU_ON。每个核读取自己的 MPIDR_EL1 和 CurrentEL，调用 XNU 拓扑代码查询本地逻辑编号与簇号，再把结果写到独立的共享内存槽。启动核通过 acquire/release 原子操作等齐报告，按编号打印，统一放行后再等七个确认。每轮等待限时为虚拟计时器的 10 秒。串口顺序反映检查顺序，不能用来推断启动先后。

[运行记录](../reports/smp.json)采用 QEMU 10.0.13 TCG、8 GiB 虚拟内存和 640 MiB 引导交接窗口。八个 vCPU 均为 Cortex-A710，4＋3＋1 来自[平板拓扑适配](osfmk-0.5.md#平板拓扑)。测到的连续编号属于 QEMU。这里没有模拟 SM8250 的异构性能、三星引导链或物理外设。运行程序使用五个 XNU 目标文件和实验代码，从核由实验代码启动。尚未运行 XNU 调度器、完整内核或 macOS，也无法据此判断 DTBO 是否会被真机接受。

## 内核入口与链接

[固定清单](../tools/xnu/entry.list)包括 2 个 BSD、13 个 pexpert 和 37 个 OSFMK 目标文件。[构建记录](../reports/build-entry.json)核对了全部 52 个 ARM64e 文件。[链接报告](../reports/entry-link.json)按文件记录输入摘要、关键定义和未解析引用，结果如下。

- 目标配置为 DEVELOPMENT_ARM64_BCM2837。沿用 0.5 的板级能力声明实验，并在独立源码副本上应用 UniXNU 的两份公开 pmap 适配。cswitch.o 的汇编器需要识别 DIT 寄存器，因此只给这个文件加入 -march=armv8.3-a+dit。未删除原指令。
- ld64 的可重定位链接成功，仍有 615 个未定义符号。start.o 的 13 个外部引用中有 11 个找到直接定义，包括 data.o 提供的两个栈顶。__mh_execute_header 在中间文件仍未定义，_SleepToken 未保留。
- 加入两个内核库并指定 __start 为入口后，严格链接退出码为 1，列出 598 个不同的未解析符号。两次链接的输入和输出类型不同，数字不能直接相减。中间文件不供启动。
- [完整构建首轮](../reports/build-kernel.json)使用独立目录。300 秒时生成 212 个 ARM64e 目标文件，命令到时退出。[续编 150 秒](../reports/build-kernel-resume.json)后增至 247 个，两个阶段都因超时退出，尚未得到内核。日志没有编译错误，有头文件多处匹配等警告。
- [符号来源](../reports/providers.json)扫描了清单以外的 215 个目标文件，在 25 个文件中为 71 个符号找到了候选定义。例如 IOStartIOKit.cpo 同时定义了 _ConfigureIOKit 和 _InitIOKit。符号扫描排除入口清单中的同名路径，只从其余文件提取可见定义，不混合两个目录的文件进行链接。找到候选定义仍需验证链接可见性及新增依赖。

## Linux 复现

按[工具链步骤](clang24.md#在-linux-复现)准备 EFI、定制 Clang 和 SDK，做到 libs 即可。确保 llvm-nm 在 PATH 中。以下命令从仓库根目录执行。已经构建 0.5 的 tablet 目标时可以复用它。bsd.py 需要新的输出路径。

```bash
X=tools/xnu/bootstrap.py
python3 -B "$X" tablet -j5 >out/xnu/tablet.log 2>&1
python3 -B tools/xnu/bsd.py --osfmk smp
python3 -B lab.py --json out/smp.json bsd --bundle out/xnu/osfmk-smp --case all --seconds 150
python3 -B tools/xnu/smp_negative.py out/xnu/osfmk-smp >out/smp-negative.json
```

入口检查可独立进行。entry 应正常完成。entry_link.py 会保留严格链接的退出码，本次返回 1 并写出 JSON。若输入缺失或工具报错，应先查明原因。

```bash
python3 -B "$X" entry -j8 >out/xnu/entry.log 2>&1
python3 -B tools/xnu/evidence.py --entry --log out/xnu/entry.log --exit-code "$?" >out/build-entry.json
python3 -B tools/xnu/entry_link.py >out/entry-link.json
```

下列命令对完整构建分两次采样。GNU timeout 的 124 表示到时中止，生成数量随机器和负载变化。可以在同一工作目录再次运行 kernel 续编。检查编译日志中的首个错误和最终链接产物，单看错误计数无法确认构建成功。

```bash
for seconds in 300 150; do
    log="out/xnu/kernel-$seconds.log"
    rc=0
    timeout -k 20 "$seconds" python3 -B "$X" kernel -j8 >"$log" 2>&1 || rc=$?
    python3 -B tools/xnu/evidence.py --kernel --log "$log" --exit-code "$rc" >"out/kernel-$seconds.json"
    [ "$rc" = 124 ] || break
done
python3 -B tools/xnu/providers.py out/entry-link.json >out/providers.json
```

[58 项回归测试](../reports/tests-0.6.txt)全部通过，其中还使用上一版的 CPU7 错分反例。如尚未准备 osfmk-tablet，先执行以下第一行。

```bash
python3 -B tools/xnu/bsd.py --osfmk tablet
T970_TEST_SMP=out/xnu/osfmk-smp T970_TEST_BSD=out/xnu/osfmk-smp \
T970_TEST_TABLET=out/xnu/osfmk-tablet T970_TEST_PEXPERT=1 \
T970_TEST_HANDOFF=1 T970_TEST_QEMU=1 python3 -B -m unittest discover -s tests -v
```
