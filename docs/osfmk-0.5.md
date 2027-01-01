# 0.5 · SM-T970 的八核分组与 OSFMK 启动测试

## 能回答哪些问题

在 Linux 云主机的 QEMU 10.0.13 TCG 中，DarwinBoot 把控制权交给独立的 ARM64e 测试程序。启动核运行从 XNU 12377.121.6 提取的拓扑解析代码，实际读取 Apple 设备树（ADT），再查询每个 CPU 的逻辑编号、簇编号和掩码。四核对照组和八核平板组都通过。将 CPU7 错分到第二簇后，测试程序识别出簇数异常并停止。

没有启动其他 CPU 或调度线程。QEMU virt 使用同型号 Cortex-A710 虚拟 CPU，模拟出的是设备树描述的调度分组，未模拟不同 Kryo 核心的性能与时序。8 GiB 是板级配置中的内存跨度，640 MiB 是本实验交接窗口。两者都不能用于推断具体平板的可用内存。未使用真机或 GitHub Actions。

## 平板拓扑

分组来自固定版本的 [gts7xlwifi.dts](https://github.com/rui12366B/UniXNU-gts7xlwifi/blob/c7e2944c15122790c0bf8bcef392e2e7f3686793/dts/gts7xlwifi.dts#L69-L78) 和 [t970-three-clusters.patch](https://github.com/rui12366B/UniXNU-gts7xlwifi/blob/c7e2944c15122790c0bf8bcef392e2e7f3686793/patches/xnu/t970-three-clusters.patch)。两个文件的 Git 对象 ID 已核对并写入 [sources.json](../sources.json)。CPU 的 reg 使用连续的虚拟编号，不推断真机 MPIDR。

| CPU | DTS 类型 | 簇 | 簇内序号 | 实测位掩码 |
|---|---|---|---|---|
| 0–3 | E | 0 | 0–3 | 0x0f |
| 4–6 | P | 1 | 0–2 | 0x70 |
| 7 | P | 2 | 0 | 0x80 |

- [四核对照](../reports/osfmk-topology.json)使用 6144 MiB、4 个 vCPU 和一个簇。
- [平板组](../reports/osfmk-tablet.json)使用 8192 MiB、8 个 vCPU，核对启动核和当前核均为 0、每个核心的分组以及不存在的编号 8。970 是正常参数，971 在启动参数检查时就被拒绝，因此后者的 topology_verified 为 false。
- [错误分组](../reports/cluster-negative.json)在临时副本中仅把 CPU7 的 die-cluster-id 由 2 改为 1，保留相同 Mach-O 和正常参数。串口读到 8 核 2 簇，随后出现 PE: FAIL。脚本要求同时观察到这两个事件，超时或启动前失败不能算通过。

## 运行的代码范围

独立程序共用 XNU Makefile 编出的 memchr.o、strsep.o、bootargs.o 和 device_tree.o。拓扑测试额外链接 topology_probe.o。完整 machine_routines.o 依赖处理器注册、调度和时钟初始化，在[组件构建](../reports/build-components.json)中只编译。为避免假装这些服务已就绪，[生成脚本](../tools/xnu/topology.py)校验原文件 SHA-256 后按固定行段选取原有函数和声明，保留断言。平板组把独立副本的簇上限从 2 调整为 3，并读取 die-cluster-id 来区分两个 P 簇。没有套用上游调度器补丁。

首次四核测试在物理地址 0x4900617c 触发同步异常，映射到 ml_parse_cpu_topology 中首次写 CPU 记录的指令。静态数组指针仍指向内核虚拟地址。实验程序运行时 MMU 尚未开启，因此在解析前按当前地址重新设置 CPU 与簇数组指针。此处理仅用于独立测试，不验证内核页表或重定位流程。

## 引导器内存统计

另两组测试改为链接 machine_routines_common.o，调用 ml_get_booter_memory_size。每组首先检查 DarwinBoot 的原始参数，然后只修改参数副本。计数单位如下。

| memSize | memSizeActual | [对照组](../reports/osfmk-control.json) | [应用上游修复](../reports/osfmk-accounting.json) |
|---|---|---|---|
| 640 MiB | 640 MiB，实际交接 | 0 | 0 |
| 640 MiB | 0，未指定 | 128 MiB | 128 MiB |
| 640 MiB | 704 MiB | 64 MiB | 64 MiB |
| 640 MiB | 624 MiB | 0xffffffffff000000 字节 | 0 |

最后一行出现了无符号减法回绕。对照组的 PASS 表示按预期复现问题，accounting_wrap_observed 为 true。修复组使用 UniXNU 的 [memwired-booter-size-accounting.patch](https://github.com/UniXNU/UniXNU/blob/259c9acd044f58fecffc9ff9d530de89bfdf34a5/patches/xnu-12377/memwired-booter-size-accounting.patch)。测试没有执行锁初始化，若意外进入这两个入口，程序会停止。此实验只验证内存统计，与三星 DTBO 验签结果没有建立因果关系。

## 完整构建的阻塞点

[多组件构建](../reports/build-combined.json)应用四个机器配置补丁后，生成了 228 个 ARM64e 目标文件，覆盖 8 个目录。osfmk/arm64/status.c 报出 37 条编译错误，包含指针认证相关的缺失声明和连带错误。OSFMK 子任务明确失败后停止其他并行任务，外层退出码为 130。文件数受调度影响。

[独立复测](../reports/build-thread-state.json)只应用上游板级头文件中的 ARM64e 能力声明，在相同 status.c 源码下编过 status.o、sleh.o 和 machine_routines_common.o。该阶段只构建目标文件，不生成内核，不链接或运行密钥初始化代码。下一步需要在一致的板级配置中核对调用方、实现和链接依赖，再验证完整内核入口。当前没有 Darwin 内核启动日志、macOS 用户空间、真实 SM8250 外设或可刷写产物。

## Linux 复现

按[工具链说明](clang24.md#在-linux-复现)构建基础 EFI、宿主工具和定制 Clang，完成 headers 与 libs。以下命令使用默认 out/xnu。首次测试平板只需这一组，无需等待完整内核构建。

```bash
X=tools/xnu/bootstrap.py
python3 -B "$X" tablet -j5 >out/xnu/tablet.log 2>&1
python3 -B tools/xnu/bsd.py --osfmk tablet
python3 -B lab.py --json out/tablet.json bsd --bundle out/xnu/osfmk-tablet --case all --seconds 150
python3 -B tools/xnu/cluster_negative.py out/xnu/osfmk-tablet
```

对照组与独立编译实验可分别执行。components、tablet、thread-state、combined 使用独立子目录，各自复用已生成的源码。切换脚本版本后使用新的工作目录。bsd.py 每次需要新输出路径，可通过 --output 指定。

```bash
python3 -B "$X" components -j5 >out/xnu/components.log 2>&1
for mode in topology accounting; do
    python3 -B tools/xnu/bsd.py --osfmk "$mode"
    python3 -B lab.py bsd --bundle "out/xnu/osfmk-$mode" --case all --seconds 150
done
python3 -B "$X" thread-state -j5 >out/xnu/thread-state.log 2>&1
python3 -B tools/xnu/evidence.py --thread-state --log out/xnu/thread-state.log --exit-code "$?"
```

combined 将尝试全部组件，预期在 status.c 失败。检查日志和目标文件清单。若所需的五个对象齐全，可运行未修复的内存对照组。

```bash
python3 -B "$X" combined -j8 >out/xnu/combined.log 2>&1
python3 -B tools/xnu/evidence.py --combined --log out/xnu/combined.log --exit-code "$?"
python3 -B tools/xnu/bsd.py --osfmk control
python3 -B lab.py bsd --bundle out/xnu/osfmk-control --case all --seconds 150
```

[回归记录](../reports/tests-0.5.txt)在云主机上打开全部测试开关。测试目录中的普通单元测试也会核对本仓库内保存的运行记录与构建哈希。

```bash
T970_TEST_BSD=out/xnu/osfmk-tablet T970_TEST_TABLET=out/xnu/osfmk-tablet \
T970_TEST_PEXPERT=1 T970_TEST_HANDOFF=1 T970_TEST_QEMU=1 \
python3 -B -m unittest discover -s tests -v
```
