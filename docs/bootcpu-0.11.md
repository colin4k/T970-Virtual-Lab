# 0.11 · 在 XNU 的启动路径验证 CPU 拓扑和初始线程

## 云端实测

Linux 上的 QEMU 从 UniXNU 和 DarwinBoot 进入 XNU 启动汇编，经 `arm_init`、平台初始化和 WFE 配置，执行 `ml_parse_cpu_topology`、`thread_bootstrap` 和 `machine_set_current_thread`。启动核从 `cpu_bootstrap` 返回后，[观察程序](../guest/arm-init/observe.S)在 `rtclock_early_init` 入口接管。当前板级配置的 `cpu_bootstrap` 仅含返回指令。

| 用例 | 变化 | 内核记录的 CPU 分组 | 各簇成员掩码 |
|---|---|---|---|
| cpu-reference | 入口构建原有的双簇解析 | 0–3、4–7 | 0x0f、0xf0 |
| cpu-tablet | 改用设备树的簇编号，允许三个簇 | 0–3、4–6、7 | 0x0f、0x70、0x80 |
| cpu-seven | 在适配版增加 cpus=7 启动参数 | 0–3、4–6 | 0x0f、0x70 |

[三组运行记录](../reports/bootcpu.json)都使用相同的八核合成 ADT、8 个 Cortex-A710 vCPU 和 8 GiB 虚拟内存。七核对照只限制 XNU 选择的 CPU 数量，QEMU 仍提供 8 个 vCPU。三组均只跟踪启动核。分组结果无法证明从核已在这个内核中上线。

### 为什么 CPU7 被合并

在本次 BCM2837 配置中，原始代码根据 CPU 类型是否为 P 来分配簇。CPU4 至 CPU7 的类型均为 P。基线中，CPU7 的设备树簇号是 2，内核逻辑簇号却是 1，且 CPU4 和 CPU7 在同一逻辑簇内都记录为核心 0。

[适配程序](../tools/xnu/topology.py)将 0.5 版独立实验用过的两个改动应用到单独的 bootcpu 构建树。最大簇数从 2 改为 3，完整的 machine_routines.c 按必填的 die-cluster-id 分组。cpu-reference 与 cpu-tablet 的链接输入中只有 machine_routines.o 的摘要不同。其余输入包括同一批新编译的 thread.o、timer.o 和 compact_id.o。适配镜像还使用入口构建的 arm_init.o、processor.o 和 cswitch.o。该组合只验证已执行路径和固定字段布局。全量内核源码树保持原有簇配置，未完成全内核 ABI 兼容性验证。

### 线程关联的验证依据

[检查器](../bootcpu_check.py)将 CPU 指令跟踪与 QMP 读取的内存交叉核对。以下偏移与布局仅用于固定的 XNU 12377.121.6 开发配置。

- 核对拓扑版本、逻辑 ID、物理 ID、簇内编号、各簇成员掩码和启动 CPU 指针。启动 CPU 为 CPU0。
- 核对 CpuDataEntries 的物理和虚拟地址、启动 CPU 的中断栈和异常栈。核对初始线程指向 CPU 数据，并确认 CPU 数据的当前线程字段反向指回该线程。
- 核对初始调度优先级 95、抢占计数 0、临时紧凑线程 ID 和表中第 0 项。三次运行的 TPIDR_EL1 均等于初始线程地址 `0xfffffff0070642d8`。该地址取自本次链接布局，检查器使用各次镜像的符号地址。
- [实时回归](../tests/test_bootcpu.py)对每组的 11 个内存窗口分别翻转一位，另将跟踪副本中的 TPIDR_EL1 置零。检查器须拒绝这些损坏的副本。所有修改只作用在宿主机上的测试数据。

### 实验的限制

初试直接加入完整 debug.o，观察到 static_if_init 在间接调用处异常，未到达拓扑解析。本版仅从已核对摘要的 debug.c 第 2431–2469 行提取阶段检查及其依赖，使用[独立的编译环境](../guest/bootcpu/stage.c)和原始 upsi.h 编译。未解决完整 debug.o 的初始化问题。

[367 个未实现名称](../guest/bootcpu/unused.list)共用失败停止地址。执行进入该地址会使测试失败，不能覆盖所有数据读取。实验尚未执行实时时钟初始化、启动调度器或运行 macOS。虚拟机没有验证 SM8250 的物理核心映射、设备签名或真机刷写结果。

## Linux 复现

沿用 [0.9 的构建准备](platform-0.9.md#linux-复现)至 entry 和 runtime。bootcpu 阶段在独立工作树中构建四个目标文件。两个实验目录和报告文件需要使用新的路径。

```bash
python3 -B tools/xnu/bootstrap.py bootcpu -j4 >out/xnu/bootcpu.log 2>&1
python3 -B tools/xnu/arm_init.py --bootcpu reference --lib-stage runtime
python3 -B tools/xnu/arm_init.py --bootcpu tablet --lib-stage runtime
python3 -B lab.py --json out/bootcpu.json bootcpu --case all --seconds 150
T970_TEST_BOOTCPU=out/xnu python3 -B -m unittest discover -s tests -p test_bootcpu.py -v
```

两种镜像均在独立目录重建，并与各自初次构建的 Mach-O 逐字节比较通过。自定义工作目录时，将 bootcpu-reference 和 bootcpu-tablet 的共同父目录传给 --bundle。全套[回归测试](../reports/tests-0.11.txt)沿用 [0.10 的测试变量](wfe-0.10.md#linux-复现)，再设置 T970_TEST_BOOTCPU。

## 独立的完整内核续编

[全量构建](../reports/build-kernel-0.11.json)在云端续编 360 秒后到时退出，退出码 124，日志含警告，编译器错误计数为零。ARM64e 目标文件从 753 个增加到 824 个。上次出现错误的 kern_mman.o、vm_compressor.o、vm_compressor_backing_store.o 均已出现在全量构建目录。

[符号扫描](../reports/providers-0.11.json)继续使用固定的 52 个入口目标文件作为对照。598 个缺失符号中，445 个找到同名候选定义，上一轮为 379 个。仍未完成内核链接。

```bash
rc=0
timeout -k 15 360 python3 -B tools/xnu/bootstrap.py kernel -j8 >out/xnu/kernel11.log 2>&1 || rc=$?
python3 -B tools/xnu/evidence.py --kernel --log out/xnu/kernel11.log --exit-code "$rc" >out/kernel11.json
python3 -B tools/xnu/providers.py reports/entry-link.json >out/providers11.json
```
