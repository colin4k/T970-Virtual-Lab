# v0.23 · 让 XNU 加载和启动一个实验扩展

在云端 Linux 的 QEMU TCG 上，XNU 首次从本项目生成的双成员 MH_FILESET 中调用了自编译扩展的启动函数。扩展成功调用内核时钟函数并返回 0。去掉依赖元数据后，XNU 在解析依赖时拒绝加载，启动函数没有执行。

[对照汇总](../reports/module-0.23/summary.json) · [构建记录](../reports/module-0.23/link.json) · [回归记录](../reports/tests-0.23.txt)

## 四次正式冷启动

| 输入 | 加载请求的返回值 | 每次进入启动函数 | 每次成功读取时钟 | 记录 |
| --- | --- | ---: | ---: | --- |
| 声明 Mach KPI 资源 | 0 | 1 | 1 | [首次](../reports/module-0.23/ready-first.json) · [复测](../reports/module-0.23/ready-repeat.json) |
| 省略 Mach KPI 资源 | 0xdc00800e | 0 | 0 | [首次](../reports/module-0.23/missing-first.json) · [复测](../reports/module-0.23/missing-repeat.json) |

两个成员分别是本地 XNU 和 org.t970lab.StartProbe。com.apple.kpi.mach 是描述内核已有接口的资源记录，不增加可执行成员。两组都在扩展元数据里要求该资源的 25.5.0 版本。缺失组只删除了提供资源的记录，内核中的时钟实现与扩展的调用指令均保留。排除根头和最后一页的预链接字典后，两个集合的其余字节完全一致。测试还核对了两份字典里实验扩展自身的字段。

**关键区别是登记、解析依赖、执行回调三个步骤可以分别验证。** 缺失组仍然成功解析实验扩展的字典并初始化一个 OSKext 对象。随后 OSKext::load 进入 resolveDependencies，返回 XNU 定义的 kOSKextReturnDependencies。没有执行映射检查后的启动回调。完整组则先后观察到以下事件。

1. OSKext::start 检查映射，进入 OSRuntimeInitializeCPP。
2. probe_start 收到预期的 kmod_info 指针，第二个参数为空。入口的返回地址指向 OSKext 启动调用的下一条指令。
3. 从 mach_absolute_time 返回时，观察到非零时钟值。报告只保存布尔结果。
4. 启动函数返回 0，随后显式加载请求也返回 0。两次均未调用停止函数。

## 构建与观测范围

- [实验扩展](../tools/xnu/start_probe.c)使用本地 XNU 和 SDK 头文件编译为 ARM64e 目标文件。代码区为 68 字节，只有一个外部函数引用。无设备访问、服务或驱动匹配声明。
- [构建器](../tools/xnu/probe_build.py)在独立输出目录编译 libsa/bootstrap.cpp 的副本，增加一次请求 org.t970lab.StartProbe 的普通 OSKext 加载调用，并通过小函数记录 OSReturn。此处由测试内核主动请求加载，未验证自动发现。保留 XNU 的依赖、映射和初始化检查。既有源文件与 v0.22 产物保持不变。
- [集合封装](../lab_fileset.py)为头部、只读常量、代码和可写数据分别预留 16 KiB。内核与扩展共享根段映射，每个成员有独立头部。文件中显式保留原来零填充的区域，保持文件和虚拟地址之间的对应关系。
- [模块链接与观测](../lab_module.py)只支持这个目标文件的固定结构。它将唯一的分支重定位解析到内核导出的时钟函数，重新读取成品并反算分支目标。两个回调沿用编译器生成的认证属性。集合包含 116,551 项链式重定位，其中 43,051 项带认证信息。两个新增目标分别是启动与停止函数，未实测卸载。
- [报告校验](../module_check.py)将四次独立启动的输入摘要、事件顺序、参数、回调返回值、依赖错误码和停止点一起核对。OSKext::load 可能因依赖而多次进入，因此单纯统计其调用次数不足以证明实验扩展已启动。

这次构建仍有交叉 SDK 搜索路径、上游 C++ 头文件和编译选项警告。对照内核能逐字节复现，两组均保持默认内核自检，每次观察到 19 个自检入口，整体返回 0。实验不含来自恢复包的可执行扩展。所有启动最终仍在 trust_cache_runtime_init 因 Image4 接口不可用而停止，尚未进入驱动匹配、BSD 或 macOS 用户空间。

## Linux 复现

沿用 [v0.22 的工具链和私有输入](fileset-0.22.md)，包括 v0.19 构建目录与固定版本的 XnuPrelink 读取器。使用新输出目录。实验只在本地内存和临时 ESP 中组合启动镜像。未使用 GitHub Actions、连接真实设备或写入固件。

```bash
set -eu
work=out/xnu
dest=out/module-0.23
mkdir "$dest"
python3 -B tools/xnu/kc_link.py --member --probe --work "$work" \
  --root "$work/provider-check" --build out/provider-0.19/build.json \
  --out "$dest/linked" --json "$dest/link.json"
for mode in ready missing; do
  for tag in first repeat; do
    python3 -B linked_boot.py --work "$work" --case scaled --extensions \
      --kernel "$dest/linked/member.macho" --fileset-prelink out/extension-review/prelink \
      --probe-link "$dest/link.json" --probe-mode "$mode" \
      --json "$dest/$mode-$tag.json"
  done
done
python3 -B module_check.py "$dest" > "$dest/summary.json"
python3 -B -m unittest discover -s tests -p test_module.py -v
```

默认离线测试使用已提交的观测记录。若持有本次精确样本，设置 T970_TEST_MODULE 指向 dest，T970_TEST_EXTENSIONS 指向含 prelink 的目录，还可重新封装并逐项复核原内核和新增的两个重定位位置。重建时编译器、路径或时间戳变化可能导致摘要不同。固定调用点不匹配时，跟踪器会停止。

下一步可使用两个自编译实验扩展，分别提供和消费一个简单接口，验证跨成员符号解析、依赖加载顺序和提供方启动失败时的行为。此项验证仍与实际平板外设支持、Apple 扩展兼容性分开。
