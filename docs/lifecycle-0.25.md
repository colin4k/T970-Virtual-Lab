# v0.25 · XNU 如何重试启动失败的扩展

在本次云端 QEMU 实验中，StartProbe 的启动回调返回 5 后，XNU 仍能查到它，且报告已加载、C++ 初始化标志已设置、尚未启动。再次请求同一扩展，XNU 重新调用启动函数。一次成功后，再次请求只返回成功，不会重复执行该回调。它所依赖的 TickSource 在每次冷启动中都只启动一次。

[八次冷启动汇总](../reports/lifecycle-0.25/summary.json) · [构建摘要](../reports/lifecycle-0.25/link.json) · [测试记录](../reports/tests-0.25.txt)

## 实验设计与结果

沿用 [v0.24 双扩展集合](duo-0.24.md)。实验内核在 loadKernelExternalComponents 返回后同步请求 StartProbe、TickSource、StartProbe、StartProbe、TickSource。每次启动都包含三个调用方请求、两个提供方请求。首次请求前和每次请求后都独立查询两个扩展的状态，共得到 48 组快照。登记和启动阶段均未连接平板。

StartProbe 每次执行启动回调时都先调用 TickSource 的 t970_adjust(970)，确认返回 993。接着读取私有倒计数。若值大于 1，减一后返回 5。若值为 1，返回 0。每个初值各做两次独立冷启动。下表只列三次对 StartProbe 的请求，另两次 TickSource 请求始终返回 0。

| 初值 | 回调读数 | 第一次请求 | 第二次请求 | 第三次请求 | 记录 |
| ---: | --- | --- | --- | --- | --- |
| 1 | 1 | 启动成功 | 已启动 | 已启动 | [首次](../reports/lifecycle-0.25/attempt1-first.json) · [复测](../reports/lifecycle-0.25/attempt1-repeat.json) |
| 2 | 2、1 | 失败 | 启动成功 | 已启动 | [首次](../reports/lifecycle-0.25/attempt2-first.json) · [复测](../reports/lifecycle-0.25/attempt2-repeat.json) |
| 3 | 3、2、1 | 失败 | 失败 | 启动成功 | [首次](../reports/lifecycle-0.25/attempt3-first.json) · [复测](../reports/lifecycle-0.25/attempt3-repeat.json) |
| 4 | 4、3、2 | 失败 | 失败 | 失败 | [首次](../reports/lifecycle-0.25/attempt4-first.json) · [复测](../reports/lifecycle-0.25/attempt4-repeat.json) |

“启动成功”表示回调与加载 API 都返回 0。“已启动”表示 API 返回 0，未出现新的启动回调。“失败”表示回调返回 5，加载 API 返回 0xdc008017，即本地 XNU 的 kOSKextReturnStartStopError。初值 4 的实验到第三次调用方请求就结束了，未测第四次请求。八次启动合计有 24 次调用方请求、18 次调用方启动回调、12 次失败和 6 次回调成功。余下 6 次请求直接返回成功。没有观察到停止回调。

## 如何判读状态

[内核侧观察代码](../tools/xnu/lifecycle.inc)只用于私有构建目录中的 bootstrap.cpp 副本。每次调用 OSKext::lookupKextWithIdentifier 重新取得对象，读取 isLoaded、isStarted 和 isCPPInitialized。快照的四列分别是请求序号、目标编号、StartProbe 状态、TickSource 状态。目标编号 0 表示初始快照，1 表示 StartProbe，2 表示 TickSource。

| 状态值 | 查得到 | 已加载 | 已启动 | C++ 已初始化 |
| ---: | --- | --- | --- | --- |
| 1 | 是 | 否 | 否 | 否 |
| 11 | 是 | 是 | 否 | 是 |
| 15 | 是 | 是 | 是 | 是 |

初值 3 的 StartProbe 状态依次为 1、11、11、11、15、15。对照三个倒计数读数，可以确认第一次和第二次失败留下的写入在后续尝试中仍然可见。该结果不足以证明所有内存始终保持不变，也未测试跨重启持久化。

这个行为与本地 XNU 的下列函数一致。

- libkern/c++/OSKext.cpp 中的 OSKext::load 发现扩展已加载时进入 loaded 分支。尚未启动的可执行扩展仍会尝试 start。
- OSKext::start 只在启动成功时设置 started。启动失败时，OSKext::load 向上层报告启动错误。
- libkern/c++/OSRuntime.cpp 中的 OSRuntimeInitializeCPP 发现初始化标志已设置时可直接返回成功。再次进入该函数不能证明构造函数再次运行。这里的两个 C 实验扩展没有 C++ 构造函数。

这组结果对驱动开发的直接影响是，启动函数需要处理上一次失败留下的状态。后续驱动实验应检查重复登记、资源释放以及部分初始化后重试的行为。

## 验证方法

- [实验回调](../tools/xnu/start_probe.c)使用静态可写计数器。[封装器](../lifecycle.py)限定 clang 生成的三条数据重定位指令，重新读取成品并反算页地址。跟踪器在条件分支两侧的基本块入口读取 W9，分别记录成功与失败路径。
- [重建测试](../tests/test_lifecycle.py)核对每个成品中调用方的 16 字节 UUID 和 4 字节计数器。仅归一化这两个字段后，四份集合逐字节相同。重建测试还检查了原有重定位和四个带认证信息的回调位置。
- [校验器](../lifecycle_check.py)按每个请求核对回调顺序、参数、读数、API 结果与状态变化。继续验证 v0.24 观察到的五次摘要写入异常及其返回。重复使用观测编号、篡改计数、状态或回调顺序都会使测试失败。
- 八次启动均保留默认自检，每次观察到 19 个入口，自检整体返回 0。交叉编译环境仍有 SDK 搜索路径、上游头文件和未使用选项警告。对照内核与基准文件一致。未发布私有二进制、寄存器转储或原始跟踪。

## Linux 复现

使用 v0.24 的固定工具链、私有输入和本地 QEMU。在仓库根目录运行，使用尚未存在的输出目录。

```bash
set -eu
work=out/xnu
dest=out/lifecycle-0.25
mkdir "$dest"
python3 -B tools/xnu/kc_link.py --member --probe --duo --lifecycle \
  --work "$work" --root "$work/provider-check" \
  --build reports/provider-0.19/build.json \
  --out "$dest/linked" --json "$dest/link.json"
for mode in attempt1 attempt2 attempt3 attempt4; do
  for tag in first repeat; do
    python3 -B linked_boot.py --work "$work" --case scaled --extensions \
      --kernel "$dest/linked/member.macho" --fileset-prelink out/extension-review/prelink \
      --probe-link "$dest/link.json" --probe-mode "$mode" \
      --json "$dest/$mode-$tag.json"
  done
done
python3 -B lifecycle_check.py "$dest" > "$dest/summary.json"
python3 -B -m unittest discover -s tests -p test_lifecycle.py -v
```

默认单元测试读取已提交的记录。持有与报告完全一致的样本时，设置 T970_TEST_LIFECYCLE 指向 dest，T970_TEST_EXTENSIONS 指向含 prelink 的目录，可额外运行重建测试。编译器、路径或布局变化可能影响摘要和固定指令位置。

## 当前边界

这些结果只适用于实验内核显式请求的两个自编译扩展。所有启动最终均停在 trust_cache_runtime_init，原因为 Image4 接口不可用。还未验证卸载、自动匹配、真实外设、Apple 原生扩展或 macOS 用户空间。测试在云端 Linux 上运行，未使用 GitHub Actions，未接入 USB 或刷写设备。

## 下一步可观测的 IOKit 行为

本次固定内核的源码提供了一个能在当前停止点之前验证的问题。iokit/Kernel/IOStartIOKit.cpp 把扩展登记安排在 InitIOKit 内，稍后还有独立的 StartIOKitMatching 入口。libsa/bootstrap.cpp 的 readStartupExtensions 在读取内建描述后调用 OSKext::sendAllKextPersonalitiesToCatalog。libkern/c++/OSKext.cpp 中的单扩展和批量发布路径都可以调用 IOCatalogue::addDrivers。iokit/IOKit/IOCatalogue.h 还提供按字典查询的 findDrivers 接口。

可为实验扩展声明独有、没有硬件实例的 IOProviderClass，用同一个字典在首次加载前、失败后、重试成功后和批量发布后查询目录。比较返回条数及发布者，检查加载重试会不会重复登记。同步记录是否进入 StartIOKitMatching，单独报告目录可见性与实际设备匹配。本版本没有加入这条声明，上述为待验证假设。
