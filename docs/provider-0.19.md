# v0.19 · 在完整 XNU 中验证 CoreCrypto 注册

本轮在云端 Linux 上直接运行 QEMU TCG。虚拟机使用临时只读 ESP，禁用网络。没有使用 GitHub Actions、连接平板或写入固件。实验只验证本地编译组件在这套内核里的初始化和接口调用。

## 为什么要做对照

[v0.18](linked-0.18.md) 的独立内核没有未定义符号，但内核可以通过运行时注册获得回调。SDK 中名为 libcc_kext.a 的归档只有六个 InstrProfiling 对象。XNU 自身定义了 register_crypto_functions，仍需有组件调用它。libkern/crypto/register_crypto.c 中的 g_crypto_funcs 初值为空。osfmk/vm/vm_map_store.c 在 EARLY_BOOT 期间先取上下文长度，再初始化每个 CPU 的上下文。

[本轮对照](../reports/provider-0.19/control.json)与上轮 scaled 路径及停止位置一致。InitIOKit 后，未观察到注册入口，crypto_random_kmem_ctx_size 在偏移 0xc 产生同步异常，FAR 为 0x150。单条异常记录无法确定原因，因此另建带源代码组件的验证内核，保持加载器、启动参数、CPU、内存和设备树生成规则不变。每次运行仍生成独立的随机种子。

## 构建和证据范围

- 以 tools/xnu/inputs.lock 中的 UniXNU 版本为准。使用其 feeds.toml 指定的 ONLYA/corecrypto-2023 快照，提交为 11fba65b12d8830630e248dfa8344caf8b065f26。它来自第三方，未与 Apple 官方发布物做来源认证。归档哈希只标识此次输入。
- [构建工具](../tools/xnu/verify_provider.py)只接受固定 SHA-256 的本地归档。针对归档没有 Git 元数据的情况，改用字节校验和全新目录解包。脚本校验 UniXNU 构建器、适配后脚本、补丁和构建期完整性工具的哈希。使用上游工程的内核 C 目标，未开启汇编。第一次编译用来检测重名，第二次编译只给重名符号加上游指定的命名空间。
- 先按 XNU 的原始顺序链接 1,087 个清单对象和 4 个尾部对象。保留版本 12377.121.6 和库顺序。要求对照镜像的 SHA-256 与现有独立内核相同，再在单独目录编译新对象。只替换清单内唯一的 prng_random.o，追加隔离后的归档。原始对象和内核保持不变。
- 使用 UniXNU 的 source-corecrypto14-bootstrap.patch 在 SYSCTL 最后阶段调用模块启动函数，按上游构建流程填充本地镜像的 POST 完整性字段。保留默认上电自检和失败处理。构建报告里的 runtime_selftests_executed 只描述链接结束时的状态。运行证据单独采集。
- [跟踪器](../provider_trace.py)按本次镜像的符号定位调用点。对三个返回值，要求在调用函数范围内唯一匹配 AArch64 直接调用指令，并在下一条指令处记录返回状态。未观察到返回时写 null。还检查默认模式、19 个内核自检入口的顺序、注册参数是否指向该模块的函数表，以及内存管理代码能否调入模块。只保留状态、路径及停止位置，不保存原始寄存器、随机种子或密钥材料。

## 两次长测的结果

[构建摘要](../reports/provider-0.19/build.json)记录两轮编译均使用 529 个 C 文件，重名从 64 个降至 0。验证镜像为 22,605,392 字节，没有未定义符号。源码准备、编译、重链接和启动在云端分阶段运行。额外对比了构建器适配脚本及解包后的源码树，确认和复现工具生成的输入一致。

[短测](../reports/provider-0.19/short.json)沿用进入内核后 8 秒的窗口，只捕获到 12 个自检入口。另一轮短测捕获到 7 个。两次均未看到返回，不能判定自检失败。验证模式因此改成进入内核后最多观察 75 秒，遇到异常向量或 panic 就提前结束。摘要中的 observation_id 由主机独立生成，只用于检查误复制。

| 检查项 | [第一次](../reports/provider-0.19/first.json) | [第二次](../reports/provider-0.19/repeat.json) |
| --- | --- | --- |
| 默认模式下的内核自检入口 | 19/19 | 19/19 |
| POST、函数表注册、模块启动返回值 | 0、0、0 | 0、0、0 |
| 表指针与组件 kpis 符号 | 一致 | 一致 |
| 模块自身初始化加虚拟内存阶段调用 | 1 + 8 | 1 + 8 |
| Image4 和 AMFI 注册入口次数 | 0、0 | 0、0 |
| 首个 panic | image4-unavailable | image4-unavailable |

9 次回调中，第一次发生在模块返回前。其余 8 次位于 vm_map_store_crypto_init 之后，每次都能看到 XNU 包装函数和组件函数先后进入。随后内核到达 vm_commpage_init、mac_policy_initmach 和 trust_cache_runtime_init。两轮都未再出现 FAR 0x150。结果支持原故障与缺少已注册的组件有关。它只覆盖此次观察到的接口，不能视为实现的安全认证或完整 ABI 验证。

## 下一个阻塞点

两次停机的只读格式字符串地址都是 0xfffffff0070fcda5，内容对应 image4 interface not available。XNU 的 bsd/kern/kern_trustcache.c 在 trust_cache_runtime_init 内先要求 Image4 接口可用，然后才检查 AMFI。libkern/img4/interface.c 中的注册函数负责设置该接口。镜像里能找到两个注册函数，停止前没有观察到它们执行。当前仅证实 Image4 导致本次 panic，AMFI 检查尚未到达。

下一步要核对与这版 XNU 匹配的 Image4 和 AMFI 实现、来源与初始化顺序。此实验未跳过信任检查，也未进入静态信任缓存加载、StartIOKitMatching 或 bsd_init。开发目标仍是 BCM2837 配置的 ARM64e XNU 配合 QEMU 虚拟板和合成设备树。没有验证 SM8250 外设、macOS 用户空间或真机刷写兼容性。

## 本地复核

先按 v0.18 构建运行夹具和 threaded 独立内核，使用相同的 Linux 交叉编译环境。仅在具备相应内部验证使用权限时，提供自行取得并保留原许可文件的上述版本源码归档。程序不会联网下载。使用可信的本机构建目录，工具会执行其中记录的编译和链接命令。新构建需要空闲的 provider-check 目录名和新的摘要路径。

```bash
set -eu
: "${CC14_ARCHIVE:?set CC14_ARCHIVE to the local source tar.gz}"
work=out/xnu
dest=out/provider-0.19
mkdir "$dest"
python3 -B tools/xnu/verify_provider.py --work "$work" \
  --archive "$CC14_ARCHIVE" --json "$dest/build.json"
image="$work/provider-check/trial/internal.macho"
python3 -B linked_boot.py --work "$work" --case scaled --json "$dest/control.json"
for name in first repeat; do
  python3 -B linked_boot.py --work "$work" --case scaled --provider \
    --kernel "$image" --json "$dest/$name.json"
done
python3 -B provider_trace.py "$dest"
python3 -B -m unittest discover -s tests -p test_provider.py -v
```

T970_TEST_PROVIDER 可指向本轮原始验证镜像进行精确哈希与返回地址复核。不同构建路径和工具版本可能产生不同的哈希。源码归档、解包目录、对象、库、完整内核和启动盘均不随仓库分发。
