# T970 Virtual Lab 研发交接手册

2027-01-01 · 研究里程碑 v0.27 · 面向接手项目的工程师和 AI Agent

[项目仓库](https://github.com/colin4k/T970-Virtual-Lab) · [代码快照 4a9bdbf](https://github.com/colin4k/T970-Virtual-Lab/tree/4a9bdbfcee3afe9749b00980b8b1be0a62707c54) · [当前实验](image4-0.27.md) · [对照组](../reports/image4-0.27/controls.json) · [早期注册组](../reports/image4-0.27/early.json) · [测试记录](../reports/tests-0.27.txt)

## 1. 接手前先看这里

**本地链接的 ARM64e XNU 已在云端 QEMU 中进入静态信任缓存加载。** AppleImage4 和 AppleMobileFileIntegrity（AMFI）均调用各自的接口注册函数，并返回到扩展调用方。完整配置下，六个扩展启动回调返回值均为 0。随后依次观察到 `_trust_cache_runtime_init` 与 `_load_static_trust_cache`。当前最远故障在 AMFI 的 `_searchChainForUUID + 0x20`。没有静态信任缓存加载成功的证据。

**下一项任务是核对 TrustCache 可变运行时的 ABI 与存储边界。** 本地头文件只声明一个指针，链接后的下一地址恰好属于锁。故障现场一个寄存器指向该锁，疑似扩展按不同布局读了相邻内存，尚待验证。先看第 7、8 节。不要继续把问题描述为缺少 Image4。显示、触控和真机适配应排在基础启动之后。

| 问题 | 当前答案 | 证据边界 |
| --- | --- | --- |
| 能否离线发现镜像容量溢出 | 能 | 需要已知分区几何与镜像展开大小 |
| 能否重现 DTBO 失败后停止 | 能 | 人工注入错误码，只回滚内存模型 |
| 是否执行了真实 XNU 代码 | 是 | Linux 云主机上的 QEMU TCG、定制内核和实验设备树 |
| Image4 是否注册成功 | 是 | 表地址、返回地址、返回点、扩展启动返回值和下游执行均已确认 |
| AMFI 是否注册成功 | 早期注册组成功 | 仅加载扩展的对照组仍提示接口缺失 |
| 静态信任缓存是否可用 | 未验证成功 | 加载期间发生异常 |
| IOKit 是否已工作 | 早期初始化、扩展和目录实验已完成一部分 | 未观察到完整启动路径进入 StartIOKitMatching |
| 是否到达 BSD、launchd 或桌面 | 没有 | 未启动 macOS 用户空间 |
| 能否预测真机接受刷机包 | 不能 | 未模拟三星签名策略、防回滚、UFS 副本同步和硬件启动链 |

本手册是截至代码快照的状态记录。v0.27 是研究里程碑，`lab.py boards` 当前仍显示 CLI 版本 0.18.0。应按 Git 提交、实验入口和报告目录确定进度。历史文档中的“下一步”和“当前阻塞”仅对当时版本有效。

**阅读路径** 只需定位故障时看第 6–8 节。要恢复环境时看第 4–5 节。评估某个 AP 时看第 2–3 节和 README。分配新任务时看第 8–10 节。

## 2. 用户目标与工作约定

用户希望在构建针对三星 Galaxy Tab S7+ Wi-Fi（SM-T970，gts7xlwifi，SM8250）的实验包时，先在电脑上暴露问题，减少真机刷写失败。长期目标是验证 UniXNU 启动路径以及 macOS 移植可行性。固件、加载器、内核、用户空间、硬件五个环节需要各自的验收证据。

- 主项目为 `colin4k/T970-Virtual-Lab`。代码、研究文档和脱敏报告提交至该仓库，目前沿用 `main`。推送前核对远端基线，保留其他人的工作，避免强推。
- 用户明确要求在云端直接测试，**不使用 GitHub Actions**。现有提交带 `[skip ci]`。不要新增或调度工作流。
- 用户使用 Apple 芯片 Mac。可提供 macOS 离线命令。本批完整启动证据来自 Linux TCG，未复测 HVF。
- 本项目只做虚拟实验。不要连接 USB、写物理磁盘或 PIT、重启平板、刷机或尝试解锁。用户此前对真机恢复风险的授权属于另一项任务。
- 不提交固件、组合内核、SDK、私有密钥、设备 PIT、序列号、完整寄存器转储或设备树随机种子。日志公开前检查设备标识及宿主路径。构建树会执行其中记录的命令，只使用可信输入。
- 用中文汇报。明确区分函数入口、返回、返回值、下一停止点、是否涉及真机。注册成功、扩展启动、内容信任验证和操作系统启动各有独立标准。

## 3. 总体架构与仓库导航

### 3.1 固件预检链路

[lab.py](../lab.py) 是通用 CLI，[inventory.py](../inventory.py) 和 [model.py](../model.py) 处理参考资料、候选映射与模拟事件。[设计说明](design.md) 记录了最初边界。固件输入与虚拟机启动输入是独立路径。三星 AP 不会被当作 EFI 系统盘。

| 依赖与锁定版本 | 使用内容 | 尚未覆盖 |
| --- | --- | --- |
| [OdinMac](https://github.com/colin4k/OdinMac/tree/71a8b4779680b3c453fd839e18594edc29891449) | PIT、归档 MD5、镜像测量与摘要 | 不启动 Heimdall、samloader-rs、CDC 或 Python 串口会话 |
| [UniXNU-gts7xlwifi](https://github.com/rui12366B/UniXNU-gts7xlwifi/tree/c7e2944c15122790c0bf8bcef392e2e7f3686793) | 板级配置、DTS、三簇及固件入口约定 | 未实现 SM8250 行为等价虚拟板 |
| [UniXNU-qemu](https://github.com/xVanTuring/UniXNU-qemu/tree/bd9c4a84cb8917aa58fe411689d0264d1c5473b7) | virt、GICv3、EFI、VirtIO 与启动配置参考 | 不代表平板或 Apple 平台的全部外设 |

提交与文件标识见 [sources.json](../sources.json)。[DVK5](../profiles/DVK5.json) 与 [DWB2](../profiles/DWB2.json) 各有 87 个 CSC PIT 条目及 41 条镜像记录。样本按每块 4,096 字节评估已知固定容量。USERDATA 的 block_count 为零，容量保留未知。XBL 候选 ID 为 38、40，XBL_CONFIG 为 39、41。file_offset 差异不能证明真实 UFS 路由。相同内容的两份 VBMETA 在回放中合并，摘要不同必须停止。

真机曾在 PIT 和前置分区报告写入、SUPER 完成之后，遇到 DTBO 的 FAIL! Auth，错误码 -5。该日志不能单独确定签名、镜像处理或引导状态中的具体原因。模拟回放只验证前序事件、失败位置、停止后续写入及内存状态恢复。激活错误 -45 属于另一问题。

[跨布局对照](../reports/dwb2-to-dvk5.json)使用港版 DWB2 镜像和国行 DVK5 布局。SUPER 展开 10,171,187,200 字节，容量 9,961,472,000 字节。PRISM 展开 1,415,577,600 字节，容量 943,718,400 字节。两项均超限。此结论不能证明重新分区或回刷国行安全。

### 3.2 加载器和内核链路

[boards.py](../boards.py) 管理板型、ESP 和虚拟机调用。[板型配置](../profiles/boards.json) 中的上游 QEMU 默认值为 4 vCPU、6,144 MiB、4,096 MiB 窗口、192 MiB ESP、driver 模式。平板参考值为 8,192 MiB 地址跨度、640 MiB 自有窗口、512 MiB ESP、firmware 模式。640 MiB 描述交接窗口。当前启动实验使用 QEMU virt、8 个 Cortex-A710 虚拟 CPU、19.2 MHz 计数器和 640 MiB 窗口。该配置不能证明物理内存、CPU 微架构或外设等价。

1. [guest/probe.zig](../guest/probe.zig) 的最小 EFI 探针读虚拟盘目录和 BOOT、DTBO 头部。负例破坏虚拟首块。这里没有执行完整 Android 系统。
2. [handoff.py](../handoff.py) 与 EFI 脚本验证 UniXNU、DarwinBoot、Mach-O、Apple Device Tree（ADT）和启动参数交接。ESP 为临时实验目录。
3. [native.py](../native.py) 等精简阶段探针针对单个机制。它们的内部观测不能直接套用到完整内核。
4. [linked_boot.py](../linked_boot.py) 提供完整内核入口校验、启动环境、QEMU 跟踪和帧解析。共用部分拆为 `launch` 与 `read_frames`。Image4 实验的 `through_faults=True` 只影响主机采集停止时机，让客户机正常处理可恢复的访存异常。
5. [lab_fileset.py](../lab_fileset.py) 处理集合段、头部和链式重定位。[lab_module.py](../lab_module.py)、[lifecycle.py](../lifecycle.py) 与 [catalogue_trace.py](../catalogue_trace.py) 负责实验扩展、生命周期与目录观察。
6. [image4_collection.py](../image4_collection.py) 重链接 XNU，组装指定扩展和内核资源。[image4_boot.py](../image4_boot.py) 补充虚拟设备树，观察回调、注册和停止位置。接手优先从这两个文件开始。

## 4. 各阶段成果与证据索引

| 阶段 | 已验证的关键结论 | 优先阅读 |
| --- | --- | --- |
| 0.1 | 固件预检、摘要页回放、UEFI 读盘及故障负例 | [设计](design.md)、[早期云测](cloud-test.md) |
| 0.2–0.3 | UniXNU 和 DarwinBoot 交接到实验 Mach-O，接入平台专家组件 | [交接](handoff-0.2.md)、[PEXPERT](pexpert-0.3.md) |
| 0.4 | 建立 Linux 交叉构建环境，验证 BSD 和 PEXPERT 对象 | [基线](xnu-0.4.md)、[Clang 24](clang24.md) |
| 0.5–0.6 | 八核三簇解析和从核启动，七核对照在 CPU7 上失败 | [OSFMK](osfmk-0.5.md)、[SMP](smp-0.6.md) |
| 0.7–0.9 | 低级入口、高位虚拟地址、arm_init、读取平台时钟 | [汇编入口](native-0.7.md)、[arm_init](arm-init-0.8.md)、[平台](platform-0.9.md) |
| 0.10–0.12 | WFE 返回、启动核和线程、早期时钟初始化 | [WFE](wfe-0.10.md)、[启动核](bootcpu-0.11.md)、[时钟](clock-0.12.md) |
| 0.13–0.17 | 启动表、超时倍率、锁、计时器和 CPUID | [启动表](startup-0.13.md)、[超时](timeouts-0.14.md)、[锁](locks-0.15.md)、[计时器](timers-0.16.md)、[CPUID](cpuid-0.17.md) |
| 0.18 | 完整 XNU 链接，1,091 个 ARM64e 目标文件，进入 InitIOKit | [完整链接](linked-0.18.md)、[构建记录](../reports/build-kernel-0.18.json) |
| 0.19 | 独立提供方实验到达信任缓存初始化，暴露 Image4 缺失 | [提供方](provider-0.19.md) |
| 0.20–0.21 | 旧样本有未解析项，改选 XNU 版本相同的 25F71。三个候选均有 743 个可按名称匹配的内核目标 | [接口检查](extensions-0.20.md)、[样本选择](pairing-0.21.md) |
| 0.22–0.24 | 从单成员集合到无代码扩展、自编译扩展和跨扩展调用 | [集合](fileset-0.22.md)、[单扩展](module-0.23.md)、[依赖](duo-0.24.md) |
| 0.25–0.26 | 启动失败与重试、目录可见性。12 次冷启动、96 次目录观察，尚未完成设备匹配 | [生命周期](lifecycle-0.25.md)、[目录实验](catalogue-0.26.md) |
| 0.27 | Image4、AMFI 注册返回，进入静态信任缓存加载 | [实验](image4-0.27.md)、[对照](../reports/image4-0.27/controls.json)、[最新进度](../reports/image4-0.27/early.json) |

保留精简镜像、完整独立内核、纯实验集合与真实扩展集合四条验证路径。完整集合发生故障时，可以反向用小实验定位加载器、链接、重定位、依赖或接口问题。

## 5. 恢复研发环境

### 5.1 仅靠 Git 检出可以完成的检查

以下命令从仓库根目录执行。如果主分支已有新工作，可在单独工作树复核旧提交，避免覆盖后来变更。

```bash
git clone https://github.com/colin4k/T970-Virtual-Lab.git
cd T970-Virtual-Lab
git status -sb
git log -5 --oneline
git show -s --format='%H %s' 4a9bdbfcee3afe9749b00980b8b1be0a62707c54
python3 --version
python3 -B lab.py boards
python3 -B lab.py replay
python3 -B lab.py replay --fail-at DTBO
python3 -B lab.py --layout DVK5 replay --source DWB2 || test "$?" -eq 2
python3 -B -m unittest discover -s tests -p test_image4.py -v
python3 -B -m unittest discover -s tests -v
ruff check .
ruff format --check .
```

使用 Python 3.11 或更高版本。交叉布局命令预期退出码 2，并报告 SUPER、PRISM。默认测试发现 186 项，151 项通过、35 项依环境跳过。另以本地构建输入重跑 linked_boot、fileset、provider、catalogue 四组，共 25 项全部通过，两组有重叠。Image4 套件共 8 项，覆盖分支边界、链式指针、错误输入、跟踪缺失、注册实参、设备树、对照组和早期策略结果。读取存档的测试不等于重新执行 QEMU。Ruff 检查与格式验证均通过。

### 5.2 工具与固定源码

| 输入 | 版本或定位 | 说明 |
| --- | --- | --- |
| Linux x86_64、QEMU TCG、EDK II | QEMU 10.0.13，宿主依赖见 [v0.2](handoff-0.2.md) | 设置 T970_EFI，不依赖 KVM 或 HVF |
| LLVM、Clang、ld64、SDK | 宿主 LLVM 19，定制 Clang 24、固定的 cctools 和头文件 | Apple 专用内建函数和指针认证语义要实编译验证 |
| UniXNU 核心 | `259c9acd044f58fecffc9ff9d530de89bfdf34a5` | [工具链锁](../tools/xnu/inputs.lock)，与 [EFI 输入锁](../tools/inputs.lock) 分开 |
| XNU | `ac9718fb1af618d5ce8678d0dc6e8a58f252216f`，12377.121.6 | DEVELOPMENT_ARM64_BCM2837，编译选项涉及 OSX，Mach-O 构建平台仍为 iOS |
| XnuPrelink | `0ac4483f0ae82dda136c6fb831e43ddeb7924c30` | 复用固定读取器，未调用上游完整二进制重写流程 |
| lzfse | `e634ca58b4821d9f3d560cdc6df5dec02ffc93fd` | 提取输入时需要 |
| Apple 25F71 VMA2 | [macos265.py](../tools/xnu/macos265.py)，macOS 26.5，Darwin 25.5.0 | 解压 SHA-256 为 `9fcf2b2caaf39798f49929139013242b41256abc8b6960bd07ce999497833e73` |

VMA2 与本地内核源码版本相同，不能据此推定 ABI 相同。选它的主要原因是依赖闭包覆盖相同、样本较小。mac13g 与 mac17j 目前只有静态对照。不要套用旧 26C5035r 的初始化地址。

### 5.3 可信构建树和重建顺序

云端临时机器随时可能回收。以下目录是仓库相对路径示例。本次使用已有工具链和构建树复核链接、集合与 QEMU，没有从空操作系统逐条重跑历史安装。

| 目录 | 需要的内容 |
| --- | --- |
| `out/xnu/core` | UniXNU 源码、脚本、CHRP 编码器和早期策略补丁 |
| `out/xnu/local`、`out/xnu/sdk` | 交叉编译工具、链接器、导出头和库 |
| `out/xnu/xnu-kernel` | 匹配的 XNU 源码。外部 TrustCache 头版本需单独核对 |
| `out/xnu/ios-obj-kernel/DEVELOPMENT_ARM64_BCM2837` | 原始 link.filelist、.LDFLAGS、链接归档记录、目标文件和 OSKext.cpo.json |
| `out/xnu/running` | ESP、manifest.json、build-info.json、clock.adt |
| `out/extension-review/prelink` | 固定版 kc_image.py 与 fileset_names.py |
| `out/pairing-0.21/verify/vma2` | 私有 kernelcache.decompressed 和获取时的核验记录 |

1. 参照 [v0.2](handoff-0.2.md) 和 [v0.3](pexpert-0.3.md) 准备 EFI、DarwinBoot 和 PEXPERT。先通过 handoff 正负例。
2. 参照 [v0.4](xnu-0.4.md) 和 [Clang 24](clang24.md) 准备宿主依赖。典型顺序为 bootstrap.py 的 fetch、host、prepare、compiler、headers、libs。构建路径不含空格。共用 SDK 的任务顺序执行。编译记录含绝对路径，直接搬移目录可能失效。
3. 按 [v0.17](cpuid-0.17.md) 与 [v0.18](linked-0.18.md) 准备 running 和内核对象。基础对象目录需要独立内核选项，即 `XNU_KERNEL_CHAINED_FIXUPS=0` 的构建。v0.27 再为成员生成 chained fixups。不要直接拿单个 chained 可执行文件当作完整集合启动。
4. 仅在比较早期提供方时重建 [v0.19](provider-0.19.md)。v0.27 使用原始内核对象和扩展自带的 corecrypto，不额外链接静态提供方。
5. 按 [v0.20](extensions-0.20.md) 获取固定读取器与 lzfse。按 [v0.21](pairing-0.21.md) 使用 `tools/xnu/fetch_25f71.py` 提取匹配版本，支持本地恢复包。有匹配的解压文件即可直接进入下一步。
6. LLVM、中间目标、私有输入和临时 ESP 都需要磁盘空间。先核对可用空间，构建目录不要提交。各阶段文档包含故意失败的历史对照，无须把所有旧实验强行串成一条命令。

### 5.4 已有可信构建树时的最短复现路径

```bash
set -eu
export PATH="/usr/lib/llvm-19/bin:$PATH"
export T970_EFI=/usr/share/qemu-efi-aarch64/QEMU_EFI.fd
work=out/xnu
prelink=out/extension-review/prelink
cache=out/pairing-0.21/verify/vma2/kernelcache.decompressed
base="$work/ios-obj-kernel/DEVELOPMENT_ARM64_BCM2837"
for f in "$base/.LDFLAGS" "$base/link.filelist" \
  "$base/libkern/DEVELOPMENT/OSKext.cpo.json" \
  "$work/running/clock.adt" "$work/running/manifest.json" \
  "$prelink/kc_image.py" "$prelink/fileset_names.py" "$cache" "$T970_EFI"
do
  test -s "$f" || { echo "missing $f"; exit 1; }
done
sha256sum "$cache"
mkdir -p results
dest=$(mktemp -d results/image4.XXXXXXXX)
set -- --work "$work" --prelink "$prelink" --cache "$cache"
python3 -B image4_boot.py "$@" --json "$dest/controls.json"
python3 -B image4_boot.py "$@" --early-amfi --json "$dest/early.json"
echo "$dest"
```

第一条实验默认七次冷启动。第二条在临时目录重编 OSKext，再执行两次冷启动。只复核最远位置时运行 `--early-amfi --stage model`，输出至新 JSON 文件。编译有第三方源码警告和 SDK 搜索路径警告，最终链接成功。未知停止或超时会导致程序退出，另存本地标准输出和错误输出。当前实现等选中阶段全部完成才写入结果，迭代时单阶段更省时。

本轮七个对照由三次分组运行合并，两次早期注册观察复用了同一份独立编译的新内核成员。组内先比较构建摘要。命令默认分别使用临时目录，源码路径差异可影响内核摘要。比较结果要同时核对固定输入、段边界、事件顺序、返回值和停止原因。


## 6. v0.27 的实现决策与证据

### 6.1 为什么前几轮停在 Image4

v0.21 已经证明部分符号能对上，v0.22–0.26 已经证明本地集合、合成扩展及依赖加载路径可以执行。这些实验没有把原版 AppleImage4 和所需依赖放进启动集合。此次再次用旧单成员镜像做回归，仍然得到 `image4-unavailable`。不能只改日志分类或加入一个同名符号来解决该问题。

当前集合由一个本地 XNU 成员、六个可执行扩展和七个内核资源记录组成。13 条预链接字典记录均返回初始化成功。六个扩展依次为 corecrypto、CoreTrust、IOCryptoAcceleratorFamily、AppleImage4、CoreAnalyticsFamily、AppleMobileFileIntegrity。此处描述完整配置的启动顺序，依赖遍历的字典顺序可能不同。

- 固定输入内核与本地内核的链式指针目标按可见符号唯一匹配。v0.21 的 743 是不同内核目标数。v0.27 的 357 是为直接分支安装的不同跳转位置数。12,677 是扩展链式重定位位置数。本次本地内核自身有 115,583 个重定位位置。这些统计不能相加得到函数总数。
- 链接器在保留窗口中安排本地内核，扩展之间的相对位置不变，原始可执行字节不变。对每处直接分支检查目标与范围。两处相同的内嵌常量表中有看似分支的字，按固定输入的窗口摘要识别。换输入必须重新审计。
- 首次布局让扩展分布在本地内核代码的两侧，OSKext 报告页面缺少物理映射。检查 arm_vm_init.c 后，将后段 RX 预留区计入本地代码映射，并放到 __KLD 之前。保留页保护验证。构建时拒绝不符合预期的根段权限、地址重叠和漂移。
- 对比扩展代码及现有完整性字段，复核链式重定位目标、认证参数和跳转位置。上述检查针对组装过程。运行到注册函数不能证明整包签名已获 Apple 或三星验证。
- 本地实验沿用 `t970lab=970 -noprogress ml-timeout-global-scale=100`。每次重新生成 256 字节随机种子。未构造生产设备身份、设备证书或信任结果。

### 6.2 九次留档冷启动

| 组 | 次数 | 与前一配置的差异 | 停止原因或最后证据 |
| --- | ---: | --- | --- |
| base | 1 | 固定六个扩展，scaled 设备树 | 注册已返回，AppleImage4 找不到 product |
| product | 1 | 新增空的 /product | 缺少 /chosen/manifest-properties |
| manifest | 1 | 新增上述空节点 | 读 IOKit 节点时访问空地址，不能由此断定缺少具体哪项属性 |
| options | 1 | 新增 /options | ConfigureIOKit 更早失败，创建 CHRP 处理器失败，尚未注册 Image4 |
| nvram | 1 | UniXNU 空白易失 CHRP bank | 已注册 Image4，哈希算法名不可用 |
| sha384 | 2 | /chosen/crypto-hash-method 使用 sha2-384 | 六个扩展启动回调都返回 0。进入运行时初始化，提示 AMFI 接口缺失 |
| early + sha384 | 1 | 加载器接入上游早期策略注册逻辑 | AMFI 注册已返回，缺少根节点的 model 属性 |
| early + model | 1 | 仅新增根属性 model，值为 qemu-entry-fixture | 进入静态信任缓存加载，AMFI 搜索链时发生数据访问异常 |

实验记录中的 `registered` 表示观察到 Image4 注册调用返回，`image4_started` 表示扩展的启动回调返回 0。检查 `events` 中的 `amfi_policy`、`_amfi_interface_register` 和 `amfi.return` 才能判断 AMFI 早期注册路径。只看 `results` 中 AMFI 的 0 会误判。两次 sha384 对照的结构化结果相同。

### 6.3 可核对的构建标识

| 产物 | SHA-256 |
| --- | --- |
| 对照内核成员 | `210b4f736afceebe8db67caeab102557e5c63306e27e9a65b051288f05eeb629` |
| 对照集合 | `4e54ee5a43fc47e34809d1b6f274f0e4a1db31c51a8869b1c147b0ffc7af357d` |
| 早期注册内核成员 | `e614db2546c51426586c662d51da773adbc36313f02457321f619a766e69332c` |
| 早期注册集合 | `2bd8f644f2268f5f8947e0165f48a04c05f2fc99e14e7ea89bb8bf534a86ecbb` |

这两份集合本地组装后均为 73,334,784 字节。仓库只有构建逻辑和摘要。两份集合的差别包括本地 OSKext 编译单元和 AMFI 的早期注册元数据。所用补丁来自固定 UniXNU 的 `patches/xnu-12377/native-security-init.patch`，通过原扩展的 `_amfi_register_mac_policy` 入口进行注册。未把另一版本的固定地址套用过来。

## 7. 当前故障与定位依据

### 7.1 可证实的最远路径

完整实验最后顺序为 AppleImage4 注册返回、AppleImage4 启动返回 0、CoreAnalyticsFamily 和 AMFI 启动返回 0、AMFI 策略注册入口、AMFI 接口注册返回、信任缓存运行时初始化、静态信任缓存加载、内核 panic。没有看到静态缓存加载函数成功返回或 IOKit 正式匹配入口。

本次运行的诊断摘录如下。仓库的结构化报告只记录归类与事件。原始 QEMU trace 未提交。下面是从本地 trace、符号表和 C 头文件提取的定位依据，重建时按符号重新求值。

| 观察 | 本次结果 | 解释 |
| --- | --- | --- |
| 异常类型 | ESR 0x96000005，FAR 0x33000009 | 数据访问异常。该地址不能当作有效链表节点继续使用 |
| 指令位置 | ELR 0xfffffff00846b5fc，距集合基址 0x14675fc | 原版 AMFI 的 _searchChainForUUID 加 0x20 |
| 入口数据 | 异常帧 X0 与 X19 均为 0x33000000 | 与 FAR 差 9 字节，尚需验证数据来源 |
| 相关地址 | X9 等于 0xfffffff00a637590 | 该构建链接图中对应 _trust_cache_rt_lock |
| 本地存储起点 | _trust_cache_mut_rt_storage 在 0xfffffff00a637588 | 与锁起点相差 8 字节 |
| 头文件 | XNU 树中 EXTERNAL_HEADERS/TrustCache/Types.h | TrustCacheMutableRuntime_t 仅有一个 loadableTCHead 指针 |

### 7.2 待证假设

最高优先级假设是可变运行时对象太小。若当前 AMFI 需要第二个链表头，本地头文件只声明一个指针，第二次读取可能落到相邻锁对象。**现阶段仅能证明地址邻接和故障现场的数值关系。** 还没有证明从哪个字段加载了 X0，也没有证明扩大对象一定能让静态缓存初始化成功。

固定 UniXNU 源码内已有 `patches/xnu-12377/trustcache-runtime-layout.patch`，其注释提到旧头文件只有一条链而新 AMFI 使用两条链。当前版本还未应用该补丁。它可作为布局兼容性实验的候选。补丁存在本身不能证明它适合当前构建。其他可能性包括本地头文件与实际编译依赖不同、初始化顺序不一致、缓存输入缺失、服务表或其他 ABI 字段不兼容。

下一轮需分别检查以下来源。

- 本地 XNU 的 `bsd/kern/kern_trustcache.c` 有多种编译配置实现。按实际目标文件预处理结果确认生效分支，不要只看首次出现的同名函数。
- `EXTERNAL_HEADERS/TrustCache/Types.h`、`API.h`、目标文件的依赖记录及导出头路径。先确定编译器最终选择了哪份头文件。
- 当前成员的符号表、扩展函数边界、重定位表和异常帧。若更换布局，禁止沿用旧的本地内核绝对地址。
- DarwinBoot 提供给客户机的 TrustCache 数据、大小、来源和生命周期。占位符只能证明加载器保留了某个接口，不能证明有可验证的静态缓存。

## 8. 下一轮工作单

### P0 · 复现和验证内存布局

建议里程碑为 v0.28。先完成以下小范围诊断，保留未改组作为基线。

1. 在未改动的 v0.27 和固定 VMA2 上复跑 early + model。检查六次启动回调的返回值、两个注册返回点、信任缓存两个入口及首个故障。若错误提前发生，先排除构建、加载器和设备树漂移。
2. 在不修改客户机状态的条件下，增加对运行时初始化后、静态加载入口、首次链表查询及异常前一处相关取值的观测。只输出字段相对位置、对象边界判断和首个失败类别。不要归档整块内存。
3. 复用该编译单元的实际 Clang 选项，通过独立小对象记录 sizeof、alignof 和 offset。核实可变运行时、其所在对象和下一个符号的相对关系。对比 AMFI 所需布局。若读操作始终在对象内，应撤销越界假设。
4. 如果证据支持 ABI 不匹配，再建立独立的布局候选组。先审查固定上游补丁的适用性，保持原版 AMFI、Image4、corecrypto、缓存内容、策略和错误处理不变。仅在私有源码副本重编涉及的分配单元，记录对象摘要和链接清单的最小差异。避免直接改写仓库外的原始构建树。
5. 同一设备树和加载器下重复基线与候选各至少两次。若候选越过旧故障，增加静态加载返回点，区分正常成功、可信输入缺失、被校验拒绝、崩溃和超时。缺少匹配的合法输入时明确报告，保留拒绝结果。
6. 将新观察写入独立版本目录，保留旧故障报告。不要把删除检查、预设返回值、替换信任数据、吞掉 panic 或任意填充未知结构当作实现。

**验收条件**包括原有九项观察可解释，Image4 与 AMFI 注册未回退，故障是否来自相邻对象有可复核的证据，并能明确区分“旧异常消失”和“缓存被成功加载”。首次触达新函数只说明进度，不等于完成该子系统。

### P1 · 加强证据和回归

- 现有分类器针对固定 25F71 的两个客户机指令偏移。后续可由原始符号计算函数范围，关联取指字节、异常种类和实际调用顺序，降低把其他故障归入同类的机会。
- 新增静态缓存调用返回、加载状态和精简的错误类别。未知停止保留脱敏的阶段证据，避免多阶段任务失败后丢掉前序观察。
- 给每次冷启动加宿主侧独立运行编号，跟踪输入摘要、版本和观察顺序。比较稳定字段时排除随机种子、时间和运行编号。避免把同一份结果复制两次作为重复运行依据。
- 对核心输入增加反例测试，包括错误版本、重复符号、代码区重叠、分支超界、认证字段改变、ADT 结构不符、注册来源错误和异常路径错序。保留有效负例对照。
- 核对 v0.27 之前的测试环境。默认跳过的 35 项需要私有构建物或显式启用。分别报告发现、运行、通过、失败和跳过数。不要用历史测试总数替代本轮实测。

## 9. 后续里程碑与验收边界

以下是建议顺序。除第 4 节明确列出的已完成内容外，均属于后续计划，不承诺具体发布日期。

| 优先级 | 目标与实施建议 | 完成标准 | 需要停止或回退的情况 |
| --- | --- | --- | --- |
| P0 | 第 8 节的 TrustCache 布局实验 | 有正反对照和准确的首次失败分类 | 若访问仍在对象内，重新检查输入及其他 ABI，不继续按原假设改动 |
| P1 | 完善启动观察与可信输入管理 | 能区分实际返回、主动拒绝、异常和超时，实验可以独立重复 | 输入版本、来源或关键校验不明 |
| P2 | 接续 IOKit 匹配实验 | 观察 StartIOKitMatching，分别记录驱动发布、候选匹配、probe、start、服务注册，负例不匹配 | 只有目录条目而无实际服务，不能声称驱动已运行 |
| P3 | 虚拟平台基础服务 | 逐一验证中断、定时器、串口、虚拟块设备和受控关机。每个设备有独立的读写边界和负例 | 需要硬件专属行为时明确标为未模拟 |
| P4 | BSD 和根文件系统 | 首次进入 bsd_init 后跟踪根设备查找、受信任的只读测试介质挂载和第一个用户态进程 | 缺少合法、匹配的系统或缓存素材时记录依赖，不能把模拟响应写成系统启动 |
| P5 | macOS 用户空间可行性 | 单独审查平台 ABI、系统组件、驱动、授权和启动介质。分别保留进程、服务、显示里程碑 | 看到 XNU、串口输出或一个进程均不能直接判为桌面可用 |
| P6 | SM-T970 硬件差距清单 | 按 CPU、内存保留区、GIC、USB、UFS、IOMMU、显示、触控、电源、无线逐项列出虚拟覆盖、证据和未知项 | QEMU 通过不能作为真机写入许可，真实硬件实验另行规划 |

**并行可做的固件工具改进**包括给用户自建 AP 输出相对原包的成员增删、解压尺寸变化、摘要差异、分区候选、覆盖范围和不能判断的项目。以已保存的测试样本验证输入路径和错误处理。不要自动把新包写进设备。模拟升级中断时，应细化部分写入的模型，仍需注明没有模拟设备端签名策略或真实掉电恢复。

**建议的结果格式**如下。新版本独立建目录，不覆盖旧数据。

- `docs/<主题>-0.28.md` 写明假设、输入来源、改变的唯一变量、复核命令、失败样本及局限。
- `reports/<主题>-0.28/` 保留基线、候选和重复组摘要，附版本、启动参数、对象摘要、事件、返回值、停止分类及未覆盖项。
- `tests/test_<主题>.py` 同时覆盖离线报告和可选的私有输入，私有数据缺失时明确跳过。通过构造损坏报告验证检查器能识别乱序、丢失返回和重复样本。
- README 顶部新增里程碑和链接，保留前一版本的历史结论。若改变 CLI 行为，另行处理版本字段和兼容性。

## 10. 可直接交给下一位 Agent 的任务

> 从 colin4k/T970-Virtual-Lab 当前 main 开始。先读本手册、docs/image4-0.27.md、image4_collection.py、image4_boot.py、tests/test_image4.py 和 reports/image4-0.27/early.json。在云端 Linux 直接执行，不用 GitHub Actions，不访问真机。先验证早期 AMFI 加 model 组能复现静态信任缓存加载期间的异常。对照实际编译依赖和链接边界，查证 TrustCacheMutableRuntime_t 的声明与 AMFI 访问是否一致。记录支持和反驳假设的证据。只在证据充分时做隔离的 ABI 兼容实验，保留全部安全和信任校验。不要修改原版扩展代码和校验字段。确认旧故障消失后，分别报告静态加载函数是否返回、返回状态、后续第一处故障。只有获得明确证据后再推进 IOKit 匹配。提交代码、测试和脱敏文档到本仓库，中文汇报提交 SHA、实测环境、已完成项与尚未验证项。

### 接手与收尾清单

- [ ] 核对 Git 远端和工作树。保留他人的未提交变更，按需从单独工作树运行基线。
- [ ] 区分离线检查、历史报告复核、本次冷启动和真实设备结论。若无法获得私有输入，明确写出未运行的实验。
- [ ] 检查构建目录、工具路径和固定版本。确认 arm64e、目标平台、内核版本和输入摘要，避免混用不同代样本。
- [ ] 记录每次实验的单一差异，保留失败前最后成功事件与首个停止位置。对结果可复现性和因果解释分开评分。
- [ ] 完成默认测试、涉及模块的私有输入回归、Ruff、Markdown 链接和 git diff --check。保留跳过数量。
- [ ] 检查 Git 暂存区，只提交本轮代码、测试和脱敏报告。核实远端提交、文件和工作树状态。避免把本地镜像提交号误报为远端提交号。
- [ ] 确认报告没有声称已运行 macOS、完成真机适配或保证可刷写。写明下一步最有价值且证据充分的实验。

**交接结论**　原版 Image4 和 AMFI 注册已返回，当前卡在静态信任缓存查询。先证明故障数据来自何处，再决定是否调整本地 ABI。
