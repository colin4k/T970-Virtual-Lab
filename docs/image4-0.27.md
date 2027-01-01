# v0.27 · 在虚拟机中注册 AppleImage4

## 判定标准

上一轮在 `trust_cache_runtime_init` 内停于 `image4 interface not available`。本轮要求在一次冷启动中观察到以下事件，单独一次注册调用不能判定成功。

1. XNU 调用 AppleImage4 的启动回调。它调用 `_img4_interface_register`，首参数等于同一集合内 AppleImage4 的 `___interface` 地址。返回地址指向该扩展调用后的下一条指令，并实际执行到这里。
2. OSKext 收回启动回调的返回值 0。其余五项扩展的启动也都返回 0。
3. XNU 进入信任缓存初始化，并执行到 Image4 空指针检查之后。未加早期 AMFI 注册的两次完整配置均在下一项 AMFI 检查处停止。

[七次对照记录](../reports/image4-0.27/controls.json)由三次构建产生。合并前已比对构建信息完全一致。每次冷启动都重新生成随机种子。记录只保留事件、状态、摘要和环境信息，未保存种子、寄存器转储或用户设备信息。

## 如何定位故障

| 累计增加的输入 | 次数 | 实际停止位置 |
| --- | ---: | --- |
| 本地 XNU 与 25F71 扩展，沿用 scaled 设备树 | 1 | AppleImage4 已注册，找不到 /product |
| /product | 1 | 找不到 /chosen/manifest-properties |
| /chosen/manifest-properties | 1 | darwin_read_iokit_node 在地址 0 读取失败 |
| /options | 1 | 更早的 ConfigureIOKit 创建 CHRP 处理器失败 |
| UniXNU 的空白易失 CHRP 存储区 | 1 | AppleImage4 未取得有效的哈希算法名 |
| /chosen/crypto-hash-method 指定 sha2-384 | 2 | AppleImage4 启动成功，到达 AMFI 接口检查 |

空节点只提供命名空间，未填入任何设备证书、信任缓存、清单摘要或安全状态。哈希算法名沿用 UniXNU 的 QEMU 配置选项。虚拟 NVRAM 每次冷启动重新创建。上表第三行依据异常地址和指令所属函数归类，不能仅凭异常断言具体缺少哪一项存储属性。

## 集合与映射

使用 [v0.21](pairing-0.21.md) 固定的 macOS 26.5 25F71 VMA2 输入和本地 XNU 12377.121.6 的原始对象列表，避免同时链接 v0.19 的静态提供方。沿用 XNU 的启动扩展和安全扩展加载流程。13 条记录中有 7 项内核资源和 6 个可执行扩展。六项分别为 IOCryptoAcceleratorFamily、corecrypto、CoreTrust、AppleImage4、CoreAnalyticsFamily、AppleMobileFileIntegrity。

[集合构建器](../image4_collection.py)保留扩展之间的相对位置。在空隙链接本地内核，使用 357 个 AArch64 直接分支跳转到按名称唯一解析的本地定义。原内核的目标地址仅作为跳转位置。两处重复常量会被粗略指令扫描误判为分支，代码核对固定样本和两个相同的 64 字节窗口。验证了内核及扩展代码逐字节一致、已有完整性字段不变、链式重定位回读一致，包括认证参数。此处的内核代码对照物是本轮刚链接的本地内核。二进制一致性不能证明全部 ABI 兼容或 Apple 签名验证通过。

早期试验把扩展分列在内核代码两侧，OSKext 报告页面没有物理映射。检查本地 XNU 的 arm_vm_init.c 发现它只推导一侧的扩展执行范围。当前布局把尾部只读可执行预留区并入内核的执行映射，放在 __KLD 之前。保留 OSKext 页面检查。布局依赖该构建的段大小，区间不符时拒绝组装。

## 早期 AMFI 注册

[两次早期注册观察](../reports/image4-0.27/early.json)复用同一个独立编译的内核成员，按名称解析 AMFI 自身的策略注册入口。采用固定 UniXNU 的 native-security-init.patch 在私有副本重编 OSKext.cpp。两次均验证 AMFI 回调返回 0、策略入口执行、注册实参和调用方匹配，并观察到注册返回。没有修改安全扩展的可执行代码，也没有提供预设的校验结果。

第一次停在 AMFI 读取设备树根属性 model 时。第二次采用上游 QEMU 的 qemu-entry-fixture 标识，随后依次进入信任缓存运行时初始化和静态缓存加载。停止位置为 AMFI 的 _searchChainForUUID 加 0x20。内核尚未走到 IOKit 匹配或 BSD 初始化。下一步应复核本地 TrustCache 可变运行时结构与该版 AMFI 的内存布局。本轮没有修改其存储空间。

## 复现

需要可信的 Linux 本地构建目录、对应的交叉工具链和 QEMU TCG。复用 [v0.19](provider-0.19.md) 的 XNU 基础构建与运行环境、[v0.20](extensions-0.20.md) 的固定版 XnuPrelink 读取器和 [v0.21](pairing-0.21.md) 解压的 VMA2 集合。仅使用有权使用的本地输入。脚本在临时目录组装镜像，结束后清理。请为临时目录预留足够空间。

```bash
set -eu
work=out/xnu
dest=out/image4-0.27
mkdir "$dest"
set -- --work "$work" --prelink out/extension-review/prelink \
  --cache out/pairing-0.21/verify/vma2/kernelcache.decompressed
python3 -B image4_boot.py "$@" --json "$dest/controls.json"
python3 -B image4_boot.py "$@" --early-amfi --json "$dest/early.json"
python3 -B -m unittest discover -s tests -p test_image4.py -v
```

单独复核 Image4 可在第一条 Python 命令中加 `--stage sha384`，重复该参数会重复冷启动。默认运行五项负对照与两次完整配置。输出使用新文件。脚本遇到未分类的停止、输入摘要不符、注册实参不符或超时会失败。复核时应比较启动和返回顺序。临时源文件路径、编译选项和工具链可能改变内核摘要。

测试只在云端 Linux 的 QEMU 上进行，没有使用 GitHub Actions，也没有访问平板或输出刷写包。虚拟平台与 SM-T970 的安全启动环境不同。本实验无法判断三星引导程序是否会接受 DTBO，也没有验证 macOS 用户空间。
