# v0.20 · Image4 与 AMFI 加载诊断

**本轮确认了两个不同阶段的问题。** 运行中的独立内核没有预链接扩展信息，进入安全扩展加载流程后没有启动 Kext。即使改用 UniXNU 配置指定的 macOS 组件，当前 XNU 和组件之间仍有符号及接口布局差异。本轮没有把 Apple 扩展接入虚拟机，也没有更改任何信任检查。

## 两次冷启动

云端 Linux 直接运行 QEMU TCG，使用 [v0.19](provider-0.19.md) 的同一份验证内核、临时只读 ESP 和独立随机种子。加入 13 个宿主机观察点。对比 [首次](../reports/extensions-0.20/first.json)、[复测](../reports/extensions-0.20/repeat.json) 和 [汇总](../reports/extensions-0.20/summary.json)，两次结果一致。

| 观察点 | 每次次数 | 能确定的事实 |
| --- | ---: | --- |
| readStartupExtensions | 1 | InitIOKit 已调用启动扩展读取逻辑 |
| readBooterExtensions / readPrelinkedExtensions | 1 / 0 | 走了由引导程序提供扩展的分支 |
| loadSecurityExtensions | 1 | 到达安全扩展枚举阶段 |
| OSKext::load / OSKext::start | 0 / 0 | 停机前没有观察到这两个入口执行 |
| mac_policy_register | 1 | 第一个参数等于本地 vng_policy_conf 的地址，属于 VNG 策略 |
| img4_interface_register / amfi_interface_register | 0 / 0 | 未观察到 Image4、AMFI 接口注册 |

本地 MH_EXECUTE 的 __PRELINK_INFO,__info 大小为 0。XNU 的 [libsa/bootstrap.cpp](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/libsa/bootstrap.cpp) 在该项为空时选择 readBooterExtensions。两次运行都完成了前一版的 CoreCrypto 自检和八次虚拟内存上下文初始化。随后进入 mac_policy_initmach、loadSecurityExtensions、vnguard_policy_init 和 trust_cache_runtime_init。

[信任缓存初始化](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/kern_trustcache.c) 先要求 Image4 接口可用，再检查 AMFI。当前 panic 是 image4-unavailable。下文的 AMFI 问题是离线发现的兼容风险，本次运行尚未执行到该项检查。

## 从真实恢复包核对组件

根据 [UniXNU 固定配置](https://github.com/UniXNU/UniXNU/blob/259c9acd044f58fecffc9ff9d530de89bfdf34a5/profiles/os/macos-27.3-26C5035r/profile.toml)，从 Apple 恢复包分段读取 ZIP 目录、BuildManifest 和 kernelcache.release.mac17j。对应构建 26C5035r，产品 Mac17,11，设备类别 k114cap。读取工具只提取 KernelCache 成员，不展开系统卷。

- 两次独立提取的解压结果逐字节一致，共 124,518,400 字节。SHA-256 为 `d1003b5143ffd88439b4d45b6017f587171cfe6855660bed05370a2ea5db9fe9`，与配置固定值一致。这里只验证输入一致性，未独立验证 Apple 签名。
- 集合含 370 个文件集条目和 391 条预链接记录。以 AppleImage4 7.0.0、AppleMobileFileIntegrity 1.0.5 为起点，按 OSBundleLibraries 找到 14 项依赖及根组件，其中 7 项有可执行文件，7 项由内核提供。AMFI 同时声明了 AppleImage4 和 Image4 两项依赖。报告按依赖排序，实际执行顺序仍需运行验证。
- Apple 内核版本为 XNU 13432.60.57，本地配置基于 XNU 12377.121.6。使用 [XnuPrelink 只读解析器](https://github.com/UniXNU/XnuPrelink/tree/0ac4483f0ae82dda136c6fb831e43ddeb7924c30)，只统计上述依赖的链式指针中指向原内核的不同目标。750 个目标中，740 个能在本地内核按符号名称唯一对应，另 10 个无法对应，Image4 和 AMFI 各 5 个。完整名单见[静态报告](../reports/extensions-0.20/audit.json)。这项统计不覆盖所有调用方式，也无法证明函数签名兼容。

## 为什么不能直接接入

复用本地 kern_trustcache 和 ubc_subr 两个编译单元的 ARM64e 参数，用 Clang 输出只含接口布局常量的 LLVM IR。两次测量一致。

| 检查项 | 本地 XNU | 恢复包组件 |
| --- | --- | --- |
| Image4 接口版本 | 20 | 20 |
| AMFI.TrustCache.version | 偏移 280，版本 4 | 同一偏移为 5，独立版本常量也是 5 |
| OSEntitlements.version | 偏移 408，版本 2 | 该位置有指针重定位记录，不能读取为版本号 |
| OSEntitlements.adjustContext | 偏移 416，函数指针 | 该位置未见链式指针记录 |

本地 amfi_t 大小为 528 字节。偏移 408 的冲突已足以否定该布局直接兼容。没有把邻近数值推断成新版本的字段，也没有依据单个版本号宣称完整 ABI 匹配。下一步优先评估相同 XNU 版本的组件组合，并重新运行字段和符号核对。直接将这些 Kext 复制到虚拟磁盘无法解决本轮发现的差异。

## Linux 复核

沿用 v0.19 的可信构建目录及其交叉工具链。仅在本地保留 Apple 组件。需要 Python 3.11 以上、Git、C 编译器、make 及原有 QEMU 环境。下列命令使用新输出目录。已有相同恢复包时，可在 fetch_kc.py 命令后附加 `--local-ipsw /path/to/restore.ipsw`。

```bash
set -eu
work=out/xnu
dest=out/extension-review
image="$work/provider-check/trial/internal.macho"
mkdir "$dest"
git clone https://github.com/lzfse/lzfse.git "$dest/lzfse"
git -C "$dest/lzfse" checkout --detach e634ca58b4821d9f3d560cdc6df5dec02ffc93fd
make -C "$dest/lzfse" -j4
export PATH="$PWD/$dest/lzfse/build/bin:$PATH"
git clone https://github.com/UniXNU/XnuPrelink.git "$dest/prelink"
git -C "$dest/prelink" checkout --detach 0ac4483f0ae82dda136c6fb831e43ddeb7924c30
python3 -B tools/xnu/fetch_kc.py --core "$work/core" --out "$dest/input"
python3 -B extension_audit.py --work "$work" --kernel "$image" \
  --prelink "$dest/prelink" --cache "$dest/input/ipsw/26C5035r/kernelcache.decompressed" \
  --json "$dest/audit.json"
for name in first repeat; do
  python3 -B linked_boot.py --work "$work" --kernel "$image" --case scaled \
    --extensions --json "$dest/$name.json"
done
python3 -B extension_check.py "$dest"
python3 -B -m unittest discover -s tests -p test_extensions.py -v
```

[回归记录](../reports/tests-0.20.txt)汇总了 24 个模块的 142 项测试。默认离线运行会跳过需要本地镜像的用例。精确复核本轮审计时，T970_TEST_LINKED 指向原构建目录，T970_TEST_PROVIDER 指向其验证镜像，T970_TEST_EXTENSIONS 指向同时含 prelink 和 ipsw 子目录的本地目录。重建后镜像哈希可能不同。

本轮未运行 GitHub Actions，未操作 USB 或平板。虚拟板没有进入 IOKit 驱动匹配或 BSD 初始化，尚未启动 macOS 用户空间，结果不能用于判断刷写是否安全。
