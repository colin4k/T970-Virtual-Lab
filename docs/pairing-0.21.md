# v0.21 · 为 XNU 12377.121.6 筛选内核集合

建议下一轮先在 vma2 上验证加载器，再用 mac13g 做对照。vma2 的集合最小，选定扩展所引用的内核符号集合与另外两份一致。这个选择只考虑实验成本，没有证据表明 Apple 的虚拟平台与 QEMU virt 或 SM-T970 硬件兼容。

## 换版本后，哪些问题消失了

[上轮](extensions-0.20.md)比较的 26C5035r 使用 XNU 13432.60.57。本轮保留本地 XNU、编译参数和扩展入口，另取 macOS 26.5 恢复包 25F71。三份内核的版本字符串均为 Darwin 25.5.0、XNU 12377.121.6，与本地源码版本号一致。本地 Mach-O 仍标记为 iOS 平台，版本号相同不能证明构建配置和完整 ABI 一致。

| 25F71 成员 | 清单中的设备 | 解压字节 | Fileset 条目 | 可按名称匹配的内核目标 |
| --- | --- | ---: | ---: | ---: |
| [mac13g](../reports/pairing-0.21/mac13g.json) | J313AP | 116,572,160 | 346 | 743 / 743 |
| [mac17j](../reports/pairing-0.21/mac17j.json) | J714CAP | 115,048,448 | 365 | 743 / 743 |
| [vma2](../reports/pairing-0.21/vma2.json) | VMA2MACOSAP | 78,299,136 | 218 | 743 / 743 |

从 AppleImage4 与 AppleMobileFileIntegrity 出发，按 OSBundleLibraries 递归收集到 13 个条目，含 6 个可执行映像和 7 项内核资源。只统计这些映像的链式重定位所指向的不同内核地址。取原内核在目标地址的符号别名，要求在本地内核中恰好对应一个定义地址。两种本地链接方式的匹配结果一致。上一轮的 750 个目标有 10 个未匹配，这 10 个名称都没出现在新样本的目标别名中。两轮依赖集合不同，不能由此推断补齐了旧版缺失的函数。此处没有验证调用约定、全部直接分支或运行时注册。

| 抽查字段 | 本地跨两个编译单元的结果 | 26C5035r | 25F71 三份样本 |
| --- | --- | --- | --- |
| Image4 版本 | 20 | 20 | 20 |
| TrustCache 版本，偏移 280 | 4 | 5 | 4 |
| OSEntitlements 版本，偏移 408 | 2 | 有指针重定位 | 2 |
| adjustContext，偏移 416 | 函数指针 | 未见链式重定位 | 有链式重定位 |

没有沿用旧版本配置中的 AMFI 初始化地址。只确认新样本中该符号唯一存在，报告里的地址匹配状态为 null。采样不能证明函数指针指向正确实现。

## 静态布局与独立启动分别得出了什么

[重新链接](../reports/pairing-0.21/link.json)复用了 v0.19 的对象、归档与本地构建流程。保持输出文件名 internal.macho 后，原 threaded 链接能逐字节复现。另一份按 XNU MakeInc.def 中 arm64e 内核的选项生成 split-segment 记录和 chained fixups。两份均无未定义符号。SDK 中部分库搜索目录缺失产生了链接警告，二进制对照仍一致。独立启动未到达本次链接的运行时自检。

[布局报告](../reports/pairing-0.21/summary.json)记录了 116,549 个链式重定位位置和 451,086 条分段引用。XnuPrelink 的 Layout 默认从本地链接推断 4 KiB，单看恢复包集合则推断 16 KiB。对每份集合分别跑默认和显式指定集合粒度的布局检查，均通过边界及重叠检查。同一集合内，10 个非空本地段的首尾范围没有变化。上游规划器允许在部分空隙中回退到 4 KiB 对齐。此实验没有证明所有页面均可按 16 KiB 映射，也没有生成组合后的 MH_FILESET。

在云端 Linux 直接运行 QEMU 10.0.13，给独立加载器传入同一个 chained 内核。先运行两次，再加入异常寄存器检查重复两次。每组内的两份 JSON 逐字节相同，只保留带寄存器核对结果的[一份记录](../reports/pairing-0.21/standalone.json)。均停在 `_static_if_init+0x40`，尚未进入 arm_vm_init。三份 Apple 集合都没有参加这次启动。

[故障分析](../reports/pairing-0.21/stop.json)从指令中的两组 ADRP 和 ADD 还原 __static_if 表边界，核对 17,202 条记录、循环方向和实际故障指令。按最后一项的磁盘原始字清除两个标记位并加 8，得到 0x2000000019e230，恰与异常地址一致。若用解析器解码后的目标进行同样计算，位置落在 __DATA_CONST 的 __const 中。在异常向量入口的首帧，X8 加 8 正好指向该槽位，X9 等于表起点，X10 加 8 等于故障地址，X11 保存的两位标记为 1。四项与磁盘值一致，说明这次访问仍在使用未重定位的值。报告只保留槽位、表起点、低位标记与地址比较结果。分析器没有修改客户机内存。下一轮应先用独立测试镜像验证加载器处理重定位的时机和覆盖范围，再评估组合加载。

## 在 Linux 复核

沿用 [v0.19 的构建目录](provider-0.19.md)和 [v0.20 的 lzfse、XnuPrelink](extensions-0.20.md)。使用可信交叉工具链环境和新输出目录。下载器按范围读取 [Apple 恢复包](https://updates.cdn-apple.com/2026SpringFCS/fullrestores/122-58869/DFB1CEEF-5619-4591-9924-E20DB2C8FED0/UniversalMac_26.5_25F71_Restore.ipsw)，也可附加 `--local-ipsw /path/to/restore.ipsw`。本轮实际测的是远程范围读取。核对了归档长度、BuildManifest 的 SHA-256、设备与芯片及板号、Erase 条目中的成员名和 SHA-384，再检查解压结果的 SHA-256。重复提取结果相同。[输入固定值](../tools/xnu/macos265.py)来自本次取样，mac13g 另对照了 [macOS-ForSheng 的配置](https://github.com/Jelly10086/macOS-ForSheng/blob/4ec9620f127fe0daa7e9e9498ee7b0d374fd032f/config/macos26.json)。这些检查用于复现输入，没有验证 Apple 签名或整包内容。

```bash
set -eu
work=out/xnu
root="$work/provider-check"
dest=out/pairing-0.21
prelink=out/extension-review/prelink
export PATH="$PWD/out/extension-review/lzfse/build/bin:$PATH"
mkdir "$dest"
python3 -B tools/xnu/fetch_25f71.py --core "$work/core" --out "$dest/verify"
for c in mac13g mac17j vma2; do
  python3 -B extension_audit.py --candidate "$c" --work "$work" \
    --kernel "$root/trial/internal.macho" --prelink "$prelink" \
    --cache "$dest/verify/$c/kernelcache.decompressed" --json "$dest/$c.json"
done
python3 -B tools/xnu/kc_link.py --work "$work" --root "$root" \
  --build out/provider-0.19/build.json --out "$dest/link" --json "$dest/link.json"
image="$dest/link/chained.macho"
python3 -B pairing_check.py --reports "$dest" --caches "$dest/verify" \
  --chained "$image" --prelink "$prelink" --json "$dest/summary.json"
for run in standalone repeat; do
  python3 -B linked_boot.py --work "$work" --kernel "$image" --case chained \
    --json "$dest/$run.json"
done
cmp "$dest/standalone.json" "$dest/repeat.json"
python3 -B chained_stop.py --reports "$dest" --chained "$image" \
  --prelink "$prelink" --json "$dest/stop.json"
python3 -B -m unittest discover -s tests -p test_pairing.py -v
```

[回归记录](../reports/tests-0.21.txt)包含本地镜像测试。默认离线测试会跳过该用例。若要逐字节复核本次结果，设置 T970_TEST_PAIRING 为 dest 的路径，T970_TEST_EXTENSIONS 为含 prelink 的目录，T970_TEST_LINKED 为 work 的路径，T970_TEST_PROVIDER 为原 internal.macho 的路径。独立重建后哈希或指令布局可能改变，故障分析器会拒绝不同的指令序列。

实验未用 GitHub Actions，未连接设备。仓库不含 Apple 镜像、组合内核或可刷写文件。当前仍未在虚拟机中加载这些扩展或启动 macOS 用户空间。
