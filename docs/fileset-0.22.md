# v0.22 · 单内核集合越过 static_if，并登记无代码扩展

**本次解决了链式链接内核在独立加载路径上的早期异常。** 本地编译的 XNU 以单成员 MH_FILESET 启动后，进入内核引导线程、InitIOKit 和预链接扩展读取流程。加入一条实验元数据后，XNU 两次都成功初始化了对应的 OSKext 对象。当前仍在信任缓存初始化时报告 Image4 接口缺失。

## 五次正式冷启动

云端 Linux 直接运行 QEMU 10.0.13 TCG，Cortex-A710，8 个虚拟 CPU。使用相同的固件、DarwinBoot、设备树生成方式和启动参数。每次新建临时 ESP 和随机种子。每组结果都记录独立观察编号。[汇总](../reports/fileset-0.22/summary.json)只统计下表中的正式复验。

| 输入 | 次数 | 越过 static_if | 返回成功的实验记录数 | 首个停止点 |
| --- | ---: | --- | --- | --- |
| [v0.21 独立链式内核](../reports/fileset-0.22/control.json) | 1 | 否 | 未进入读取流程 | _static_if_init+0x40 |
| 空扩展数组 [首次](../reports/fileset-0.22/first.json) · [复测](../reports/fileset-0.22/repeat.json) | 2 | 是 | 每次 0 | image4-unavailable |
| 单条无代码记录 [首次](../reports/fileset-0.22/probe.json) · [复测](../reports/fileset-0.22/probe-repeat.json) | 2 | 是 | 每次 1 | image4-unavailable |

独立对照复现了 [v0.21 的异常地址](../reports/pairing-0.21/stop.json)，排除了单靠切换到 scaled 启动参数就能解决问题的解释。集合成员经过重链接，独立组和集合组之间同时存在链接基址、段顺序和容器格式差异。空数组和单条记录两组使用同一份重链接成员，只有头部元数据和末页内容不同。

## XNU 如何处理重定位

1. **入口选择。** 本地 XNU 的 osfmk/arm/arm_init.c 在 arm_slide_rebase_and_sign_image 中检查成员标志。独立路径使用 __thread_starts，原链式链接没有这个表。集合路径读取根头的链式重定位，随后设置主集合头并进入 OSRuntimeSignStructorsInFileset。跟踪器核对了主集合头地址和零滑移量，四次均在 static_if_init 后观察到 cpu_data_init。
2. **重链接。** [链接工具](../tools/xnu/kc_link.py)先重建 v0.19 对照并要求逐字节一致，随后为根头预留 16 KiB。将 __LASTDATA_CONST 紧接在 __DATA_CONST 后，满足 arm_vm_init 对集合只读段范围的要求。链接器仍提示部分 SDK 搜索目录不存在及一个参数未使用。两份链接均无未定义符号。[链接记录](../reports/fileset-0.22/link.json)的 chained_boot_verified 仅指构建阶段。
3. **集合封装。** [封装工具](../lab_fileset.py)只接受本实验的段布局。根头唯一成员为 com.apple.kernel，重建 4 KiB 链表索引，将成员相对的格式 7 转成集合相对的格式 8。保留各目标、步长和认证字段，交由 XNU 自己处理。重新解析后，116,549 个位置及其目标和属性与封装前逐项相同，其中 43,049 个带认证信息。核对了符号表和两个可执行段的原始字节。这些数量来自静态检查，未对每个位置做运行时读回。[空数组布局](../reports/fileset-0.22/layout.json) · [单记录布局](../reports/fileset-0.22/probe-layout.json)
4. **运行验证。** 四次均有 8 次 processor_init 调用，按顺序观察到 19 个内核自检入口。默认模式的自检、函数表注册和模块启动均返回 0。四次均进入 readPrelinkedExtensions，没有进入 readBooterExtensions。这一结果比单独观察 IOKit 入口多验证了预链接读取路径。

## 一条记录是否真的被处理

生成的 org.t970lab.MetadataProbe 只含标识、版本、包类型和路径。没有可执行文件、驱动匹配条件、服务或安全角色。两组的 addKextsFromKextCollection 都返回 true。该函数可以在单条记录失败时继续遍历，单看总返回值无法确认记录是否成功。

[跟踪代码](../prelink_trace.py)进一步检查 initWithPrelinkedInfoDict。编译器在集合循环内展开了创建逻辑，独立的 withPrelinkedInfoDict 入口没有被调用。工具从独立函数定位虚调用指令对，再在循环内寻找唯一对应位置。初始化入口的返回地址必须和实际观测点相符。两次空数组都没有触发初始化，两次单记录都只触发一次，且都返回 true。本地 libkern/c++/OSKext.cpp 的该初始化函数在 registerIdentifier 返回 kOSKextInitialized 时才报告成功。

OSKext::load 和 OSKext::start 的观察次数均为 0。登记元数据不能证明可执行扩展已加载。下一步适合用实验室自编译的最小组件验证第二个可执行成员的映射、符号解析与启动回调。vma2 在本轮仅作布局参考，未运行恢复包中的组件。尚未进入驱动匹配、BSD 或 macOS 用户空间，也没有测试 SM-T970 实机。

## Linux 复现

沿用 [v0.21](pairing-0.21.md) 的可信构建目录、固定版本的 XnuPrelink 读取器和交叉工具链。保留 v0.19 的构建摘要和私有归档。请使用新输出目录。所有大文件均保留在本地。下列命令不下载 Apple 恢复包。

```bash
set -eu
work=out/xnu
dest=out/fileset-0.22
prelink=out/extension-review/prelink
mkdir "$dest"
python3 -B tools/xnu/kc_link.py --member --work "$work" \
  --root "$work/provider-check" --build out/provider-0.19/build.json \
  --out "$dest/ordered" --json "$dest/link.json"
member="$dest/ordered/member.macho"
python3 -B lab_fileset.py --member "$member" --prelink "$prelink" \
  --link "$dest/link.json" --out "$dest/lab.macho" --json "$dest/layout.json"
python3 -B lab_fileset.py --member "$member" --prelink "$prelink" --codeless \
  --link "$dest/link.json" --out "$dest/probe.macho" --json "$dest/probe-layout.json"
python3 -B linked_boot.py --work "$work" --case scaled --extensions \
  --kernel out/pairing-0.21/link/chained.macho --chained-control --json "$dest/control.json"
for run in first repeat probe probe-repeat; do
  set --
  case "$run" in probe*) set -- --codeless ;; esac
  python3 -B linked_boot.py --work "$work" --case scaled --kernel "$member" \
    --extensions --fileset-prelink "$prelink" "$@" --json "$dest/$run.json"
done
python3 -B fileset_check.py "$dest" > "$dest/summary.json"
python3 -B -m unittest discover -s tests -p test_fileset.py -v
```

启动工具会从成员在内存中重新封装集合，比较器要求启动镜像摘要与独立封装结果一致。只在要复核已提交的特定样本时设置 T970_TEST_FILESET 指向 dest，T970_TEST_EXTENSIONS 指向包含 prelink 的目录。重新构建可能改变哈希和编译器调用布局。[回归记录](../reports/tests-0.22.txt)包含使用私有输入的测试。

本轮未使用 GitHub Actions，未连接 USB，未生成平板刷机包。
