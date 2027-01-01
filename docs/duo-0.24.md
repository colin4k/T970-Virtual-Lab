# v0.24 · 两个 ARM64e 实验扩展的依赖与调用

本轮在云端 Linux 上使用 QEMU TCG。沿用 [v0.23 的显式加载请求](module-0.23.md)，实验内核只请求 StartProbe。集合内的登记顺序是 Mach 资源、StartProbe、TickSource。正常组中，XNU 先启动排在后面的 TickSource，再启动 StartProbe。跟踪器记录了两次回调和一次跨扩展调用。

[六次冷启动汇总](../reports/duo-0.24/summary.json) · [构建摘要](../reports/duo-0.24/link.json) · [所有回归测试](../reports/tests-0.24.txt)

## 两种失败发生在不同阶段

| 输入 | 观察到的启动回调及返回值 | 跨扩展调用 | 加载请求结果 | 原始报告 |
| --- | --- | --- | --- | --- |
| 需要 1.0.0，提供 1.0.0 | TickSource 0，StartProbe 0 | 输入 970，输出 993 | 0 | [首次](../reports/duo-0.24/paired-first.json) · [复测](../reports/duo-0.24/paired-repeat.json) |
| 需要 2.0.0，仅提供 1.0.0 | 两个都未启动 | 无 | 0xdc00800e | [首次](../reports/duo-0.24/incompatible-first.json) · [复测](../reports/duo-0.24/incompatible-repeat.json) |
| 版本匹配，提供方返回错误 | TickSource 5，StartProbe 未启动 | 无 | 0xdc008015 | [首次](../reports/duo-0.24/reject-first.json) · [复测](../reports/duo-0.24/reject-repeat.json) |

三个场景均成功登记三条记录。固定版 XNU 的 libkern/libkern/OSKextLib.h 定义了 kOSKextReturnDependencies 和 kOSKextReturnDependencyLoadError。前者对应版本不兼容，后者由 OSKext::load 在依赖加载失败时返回。提供方回调的 5 和加载 API 返回给调用方的错误码属于不同层次。每次启动均保留默认自检，观察到 19 个入口且自检整体返回 0。

## 如何区分链接成功和运行成功

1. [构建器](../tools/xnu/probe_build.py)分别编译 [StartProbe](../tools/xnu/start_probe.c) 和 [TickSource](../tools/xnu/tick_source.c)。两者都是本项目的小型实验模块。每种段各预留两页，每页 16 KiB。旧的单扩展配置仍可用。
2. [集合链接器](../lab_module.py)从 TickSource 的目标文件读取唯一导出符号 `_t970_adjust`，解析 StartProbe 的直接调用。TickSource 引用内核时钟。封装后反算两条分支的目的地址，复核三个成员的映射与链式重定位。新增四个回调位置，总计 116,553 项重定位，其中 43,053 项带认证信息。
3. 链接在宿主机上静态完成。运行时的版本检查、依赖加载和启动由 XNU 执行。跟踪器在回调入口检查所属 kmod_info 和调用位置，在提供方函数入口读取参数并比对返回地址，在调用方下一条指令读取结果。测试函数只做加 23 的整数运算。
4. [测试](../tests/test_duo.py)逐字节比较正常组与版本不兼容组的有效载荷。两组只修改依赖版本。提供方失败组保持依赖字典相同，重新编译后只改变提供方头部 UUID 与一条指令。失败组也成功读到非零时钟值。

## 五次异常为何没有中断启动

在正常组的两个回调之间，XNU 再次更新已加载扩展的摘要。libkern/c++/OSKext.cpp 的 updateLoadedKextSummaries 会请求恢复缓冲区的写权限，随后调用 bzero。最初的跟踪器一见异常向量就停止分析，把第一处写入误判成终点。进一步跟踪发现 XNU 逐页处理异常，每次都返回原指令，随后完成整个清零过程。

[跟踪器](../linked_boot.py)仅对双扩展实验延长观察。在此固定内核上，归类为已处理的写入异常需要同时看到五个连续 4 KiB 页、指定的 bzero 指令、相同的异常状态、五次同步处理和返回原指令、以及清零调用的实际返回点。处理期间的 X30 含签名，只比较记录之间是否一致。任何条件缺失时仍以首个异常为停止点。报告保留五次事件，不发布寄存器或内存内容。没有修改内核异常处理、页面权限或自检逻辑。

## 复现与边界

沿用 v0.23 的私有构建目录、固定版本 XNU 与读取器。在仓库根目录运行以下命令，使用空的新目录。重建时工具链或路径变化可能影响摘要。跟踪器只支持本次实验的固定代码布局。

```bash
set -eu
work=out/xnu
dest=out/duo-0.24
mkdir "$dest"
python3 -B tools/xnu/kc_link.py --member --probe --duo --work "$work" \
  --root "$work/provider-check" --build reports/provider-0.19/build.json \
  --out "$dest/linked" --json "$dest/link.json"
for mode in paired incompatible reject; do
  for tag in first repeat; do
    python3 -B linked_boot.py --work "$work" --case scaled --extensions \
      --kernel "$dest/linked/member.macho" --fileset-prelink out/extension-review/prelink \
      --probe-link "$dest/link.json" --probe-mode "$mode" \
      --json "$dest/$mode-$tag.json"
  done
done
python3 -B duo_check.py "$dest" > "$dest/summary.json"
python3 -B -m unittest discover -s tests -p test_duo.py -v
```

[对照校验器](../duo_check.py)检查六个独立观测编号、构建输入、调用顺序、参数、返回值和停止位置。默认单元测试直接使用仓库报告。若持有与报告完全相同的私有样本，设置 T970_TEST_DUO 指向 dest，T970_TEST_EXTENSIONS 指向含 prelink 的目录，可额外复核集合字节与重定位。编译仍有交叉 SDK 路径、上游头文件和未使用选项警告。对照内核与基准逐字节相同。

六次启动均因缺少 Image4 接口在 trust_cache_runtime_init 停止。未验证 Apple 原生扩展、自动匹配、驱动服务、卸载或 macOS 用户空间。未连接平板、刷写固件或使用 GitHub Actions。下一步可让调用方主动返回错误，再次请求已启动的提供方，检查 XNU 的错误传播和重复启动行为。
