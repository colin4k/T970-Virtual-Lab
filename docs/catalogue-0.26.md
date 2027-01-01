# v0.26 · IOKit 目录中有记录时，扩展是否已启动

在这次固定的 XNU 实验里，**即使 StartProbe 连续三次启动失败，系统批量发布后仍能查到它的驱动描述**。这个结果出现在 4 次冷启动中。对应的扩展状态始终为 11，表示已加载、C++ 初始化标志已设置、尚未启动。评估移植包时，应分别检查目录可见性、扩展启动结果与真实设备匹配。

[汇总](../reports/catalogue-0.26/summary.json) · [构建记录](../reports/catalogue-0.26/link.json) · [回归记录](../reports/tests-0.26.txt)

## 六组对照

保留 [v0.25](lifecycle-0.25.md) 的请求顺序和两个自编译扩展。初值 2 让调用方第一次启动失败，第二次成功。初值 4 让三次调用方请求都失败，未尝试第四次。每个场景独立冷启动两次，每次有五次显式加载请求和八次实验目录查询。下表数字是每次启动中针对 T970LabNoDevice 的查询结果条数。

| 发布策略 | 调用方最终状态 | 首次失败后 | 第二次调用方请求后 | 批量发布前 | 批量发布后 | 原始记录 |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| 无驱动描述 | 已启动 | 0 | 0 | 0 | 0 | [首次](../reports/catalogue-0.26/empty-2-first.json) · [复测](../reports/catalogue-0.26/empty-2-repeat.json) |
| 无驱动描述 | 未启动 | 0 | 0 | 0 | 0 | [首次](../reports/catalogue-0.26/empty-4-first.json) · [复测](../reports/catalogue-0.26/empty-4-repeat.json) |
| 仅批量发布 | 已启动 | 0 | 0 | 0 | 1 | [首次](../reports/catalogue-0.26/bulk-2-first.json) · [复测](../reports/catalogue-0.26/bulk-2-repeat.json) |
| 仅批量发布 | 未启动 | 0 | 0 | 0 | 1 | [首次](../reports/catalogue-0.26/bulk-4-first.json) · [复测](../reports/catalogue-0.26/bulk-4-repeat.json) |
| 加载时也发布 | 已启动 | 0 | 1 | 1 | 1 | [首次](../reports/catalogue-0.26/eager-2-first.json) · [复测](../reports/catalogue-0.26/eager-2-repeat.json) |
| 加载时也发布 | 未启动 | 0 | 0 | 0 | 1 | [首次](../reports/catalogue-0.26/eager-4-first.json) · [复测](../reports/catalogue-0.26/eager-4-repeat.json) |

在重试成功且启用加载时发布的两次启动中，IOCatalogue::addDrivers 每次都进入三次，分别对应首次成功、再次请求已启动扩展和系统批量发布。IOService::catalogNewDrivers 只进入一次，目录版本号从 1 变为 2 后保持不变，最多查到一条描述。无描述组的批量路径也调用 addDrivers，但版本号仍为 1，查到零条。单纯计算 addDrivers 调用次数会高估实际新增数。

## 实验方法

- 使用同一个私有实验内核。相同计数器初值下，三组在集合根头和末页预链接字典以外的字节完全一致。[重建测试](../tests/test_catalogue.py)从原始目标文件分别组装六份集合，逐字节检查这一条件。
- [描述声明](../catalogue_trace.py)仅给 StartProbe 增加一条 IOKitPersonalities。IOProviderClass 为实验独有的 T970LabNoDevice，IOClass 为 T970LabDriver。没有对应硬件或驱动类实现。故意省略描述内的 CFBundleIdentifier，以观察 OSKext 如何填充它。
- [启动请求](../tools/xnu/lifecycle.inc)使用固定 XNU 的 loadKextWithIdentifier。bulk 沿用默认的 kOSKextExcludeAll，eager 和 empty 使用 kOSKextExcludeNone 允许加载时提交描述。所有组均保留系统原有的批量发布调用。
- [目录观察代码](../tools/xnu/catalogue.inc)只调用 findDrivers 的字典查询接口，不手工添加或删除记录。每次核对返回条数、类名和所属扩展。不读取整个目录内容。查询失败保留异常值并使校验失败。

## 解读原始记录

catalogue.samples 中的 step 从 0 至 7，分别对应首次加载前、五次显式请求后、系统批量发布前、批量发布后。请求顺序是 StartProbe、TickSource、StartProbe、StartProbe、TickSource。identity 为 3 表示唯一的返回项同时满足 CFBundleIdentifier 等于 org.t970lab.StartProbe 和 IOClass 等于 T970LabDriver。client 使用上一版的状态编码，1 表示已登记，11 表示已加载但未启动，15 表示已启动。generation 是全局目录版本号，其绝对值只适用于这个隔离环境。

[校验器](../catalogue_check.py)分别核对两条证据。第一条沿用上一版的加载请求、回调结果、倒计数、状态及异常返回检查。第二条把目录查询、单独提交、批量提交和新驱动通知同请求时间对齐。启动回调返回后可能多一次提供方的发布函数调用，因此跟踪器允许这个指定位置多一个事件，仍须验证五次写入异常均已返回。

结果与固定 XNU 的源码一致。

- libkern/c++/OSKext.cpp 的 OSKext::load 只在结果成功且允许匹配时调用 sendPersonalitiesToCatalog。copyPersonalitiesArray 为未声明标识的描述补上所属扩展的 CFBundleIdentifier。
- 同一文件的 copyAllKextPersonalities 遍历已登记扩展，考虑显式加载要求与安全启动条件。此处没有要求所有入选扩展都已启动。本实验只覆盖满足该筛选条件的合成描述。
- iokit/Kernel/IOCatalogue.cpp 的 addDrivers 比较完整字典，跳过相同描述。允许触发匹配且有新增描述时，才通知 IOService 并增加版本号。通知发生不代表设备已经匹配。

## 云端 Linux 复现

沿用 [v0.25](lifecycle-0.25.md) 的固定私有输入、工具链和 QEMU TCG，使用新输出目录。构建仍有上游头文件、交叉 SDK 路径和未使用选项警告。基准内核重链接结果逐字节一致。发布的仓库不包含私有内核或原始寄存器转储。

```bash
set -eu
work=out/xnu
dest=out/catalogue-0.26
mkdir "$dest"
python3 -B tools/xnu/kc_link.py --member --probe --duo --lifecycle --catalogue \
  --work "$work" --root "$work/provider-check" \
  --build reports/provider-0.19/build.json \
  --out "$dest/linked" --json "$dest/link.json"
for id in 2 4; do
  for profile in empty bulk eager; do
    for tag in first repeat; do
      python3 -B linked_boot.py --work "$work" --case scaled --extensions \
        --kernel "$dest/linked/member.macho" --fileset-prelink out/extension-review/prelink \
        --probe-link "$dest/link.json" --probe-mode "attempt$id" --catalogue "$profile" \
        --json "$dest/$profile-$id-$tag.json"
    done
  done
done
python3 -B catalogue_check.py "$dest" > "$dest/summary.json"
python3 -B -m unittest discover -s tests -p test_catalogue.py -v
```

只复核仓库记录时可直接运行 `python3 -B catalogue_check.py reports/catalogue-0.26`。拥有与报告摘要一致的输入时，将 T970_TEST_CATALOGUE 设为 dest、T970_TEST_EXTENSIONS 设为含 prelink 的目录，再运行单元测试可检查成品字节。该版本只适配当前私有构建的代码布局和调用顺序。

## 结论边界

12 次冷启动合计 60 次显式加载请求、96 次目录查询。所有启动最终都在 trust_cache_runtime_init 因缺少 Image4 接口停止，没有进入 StartIOKitMatching 或 BSD。没有连接平板、刷写固件或使用 GitHub Actions。

本地 IOCatalogue.cpp 的字典查询按提供的键值筛选，而接受 IOService 的重载沿对象的元类及其父类查找候选，直到 IOService。下一步可以用独立的合成 IOService 对象做只读候选查询，分别核对精确类、父类和无关类的结果。应将字典查询、按服务类筛选、真实驱动 probe 和设备启动分别报告。当前不能从目录记录推断驱动已绑定，也不能据此判断刷机包能否在真实 SM-T970 上启动。
