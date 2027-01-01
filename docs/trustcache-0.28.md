# v0.28 · TrustCache 可变运行时 ABI 与布局对照（离线实现）

**状态**：离线工具、测试与脱敏文档已实现并自测。Q2 私有输入归档已由用户交付到本机且 SHA-256 清单已由 Scheduler 只读核对通过，但归档尚未解压、实验环境尚未准备；本轮范围仅限离线实现，构建、冷启动、观测与布局对照全部为 `not-run` / `BLOCKED`（退出码 3）。按 Q3 决定，离线成果**不构成 v0.28 里程碑完成**，v0.28 **尚未完成**。实验主机约定变更（见调度记录）待后续 PLAN/SPEC 修订，本轮未连接任何远程主机。

- [交接手册](T970_Virtual_Lab_Agent_Handoff_2027-01-01.md) · [v0.27 Image4 实验](image4-0.27.md) · [v0.27 对照](../reports/image4-0.27/controls.json) · [v0.27 早期注册](../reports/image4-0.27/early.json)
- [测试记录](../reports/tests-0.28.txt) · [状态汇总](../reports/trustcache-0.28/status.json) · [check boot](../reports/trustcache-0.28/check-boot.json) · [check build](../reports/trustcache-0.28/check-build.json)

## 假设与判定边界

假设：本地 XNU 的 `TrustCacheMutableRuntime_t` 只声明一个链表头指针（8 字节），而固定 25F71 的 AMFI 按更大布局在对象之外读取；v0.27 静态缓存加载期间 `_searchChainForUUID + 0x20` 的故障值来自经 `mutableRT` 越界读取相邻的 `_trust_cache_rt_lock`（并非 `_cpu_state_lock`）。

来源判定需要 E1–E6 全部通过才是 `supported`；同一产物上 `mutableRT` 指向明确且故障前全部相关访问都证实在声明对象内才是 `refuted`；其余已运行证据不足为 `inconclusive`（退出码 4）。仅在 `supported` 时进入布局对照，布局结论单独记录为 `isolated-layout-effect` / `no-layout-effect`（退出码 0）或 `not-isolated`（退出码 5），不改写来源判定。

## 输入、授权与缺项

| 输入 | 来源或摘要 | 当前状态 |
| --- | --- | --- |
| 原构建树 `out/xnu` | 含 `running` 与编译记录 | 用户提供的本机归档已交付并核对 SHA-256，**尚未解压** |
| 25F71 解压缓存 | SHA-256 `9fcf2b2caaf39798f49929139013242b41256abc8b6960bd07ce999497833e73` | 本机归档已交付并核对 SHA-256，**尚未解压** |
| `out/extension-review/prelink` | 固定 `kc_image.py`、`fileset_names.py` | 本机归档已交付并核对 SHA-256，**尚未解压** |
| EFI 固件 | v0.27 摘要 `86493b7d…e0d69` | 本机归档已交付并核对 SHA-256，**尚未解压** |
| Debian 13 arm64 虚拟机与 x86_64 转译 | Q5 已批准，环境主机约定变更待后续 PLAN/SPEC 修订，本轮未安装或连接 | 未准备 |
| Ruff | 本轮以临时虚拟环境安装 0.17.8，仅用于离线检查 | 已记录 |

Q2 未授权重建或重新获取 25F71 输入；已交付归档保持只读，不解压到仓库，不复制产物流入提交。`check` 只读，不安装、不下载、不建虚拟机、不启动 QEMU。macOS 原生请求 `build` profile 时明确报告 Linux ELF 工具链不可用并返回 3，不尝试降级编译。

## 唯一变量与对照组

| 组 | 唯一变化 | 启动前核对 | 预期 | 私有运行 |
| --- | --- | --- | --- | --- |
| baseline | 使用冻结产物包 B0 | 普通 2 次、观测 2 次 | 旧故障；观测显示第二读命中 `_trust_cache_rt_lock` | `not-run` / BLOCKED |
| rebuild | 用原源码重编 `kern_trustcache` | C1、C2 | 已加载段与 B0 一致，旧故障 | `not-run` / BLOCKED |
| shift | 64 字节对象，56 字节零区在对象前（`[0,56)`，对象从 56 起） | C1–C6 | 第二读仍命中锁，旧故障 | `not-run` / BLOCKED |
| reserve | 64 字节对象，56 字节零区在对象后（`[8,64)`） | C1–C6（含最远访问末端 ≤ 64） | 第二读落入预留区得零，记录是否越过旧故障点 | `not-run` / BLOCKED |

本地补丁保留原符号名 `trust_cache_mut_rt_storage`、外部链接、所在节、对齐与源码行数，两个补丁只交换 56 字节零区与 8 字节原对象的位置。补丁针对 XNU `ac9718fb1af618d5ce8678d0dc6e8a58f252216f` 的 `bsd/kern/kern_trustcache.c` 生成，离线测试验证补丁上下文可应用且增删行数相等。

## 复核命令

私有步骤在当前主机上均因缺输入返回 3（`not-run`），不生成启动记录。离线命令可以立即执行：

```bash
python3.13 -B -m unittest discover -s tests -v
python3.13 -B -m unittest discover -s tests -p test_image4.py -v
python3.13 -B -m unittest discover -s tests -p test_trustcache.py -v
python3.13 -B -m unittest discover -s tests -p test_trustcache.py -k MarkdownLinks -v
python3.13 -B trustcache_layout.py check --profile boot \
  --work out/xnu --prelink out/extension-review/prelink \
  --cache out/pairing-0.21/verify/vma2/kernelcache.decompressed \
  --json results/tc28/check-boot.json
ruff check --no-cache .
ruff format --check --no-cache .
git diff --check
```

以下命令仅在用户交付输入并由获批实验环境执行（当前均为 `not-run` / BLOCKED）：

```bash
python3.13 -B trustcache_layout.py check --profile build --work "$WORK" --prelink "$PRELINK" --cache "$CACHE" --json results/tc28/check-build.json
python3.13 -B trustcache_boot.py build --group baseline --work "$WORK" --prelink "$PRELINK" --cache "$CACHE" --bundle results/tc28/B0
python3.13 -B trustcache_boot.py boot --bundle results/tc28/B0 --work "$WORK" --repeat 2 --json results/tc28/baseline.json
python3.13 -B trustcache_boot.py boot --bundle results/tc28/B0 --work "$WORK" --observe --repeat 2 --json results/tc28/baseline-observed.json
python3.13 -B trustcache_layout.py audit --bundle results/tc28/B0 --evidence results/tc28/baseline-observed.json --work "$WORK" --prelink "$PRELINK" --cache "$CACHE" --json results/tc28/origin.json
python3.13 -B trustcache_layout.py parity --base results/tc28/B0 --rebuild results/tc28/rebuild --shift results/tc28/shift --reserve results/tc28/reserve --json results/tc28/parity.json
python3.13 -B trustcache_boot.py compare --origin results/tc28/origin.json --parity results/tc28/parity.json --baseline results/tc28/baseline.json --observed results/tc28/baseline-observed.json --rebuild results/tc28/rebuild.json --shift results/tc28/shift.json --reserve results/tc28/reserve.json --json results/tc28/layout.json
T970_TEST_TRUSTCACHE="$PWD/results/tc28" python3.13 -B -m unittest discover -s tests -p test_trustcache.py -v
```

## v0.27 九项观察的 v0.28 解释

| 来源与次序 | 原停止 | v0.28 解释 | 当前方式 |
| --- | --- | --- | --- |
| controls 1 base | missing-product | 注册返回后缺 /product，未到查询；本轮未重跑 | 存档复核 |
| controls 2 product | missing-manifest-properties | 缺 chosen 清单节点；本轮未重跑 | 存档复核 |
| controls 3 manifest | null-iokit-node | 节点读取空地址，不能推定具体缺项；本轮未重跑 | 存档复核 |
| controls 4 options | missing-chrp | ConfigureIOKit 创建 CHRP 失败，更早停止；本轮未重跑 | 存档复核 |
| controls 5 nvram | missing-hash-method | 缺有效算法名，尚未完成 Image4 启动；本轮未重跑 | 存档复核 |
| controls 6 sha384 | missing-amfi | 六回调成功，缺 AMFI 接口注册；本轮未重跑 | 存档复核 |
| controls 7 sha384 | missing-amfi | 重复同一接口前置失败；本轮未重跑 | 存档复核 |
| early 1 sha384 | missing-model | 早期注册返回，根 model 缺失；本轮未重跑 | 存档复核 |
| early 2 model | static-cache-search-fault | 进入静态加载后查询异常，来源待本轮核实；因缺输入未运行 | 存档复核 |

## 构造负例与离线验证

离线测试不依赖私有输入，构造并验证以下样本均不得得到 `supported` 或 `isolated-layout-effect`：

- 来源审计：逐个摘要篡改（集合、成员、AMFI、输入、bundle、trace 清单）退出 3 且不输出判定；假/越界 `normal_ref`、摘要不符、缺文件退出 3；缺 `normal_ref`、重复 `run`/进程凭据/跟踪引用、非全新启动、乱序事件、缺返回、观察写状态、跨模式事件漂移、跨启动拼接、旧故障未复现、指针不符、声明大小未知、非加载指令、错误基址/位移/宽度/越界回绕、填充区、其他符号（含 `_cpu_state_lock`）、部分跨锁、锁字节不符、流断裂、FAR 无法解释、覆盖断档/截断、观测干扰均为退出 4；恰好止于 `S + sizeof` 仍在界内可支持 `refuted`，越出 1 字节即不再视为界内。
- 布局配平：破坏 C1–C6（替换 OSKext、链接/参数/原树摘要变化、rebuild 段摘要差、补丁链接属性/节/行数/对齐/大小/零区/代码长度变化、符号漂移、段边界变化、未列出的集合差异、锁不邻接、零区未验证、reserve 最远访问末端 65 字节或缺失、环境/ADT/QEMU 不一致）均只能得到 `not-isolated`（退出码 5）；reserve 末端等于 64 可继续核验；shift 前置零区不覆盖后方读取不会被 C5 否决；观测开关单列比较。
- 停止分类：覆盖 same-fault、other-fault、rejected、no-input、module-loaded、timeout、unclassified；验证其他模块成功不计、拒绝后 panic 不覆盖拒绝、仅内层成功不判模块加载、合成/占位缓存只称“模块已解析登记”、空段正常返回为 no-input、互斥首因与独立下一停止点。
- 其余：`check` 状态映射、磁盘公式与样本缺口、缓存来源分类、默认关闭的三处接入参数、`MarkdownLinks` 正反例。

## 局限与未验证项

- Q2 私有输入归档已交付且 SHA-256 已核对，但归档尚未解压；本轮未获准运行私有实验：step-2 的 B0 构建与冷启动、step-3 的真实 ABI 探针与审计、step-4 的对照构建、启动与比较全部 `not-run`，未生成任何真实冷启动记录。
- 环境主机约定变更（调度记录所述独立主机）待后续 PLANNING（design_revision 3）→ DESIGN_REVIEW → BA（spec_revision 2）→ SPEC_REVIEW 修订；本轮未连接该主机、未安装任何软件。
- macOS 原生无法运行 Linux ELF 构建工具链；`check --profile build` 明确报不可用并退出 3。虚拟机与转译未在本轮安装。
- 只读 gdbstub 观测器只实现了只读协议封装；在未取得真实输入前没有可验证的观测会话，`boot --observe` 不会伪造观测记录。
- 本地补丁只做了静态审查与离线 `git apply --check`；未在真实 Clang 24 构建中核对目标对象布局、锁邻接或 `__common`/`__bss` 节归属。
- `canonical_adt_digest` 的随机种子剥离与真实 `clock.adt` 模板尚未在真实 ADT 上验证。
- 实际 ABI 探针常量（三种 TrustCache 结构的 sizeof/alignof/offsetof 与锁对象大小）需在输入到位后用 `kern_trustcache` 的真实 Clang 参数重跑确认。
- 结论仅限本构建；不证明内容信任验证、操作系统启动或真机可用。

## 脱敏与提交边界

公开报告与提交只保留版本、去路径参数、摘要、相对偏移、宽度、分类、计数、事件、返回状态、布尔判断、局限与跳过依据；不含固件、组合内核、SDK、随机种子、原始地址/字节、完整寄存器或内存转储、设备标识或宿主绝对路径。产物包与原始跟踪只放在已忽略的 `results/tc28/`，不进入提交。未新增或使用 GitHub Actions，提交沿用 `[skip ci]`。
