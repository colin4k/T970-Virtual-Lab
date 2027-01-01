# v0.28 · TrustCache 可变运行时 ABI 与布局对照（离线实现 r3）

**状态**：离线工具、测试与脱敏文档已按 design_revision 6 / spec_revision 2 修正并自测。Q2 私有输入归档已由用户交付到本机且 SHA-256 清单已由 Scheduler 只读核对通过，但归档尚未解压；实验主机与虚拟机尚未准备，本轮仅完成仓库内离线修正，构建、冷启动、观测与布局对照全部为 `not-run` / `BLOCKED`（退出码 3）。按 Q3 决定，离线成果**不构成 v0.28 里程碑完成**，v0.28 **尚未完成**。本轮未连接实验主机、未安装软件、未读取归档或运行 QEMU。

- [交接手册](T970_Virtual_Lab_Agent_Handoff_2027-01-01.md) · [v0.27 Image4 实验](image4-0.27.md) · [v0.27 对照](../reports/image4-0.27/controls.json) · [v0.27 早期注册](../reports/image4-0.27/early.json)
- [测试记录](../reports/tests-0.28.txt) · [状态汇总](../reports/trustcache-0.28/status.json) · [check boot](../reports/trustcache-0.28/check-boot.json) · [check build](../reports/trustcache-0.28/check-build.json)

## 执行环境与假设边界

MACHOST 为开发与审核用 Mac，只做代码、离线测试、Ruff、链接检查、报告审核与提交推送，不创建虚拟机、不构建内核、不启动实验 QEMU。实验在 LABHOST 上以 KVM 运行的 Debian 13 x86_64 LABVM 中执行：外层直接使用 QEMU，12 vCPU、24 GiB、120 GiB 稀疏盘；LABVM 使用 Python 3.13、LLVM 19.1.7，内层 QEMU 10.0.13 使用 TCG，8 vCPU、8192 MiB。数据与工作目录使用 `$DATAMOUNT`、`$LAB`、`$VMROOT`、`$WORK`、`$PRELINK`、`$CACHE` 等别名，真实取值只在私下环境文件与获批执行环境中提供。禁止真机与 GitHub Actions。

假设：本地 XNU 的 `TrustCacheMutableRuntime_t` 只声明一个链表头指针（8 字节），而固定 25F71 的 AMFI 按更大布局在对象之外读取；v0.27 静态缓存加载期间 `_searchChainForUUID + 0x20` 的故障值来自经 `mutableRT` 越界读取相邻的 `_trust_cache_rt_lock`（并非 `_cpu_state_lock`）。

来源判定需要 E1–E6 全部通过才是 `supported`；同一产物上 `mutableRT` 指向明确且故障前全部相关访问都证实在声明对象内才是 `refuted`；其余已执行证据不足为 `inconclusive`（退出码 4）。仅在 `supported` 时进入布局对照，布局结论单独记录为 `isolated-layout-effect` / `no-layout-effect`（退出码 0）或 `not-isolated`（退出码 5），不改写来源判定。

## 输入、授权与缺项

| 输入 | 来源或摘要 | 当前状态 |
| --- | --- | --- |
| 原构建树 `$WORK` | 含 `running`、编译记录与 `out/extension-review/prelink` | 本机归档已交付并核对 SHA-256，**尚未解压** |
| 25F71 解压缓存 `$CACHE` | SHA-256 `9fcf2b2caaf39798f49929139013242b41256abc8b6960bd07ce999497833e73` | 本机归档已交付并核对 SHA-256，**尚未解压** |
| `$PRELINK` | 固定 `kc_image.py`、`fileset_names.py` | 本机归档已交付并核对 SHA-256，**尚未解压** |
| EFI 固件 `$T970_EFI` | v0.27 摘要 `86493b7d…e0d69` | 本机归档已交付并核对 SHA-256，**尚未解压** |
| LABHOST 与 LABVM | Debian 13 x86_64、KVM、QEMU 10.0.13、LLVM 19.1.7 | 未准备；本轮未连接、未安装 |
| Ruff | 本轮以临时虚拟环境安装 0.17.8，仅用于离线检查 | 已记录 |

Q2 未授权重建或重新获取 25F71 输入；已交付归档保持只读，不解压到仓库，不复制私产物流入提交。`check` 只读，不安装、不下载、不建虚拟机、不启动 QEMU。macOS 原生环境下 `build` 与 `boot` 两个 profile 都返回 3：`build` 明确报告原生 Linux ELF 工具链不可用并拒绝降级，`boot` 报告实验 VM 需要的 Linux x86_64 环境与缺失输入；旧转译提示已删除。

## 子命令、证据与判定

| 子命令 | 行为 |
| --- | --- |
| `trustcache_layout.py check --profile build\|boot` | 只读核对两个 profile 的输入、工具、版本、摘要与磁盘余量，逐项输出 `present`/`missing`/`mismatch`/`unapproved`，不输出宿主绝对路径。`build` 仅 Linux x86_64 可过，其他 Linux 架构 mismatch/3，macOS 原生明确拒绝；缺任一必需输入为 not-run/3，不启动 QEMU、不生成启动记录 |
| `trustcache_layout.py audit` | 同时接收 B0 与 step-2 观测记录，重算摘要与绑定；集合、成员、AMFI 输入或 trace 清单任一不一致为 3 且不输出判定。按实际 `kern_trustcache` 编译参数探测 ABI（三种 TrustCache 结构的 sizeof/alignof/offsetof 与两个对象大小，缺证 unknown），逐次输出 E1–E6 的 pass/fail/unknown |
| `trustcache_layout.py parity` | 启动前核 C1–C6：OSKext 仅 B0 编译一次并跨组复用、链接清单只替换 `kern_trustcache`、rebuild 已加载段逐字节一致、补丁保留符号/外部链接/节/对齐/行数且同为 64 字节、符号与段漂移可解释、集合差异仅限列出的 mutableRT 指针位置、锁邻接与零值、reserve 最远访问末端 ≤ 64，四组环境一致 |
| `trustcache_boot.py build` | 编译前同时验证 build 与 boot 两个 profile；只编译一次 OSKext 并生成私有产物包 B0（内核成员、集合、符号表、检查点、链接清单、OSKext 对象、`kern_trustcache` 对象、ABI 探针与清单摘要）。候选组从 B0 复用 OSKext 及其他对象，仅替换 `kern_trustcache`。origin 非 `supported` 或最远访问末端超过 64 字节时停止且不生成候选 |
| `trustcache_boot.py boot` | 必须显式传入 `--bundle`、`--work`、`--prelink`、`--cache`；普通每次总计 180 秒、进入内核后 75 秒，观测每次上限 900 秒并单列计时。`--observe` 启动只读 gdbstub 会话（断点、读监视点与内存/寄存器读取；拒绝任何写寄存器或内存的包），记录真实事件与 E2–E5 证据；中断、断档、截断或超时只记为未完整/超时，不推断故障消失 |
| `trustcache_boot.py compare` | origin 为 `refuted` 时按判定跳过并列三候选 `skipped-by-origin`（退出 0）；`inconclusive` 同样按判定跳过（退出 4）；缺输入或绑定不符为 3；仅 `supported` 且 parity 就绪才比较四组并输出 `isolated-layout-effect` / `no-layout-effect`（0）或 `not-isolated`（5），保留来源判定与原始观察 |

退出码：`0` 阶段完成（含有效反证或无布局效应）、`1` 内部执行错误、`2` 参数错误、`3` 缺必需项/未授权/绑定不符（not-run，无有效判定）、`4` 已执行但来源 inconclusive、`5` 对照 not-isolated。unittest、主机工具与 F1 独立计码。

事件与停止分类取自真实跟踪：函数入口、回调返回、模块入口/返回（区分目标模块与其他模块）、`_load_static_trust_cache` 外层返回点与观测事件分别记录；`caller_ok`/`arg_ok` 由实际寄存器与配对推导，缺失为 unknown 而非固定值。七类停止按最早明确决定事件互斥归类，另记 `last_success`、`first_stop`、`next_stop`；合成或占位缓存只称“模块已解析登记”。

## 唯一变量与对照组

| 组 | 唯一变化 | 启动前核对 | 预期 | 私有运行 |
| --- | --- | --- | --- | --- |
| baseline | 使用冻结产物包 B0 | 普通 2 次、观测 2 次 | 旧故障；观测显示第二读命中 `_trust_cache_rt_lock` | `not-run` / BLOCKED |
| rebuild | 用原源码重编 `kern_trustcache` | C1、C2 | 已加载段与 B0 一致，旧故障 | `not-run` / BLOCKED |
| shift | 64 字节对象，56 字节零区在对象前（`[0,56)`，对象从 56 起） | C1–C6 | 第二读仍命中锁，旧故障 | `not-run` / BLOCKED |
| reserve | 64 字节对象，56 字节零区在对象后（`[8,64)`） | C1–C6（含最远访问末端 ≤ 64） | 第二读落入预留区得零，记录是否越过旧故障点 | `not-run` / BLOCKED |

本地补丁保留原符号名 `trust_cache_mut_rt_storage`、外部链接、所在节、对齐与源码行数，两个补丁只交换 56 字节零区与 8 字节原对象的位置。补丁针对 XNU `ac9718fb1af618d5ce8678d0dc6e8a58f252216f` 的 `bsd/kern/kern_trustcache.c` 生成，离线测试验证补丁上下文可应用且增删行数相等。

## 复核命令

公开文档不带宿主路径；私有步骤在当前 MACHOST 上均为 `not-run`（退出 3），不生成启动记录。离线命令可立即执行：

```bash
python3.13 -B -m unittest discover -s tests -v
python3.13 -B -m unittest discover -s tests -p test_image4.py -v
python3.13 -B -m unittest discover -s tests -p test_trustcache.py -v
python3.13 -B -m unittest discover -s tests -p test_trustcache.py -k MarkdownLinks -v
T970_TEST_TRUSTCACHE="$PWD/results/tc28/absent" python3.13 -B -m unittest discover -s tests -p test_trustcache.py -v
ruff check --no-cache .
ruff format --check --no-cache .
git diff --check
```

以下命令仅在获批的 LABVM 环境执行（当前均为 `not-run` / BLOCKED）：

```bash
python3 -B trustcache_layout.py check --profile build --work "$WORK" --prelink "$PRELINK" --cache "$CACHE" --json results/tc28/check-build.json
python3 -B trustcache_layout.py check --profile boot --work "$WORK" --prelink "$PRELINK" --cache "$CACHE" --json results/tc28/check-boot.json
python3 -B trustcache_boot.py build --group baseline --work "$WORK" --prelink "$PRELINK" --cache "$CACHE" --bundle results/tc28/B0
python3 -B trustcache_boot.py boot --bundle results/tc28/B0 --work "$WORK" --prelink "$PRELINK" --cache "$CACHE" --repeat 2 --json results/tc28/baseline.json
python3 -B trustcache_boot.py boot --bundle results/tc28/B0 --work "$WORK" --prelink "$PRELINK" --cache "$CACHE" --observe --repeat 2 --json results/tc28/baseline-observed.json
python3 -B trustcache_layout.py audit --bundle results/tc28/B0 --evidence results/tc28/baseline-observed.json --work "$WORK" --prelink "$PRELINK" --cache "$CACHE" --json results/tc28/origin.json
for g in rebuild shift reserve; do python3 -B trustcache_boot.py build --group "$g" --from results/tc28/B0 --origin results/tc28/origin.json --work "$WORK" --prelink "$PRELINK" --cache "$CACHE" --bundle "results/tc28/$g" || exit; done
python3 -B trustcache_layout.py parity --base results/tc28/B0 --rebuild results/tc28/rebuild --shift results/tc28/shift --reserve results/tc28/reserve --json results/tc28/parity.json
for g in rebuild shift reserve; do python3 -B trustcache_boot.py boot --bundle "results/tc28/$g" --work "$WORK" --prelink "$PRELINK" --cache "$CACHE" --observe --repeat 2 --json "results/tc28/$g.json" || exit; done
python3 -B trustcache_boot.py compare --origin results/tc28/origin.json --parity results/tc28/parity.json --baseline results/tc28/baseline.json --observed results/tc28/baseline-observed.json --rebuild results/tc28/rebuild.json --shift results/tc28/shift.json --reserve results/tc28/reserve.json --json results/tc28/layout.json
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

- 来源审计：逐个摘要篡改（集合、成员、AMFI、输入、bundle、trace 清单）退出 3 且不输出判定；假/越界 `normal_ref`、摘要不符、缺文件退出 3；缺 `normal_ref`、重复 `run`/进程凭据/跟踪引用、非全新启动、乱序事件、缺返回、观察写状态、跨模式事件漂移、跨启动拼接、旧故障未复现、指针不符、声明大小未知、非加载指令、错误基址/位移/宽度/越界回绕、填充区、其他符号（含 `_cpu_state_lock`）、部分跨锁、锁字节不符、流断裂、FAR 无法解释、覆盖断档/截断、观测干扰、观测窗不完整与超时记录均为退出 4；恰好止于 `S + sizeof` 仍在界内可支持 `refuted`，越出 1 字节即不再视为界内。
- 布局配平：破坏 C1–C6（替换 OSKext、重复编译或编译日志不一致、链接清单替换错误条目、链接/参数/原树摘要变化、rebuild 段摘要差或声明首差、补丁链接属性/节/行数/对齐/大小/零区/代码长度变化、符号漂移、段边界变化、未列出的集合差异、锁不邻接、零区未验证或组别错误、reserve 最远访问末端 65 字节或缺失、环境/ADT/QEMU 或观测开关缺失）均只能得到 `not-isolated`（退出码 5）；reserve 末端等于 64 可继续核验；shift 前置零区不覆盖后方读取不会被 C5 否决；观测开关单列比较。
- 平台与门禁：模拟 Darwin arm64、Linux aarch64、Linux x86_64 的 build/boot 双 profile；验证缺输入 not-run/3、macOS 两个 profile 均 3 且明确报 Linux ELF 不可用并删除旧转译提示、编译前同验双 profile、缺 prelink/cache 返回 3 且不启动。
- 停止分类与观测：以真实形状事件（模块入口/返回、Image4/AMFI 注册与返回、静态加载、外层返回、异常与 panic、观测点）验证互斥分类、下一停止点、调用方/参数配对缺失时不作决定；模拟 gdbstub 拒绝写包、校验和错误、连接中断与超时，证明中断不产生完整窗口、缺证按 unknown 处理，合成/占位缓存只称“模块已解析登记”。
- 私有回归：`T970_TEST_TRUSTCACHE` 未设时跳过并计数，设为空值或缺任一应有样本即失败；`refuted` 分支不要求 `parity.json`/`layout.json`，`supported` 分支必需二者并交叉核对摘要与来源一致；已修复测试中局部变量遮蔽模块的问题。
- 其余：`check` 状态映射、磁盘公式与样本缺口、缓存来源分类、默认关闭的三处接入参数、`MarkdownLinks` 正反例。

## 局限与未验证项

- 本轮只完成仓库内离线修正与测试；Q2 私有输入归档尚未解压，未运行构建、冷启动、观测、来源判定、配平或对照，任何私有命令均为 `not-run`。主机/VM/私有实验留待下一段，待 `qemu-system-x86` 等主机准备就绪后进行。
- 只读 gdbstub 观测器已实现协议与只读会话逻辑，并用模拟传输、模拟中断与超时测试；尚未在真实 QEMU/固件上验证断点/读监视点支持、事件配对或 E2–E5 实测证据。若真实会话返回读数或指令形态与预期不符，只能得到 unknown/inconclusive。故障指令解码覆盖 AArch64 无符号偏移与未缩放 imm9 加载，其他编码退化为寄存器差值推断且不据此判为旧故障。
- 私有实验环境（LABHOST Debian 13 x86_64 虚拟机、外层 KVM、输入盘与隔离）尚未准备或复核；本轮未连接该主机、未安装软件。
- 本地补丁只做静态检查与离线 `git apply --check`；OSKext 单次编译与跨组复用的真实链接清单、对象布局、锁邻接和节归属未在真实 Clang 24 构建中验证。
- `canonical_adt_digest` 的随机种子剥离与真实 `clock.adt` 模板尚未在真实 ADT 上验证；ABI 探针常量需在输入到位后用 `kern_trustcache` 的真实 Clang 参数重跑确认。
- spec r2 未定义 `participants` 字段；`verify-exact` 属于仓库外私有工具 `sums.py`（F3），不在仓库允许路径内，均未在本段改动。
- 结论仅限本构建；不证明内容信任验证、操作系统启动或真机可用。

## 脱敏与提交边界

公开报告与提交只保留版本、去路径参数、摘要、相对偏移、宽度、分类、计数、事件、返回状态、布尔判断、局限与跳过依据；不含固件、组合内核、SDK、随机种子、原始地址/字节、完整寄存器或内存转储、设备标识或宿主绝对路径。产物包与原始跟踪只放在已忽略的 `results/tc28/`，不进入提交。未新增或使用 GitHub Actions，提交沿用 `[skip ci]`。
