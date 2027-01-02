# v0.28 · TrustCache 可变运行时 ABI 与布局对照（r7 私有实验）

**状态**：在获批私有实验段按 design_revision 6 / spec_revision 2 完成 S1–S7、冻结 B0、普通/观测各 2 次冷启动、来源审计、三候选构建/配平/观测与布局对照。来源判定 `supported`（E1–E6 全部 pass，退出 0，最远访问末端 16 字节 ≤ 64）；布局判定 `isolated-layout-effect`（退出码 0）。按 Q3 决定，来源判定 `supported` 且布局结论为有效对照结论，v0.28 里程碑**已完成**。项目基线为 Plan r6 的 `95790b12c75b636c093bbf3dd78de8401f680500`；实验提交为 `7917288bfb646a4ac3ee2d98a6dff057d8d269d6`（最终测试版本，其后提交仅改动 docs、reports 与 README）。

**提交绑定**：八份核心记录（`baseline.json`、`baseline-observed.json`、`rebuild.json`、`shift.json`、`reserve.json`、`origin.json`、`parity.json`、`layout.json`）的 `base_sha` 与 `experiment_sha` 均为实验提交 `7917288bfb646a4ac3ee2d98a6dff057d8d269d6`；`check-build.json`、`check-boot.json` 的 `base_sha` 为 null、`experiment_sha` 为实验提交；`smoke-sha384.json`、`smoke-model.json`、`build-summary.json` 不携带这两个字段，由 `status.json` 汇总关联。`status.json` 以 `base_sha` 记项目基线 `95790b12c75b636c093bbf3dd78de8401f680500`，以 `experiment_commit` 记实验提交，并通过 `record_binding`、`bundle_digests` 与 `raw_record_digests` 汇总各记录。`T970_EXPERIMENT_SHA` 用 `fullmatch` 按仓库提交号格式（40 位小写十六进制）严格校验，带前后空白、内嵌空白或尾随换行的取值一律拒绝（返回 null）。

- [状态汇总](../reports/trustcache-0.28/status.json) · [来源判定](../reports/trustcache-0.28/origin.json) · [启动前配平](../reports/trustcache-0.28/parity.json) · [布局对照](../reports/trustcache-0.28/layout.json) · [测试记录](../reports/tests-0.28.txt)
- 基线运行：[普通](../reports/trustcache-0.28/baseline.json) · [观测](../reports/trustcache-0.28/baseline-observed.json)；候选：[rebuild](../reports/trustcache-0.28/rebuild.json) · [shift](../reports/trustcache-0.28/shift.json) · [reserve](../reports/trustcache-0.28/reserve.json)
- 门禁与冒烟：[check build](../reports/trustcache-0.28/check-build.json) · [check boot](../reports/trustcache-0.28/check-boot.json) · [sha384](../reports/trustcache-0.28/smoke-sha384.json) · [early model](../reports/trustcache-0.28/smoke-model.json)
- 构建摘要：[build summary](../reports/trustcache-0.28/build-summary.json)；历史对照：[v0.27 Image4 实验](image4-0.27.md) · [v0.27 对照](../reports/image4-0.27/controls.json) · [v0.27 早期注册](../reports/image4-0.27/early.json)

## 执行环境与隔离边界

MACHOST 为开发与审核用 Mac，只做代码、离线测试、Ruff、链接检查、报告脱敏与提交推送。实验在 LABHOST 上以 KVM 运行的 Debian 13 x86_64 LABVM 中进行：外层直接使用 QEMU，构建虚拟机 12 vCPU / 24 GiB / 120 GiB 稀疏盘；LABVM 使用 Python 3.13.5、LLVM/clang/LLD 19.1.7、QEMU 10.0.13（外层 KVM；启动虚拟机使用 TCG、8 vCPU、8192 MiB）。LABVM 无外联网络（仅宿主回环转发调试端口），输入以只读 ISO 挂载。全程未使用真机、未新增或使用 GitHub Actions。

数据与工作目录使用别名：`$WORK`（恢复后的原构建树）、`$PRELINK`（固定 `kc_image.py`/`fileset_names.py`）、`$CACHE`（25F71 VMA2 解压缓存）、`$T970_EFI`（EFI 固件）。真实取值只在私下环境文件与获批执行环境中提供，不进入仓库、提交或公开报告。

假设：本地 XNU 的 `TrustCacheMutableRuntime_t` 只声明一个链表头指针（8 字节），而固定 25F71 的 AMFI 按更大布局在对象之外读取；v0.27 静态缓存加载期间 `_searchChainForUUID + 0x20` 的故障值来自经 `mutableRT` 越界读取相邻的 `_trust_cache_rt_lock`（并非 `_cpu_state_lock`）。

来源判定需要 E1–E6 全部通过才是 `supported`；同一产物上 `mutableRT` 指向明确且故障前全部相关访问都证实在声明对象内才是 `refuted`；其余已执行证据不足为 `inconclusive`（退出码 4）。仅在 `supported` 时进入布局对照，布局结论单独记录为 `isolated-layout-effect` / `no-layout-effect`（退出码 0）或 `not-isolated`（退出码 5），不改写来源判定。

## 私有步骤 S1–S7 实跑摘要

| 步骤 | 实跑结果 | 关键摘要 |
| --- | --- | --- |
| S1 预检 | 通过 | `ready`；宿主机状态快照只保存在私有工作区；`$LAB` 权限 700 |
| S2 虚拟机准备 | 通过 | Debian 13 genericcloud x86_64 镜像 SHA-512 与官方清单一致（`4ed4ca03…`）；cloud-init seed 仅含实验构建账号与公钥；`prep` 120 GiB 稀疏盘；安装 QEMU 10.0.13、clang/LLD 19.1.7、Python 3.13.5、zstd、设备树/EFI 工具等 449 个包并 `apt-mark hold`；禁用并 mask apt-daily* 与 unattended-upgrades，禁用 cloud-init |
| S3 冻结准备层 | 通过 | `prep` 关机后 `qemu-img check` 通过、只读 0400、`prep.sha256`=`508c1a04…e0d454`，作为后续只读 backing |
| S4 输入交付与核验 | 通过 | `sums.py make` OK 生成 `inputs.list`（`1ca0f4a8…`）与 `approved.sha256`（`745a55b5…`）；9 个输入逐文件传输；`verify-exact` 通过；生成只读 `inputs.iso`（`317b2eec…`，0400），ISO 内 9 文件摘要逐一核对一致 |
| S5 恢复层与断网隔离 | 通过 | `lab-restore` 层链 `lab-restore > prep > base`；启动参数 `restrict=on`，仅宿主回环端口转发调试；断网阳性对照 dns/mirror/host/ipv6 全部 `closed`；输入 ISO 以 `ro,nosuid,nodev,noexec` 挂载（块设备只读验证），VM 内 `verify-exact` OK |
| S6 原构建树恢复 | 通过 | 用 git bundle 传输（VM 无 GitHub 凭据）；基线检出 `95790b12…`；三个主包路径安全检查 0 不安全条目；恢复 `out/` 约 1.4 GiB；EFI 固件 SHA-256 `86493b7d…e0d69`；`relocate-t970.py` 更新 2067 个文件、0 个符号链接、1087 个链接输入；旧绝对路径无残留；构建前后树摘要一致 |
| S7 冒烟 | 通过 | 实验提交上 `sha384` 组停在 `missing-amfi`（无 early AMFI，6 回调全部返回 0；member `64ce9ba9…`、collection `ddaa497e…`）；early model 组停在 `static-cache-search-fault`（`583536a0…` / `6a3510ae…`）。与 v0.27 存档摘要不同，符合恢复说明，不主张二进制等同 |

## B0、普通/观测基线与来源判定

| 产物 | 结果 |
| --- | --- |
| B0 | `build --group baseline` 退出 0；清单摘要 `7bf1e77f…e58a0e`；collection `58622a71…c27bf4`；member/AMFI `ed2cc5b2…9ef7bf`；OSKext 仅在 B0 编译 1 次，跨组复用；`kern_trustcache` 原始对象 `d19e028c…071b92`；ABI 探针 `TrustCacheMutableRuntime_t` sizeof/align 8，`TrustCacheRuntime_t` 40，`TrustCache_t` 40；对象大小 storage=8、lock=16；布局 `S=56833416`（相对偏移）、`_trust_cache_rt_lock` 紧随 `S+8`、`zero_verified=true`；原树前后摘要一致 |
| 普通基线 | 2 次冷启动均为 `same-fault`（`_searchChainForUUID + 0x20`，`exception`，ESR `0x96000005`），`old_fault=true`，`query_reached`/`static_entered` 均为真，6 回调返回 0，各 256 事件，约 29.4–29.7 秒；记录摘要 `41b8ed52…dc7da3` |
| 观测基线 | 2 次冷启动窗口完整（`reset` 起点、`panic` 终点），各约 151–156 秒；记录摘要 `52e94a7a…8b6d78`；`normal_ref` 绑定同目录普通记录（文件 `baseline.json`、摘要与摘要字段一致） |
| 观测证据 E2–E5 | E2：`mutableRT == S == 56833416`，声明 `sizeof=8`。E3：`pc_rel=21393816`（`ldapr` 加载），`A=S+8=56833424`，宽 8 字节，越出声明对象 1 字节以上。E4：`A` 落在 `_trust_cache_rt_lock` 起点（`L=56833424`，锁大小 16），初值（seq 539）与读值（seq 545）8 字节摘要一致。E5：故障点 `pc_rel=21394940`（`_searchChainForUUID + 0x20`，`ldrb w8,[x19,#9]`），故障基址等于 E3 读值，`FAR` 与基址差 9，ESR `0x96000005`，两步值传递闭合。覆盖无断档、无写包 |
| 来源审计 | `origin.json`：`origin_verdict=supported`，退出 0，E1–E6 全部 pass，`max_end=16` ≤ 64，`abi_source=work-probe`，5 个头文件相对路径，`normal_ref_present=true`；bundle/普通/观测摘要绑定全部一致 |

实机机制：`_load_static_trust_cache` 阶段 AMFI 以 `S` 与 `S+8` 调用 `_searchChainForUUID`；`ldapr x0,[x0]` 在 `S` 读到 0（界内），在 `S+8`（`_trust_cache_rt_lock` 起始）读到锁初值 8 字节（SHA-256 摘要 `fc9daf30…8ecb10`，位宽 8），随后 `ldrb w8,[x19,#9]` 以该值为基址读 `+9` 触发数据中止（ESR `0x96000005`）并 panic（`static-cache-search-fault`）。E4 初值/读值一致，E5 值传递成立；普通与观测公共事件序列各 256 项，按规范化（忽略观测专属 `in_bounds` 与全局序号）完全一致。

## 布局配平（C1–C6）与四组对照

`trustcache_layout.py parity` 退出 0、`ready=true`，C1–C6 全部 pass。每项按公共契约记录 `id`、`status`（`pass` / `fail` / `unknown`）、`reason`、`run_refs`、`evidence_refs`、`expected`、`actual`：启动前无运行时故 `run_refs` 为空列表；`evidence_refs` 指向实际清单字段、补丁文件与集合文件；缺证记 `unknown`，反证记 `fail`，二者不混用（`E6` 缺普通组一致依据同样记 `unknown`）：

- **C1 对象复用与链接输入**：OSKext 仅 B0 编译一次（`compile_count=1`，其余组 0 且对象 SHA-256 相同）；候选链接清单只替换 `kern_trustcache` 一项，参数/顺序/原树摘要一致。
- **C2 rebuild 已加载段一致**：以原源码与归档编译路径前缀重编 `kern_trustcache`，候选对象 SHA-256 与 B0 对象逐字节相同（`d19e028c…`）；rebuild 已加载段（除 `__LINKEDIT`）逐段 SHA-256 与 B0 完全相同，含零填充；`first_diff=null`。
- **C3 补丁属性**：shift/reserve 补丁仅重排 64 字节对象中 56 字节零区与原 8 字节对象；保留符号名、外部链接、节 `__DATA,__common`、对齐 8、源码行数（1350）与 `__text` 大小（4304）；对象 DWARF 实测大小 64。
- **C4 漂移与集合差异**：shift 与 reserve 的完整符号表逐项一致、段边界与 B0 一致；跟踪的 6 个符号中仅锁漂移 +56，其余 0（storage 地址不变）。64 字节增长引起的全符号表漂移（604 个符号，+56/+64/+48）均可由 56 字节增长与对齐推导。集合差异逐条列出且无 `unexplained`：shift 72,184 处（链接器元数据 57,940、移位符号引用 13,698、移位符号指针 543、mutableRT 指针值 3），reserve 72,183 处（同前三项，mutableRT 指针值 2）。
- **C5 邻接、零值与边界**：reserve 第二读末端 16 ≤ 64；reserve 零区 `[8,64)` 且 `all_zero=true`；shift 零区 `[0,56)` 且 `all_zero=true`；锁起点均为 `P+64`。
- **C6 环境与开关**：四组环境一致；普通与观测开关单列。

候选冷启动（每组 2 次独立、全新进程/NVRAM，窗口完整）：

| 组 | 清单摘要 | 观测结果 |
| --- | --- | --- |
| baseline | `7bf1e77f…` | 旧故障复现；E4 第二读命中锁；普通/观测公共事件一致 |
| rebuild | `e930a489…` | 观测模式 2 次 `same-fault`，与基线相同停止点与 E2–E5 偏移（`A=S+8=L`，命中锁）；已加载段与 B0 一致；完整观测保留 |
| shift | `2cfb14bf…` | 观测模式 2 次 `same-fault`；`mutableRT=S+56`；E3 读地址 `A=S+64=L`（锁起点），命中锁；E4 初值/读值一致；E5 同基线；2 次一致 |
| reserve | `8dfcd455…` | 观测模式 2 次 `other-fault` 一致：`mutableRT=S`、`sizeof=8`；E3 读地址 `A=S`（相对 `S+0`）、宽 8、读值为零（在 64 字节声明对象内，`within_declared_object=true`），不再命中锁（`A-L=-64`）；`query_reached=true`、`old_fault=false`、`passed_old_site=true`、`static_entered=true`、`static_returned=true`、`target_tc_return=0`；随后在相对偏移 `43884136` 发生另一异常（ESR `0x9600004f`）并 panic。旧故障点已越过且静态加载已返回，2 次窗口完整 |

`trustcache_boot.py compare`：rebuild、shift、reserve 三候选统一要求 `mode=observed` 与完整观测（`read_only=true`、无客户机写入、窗口完整）。`compare` 对每条观测的 `E2`–`E5` 逐项校验规格 r2 的字段契约、类型与切片完整性：`E2` 需 `storage_symbol`（`_trust_cache_mut_rt_storage`）、`S`、`mutableRT`、正数 `sizeof`、非空 `abi_ref`；`E3` 需 `pc_rel`、32 位 `opcode`、`base`、`index`、`displacement`、`A`、`w`、`value`（按 `w` 字节宽）与 `seq`；`E4` 需 `lock_symbol`（`_trust_cache_rt_lock`）、`L`、正数 `lock_size`、`init_seq`、`read_seq` 与完整 `read_slice`（`2*w` 位小写十六进制），读取落在锁对象内时还需完整的 `init_slice`；`E5` 需 `fault_pc_rel`、`FAR`、格式合法的 `ESR`、逐步完整的 `flow[]`（`seq`/`pc_rel`/`src`/`dst`/`transform`/`before`/`after`）、整数字段 `fault_base` 与完整的 `fault_operand`（`base_reg`/`index`/`displacement`/`width`/`load`）。复现旧故障的运行（`old_fault`）必须给出非空 `flow`、`fault_base` 与 `fault_operand`；越过旧故障点的 reserve 运行按规格无旧故障数据流，键保留并可空，但其余子字段仍需齐全（`init_slice` 仅在读取落在锁内时必需）。任一缺失、类型不符（含布尔冒充整数）、空对象、`null` 或切片不完整即记控制问题且只判 `not-isolated`（退出 5），不给有效布局结论。结果：`origin_verdict=supported`，`layout_verdict=isolated-layout-effect`，退出 0，`parity_ready=true`，无冲突与控制问题；`layout.json` 各组保留脱敏观测并输出读落点 `read_landing`（`A_minus_S`、`A_minus_L`、`width`、`lands_on_lock`、`within_declared_object`），来源判定与原始观察未被改写。

## v0.27 九项观察的 v0.28 对照

| 来源与次序 | 原停止 | v0.28 解释 | 本轮方式 |
| --- | --- | --- | --- |
| controls 1 base | missing-product | 注册返回后缺 /product，未到查询 | 存档复核（未重跑） |
| controls 2 product | missing-manifest-properties | 缺 chosen 清单节点 | 存档复核（未重跑） |
| controls 3 manifest | null-iokit-node | 节点读取空地址，不能推定具体缺项 | 存档复核（未重跑） |
| controls 4 options | missing-chrp | ConfigureIOKit 创建 CHRP 失败，更早停止 | 存档复核（未重跑） |
| controls 5 nvram | missing-hash-method | 缺有效算法名，尚未完成 Image4 启动 | 存档复核（未重跑） |
| controls 6 sha384 | missing-amfi | 六回调成功，缺 AMFI 接口注册 | **重跑**（最终提交 `sha384` 冒烟一致） |
| controls 7 sha384 | missing-amfi | 重复同一接口前置失败 | 存档复核（同阶段不重复重跑） |
| early 1 sha384 | missing-model | 早期注册返回，根 model 缺失 | 存档复核（未重跑） |
| early 2 model | static-cache-search-fault | 进入静态加载后查询异常 | **重跑并诊断**（最终提交 early model 冒烟 `static-cache-search-fault`，随后 B0 基线与来源审计证实越界读取锁值） |

## 本轮实机发现与代码修复

1. QEMU 10 的 `-accel help`/`-help` 首行不含全部加速器，改为读取完整输出后识别。
2. 恢复树的真实 XNU 版本取自 `core/profiles/os/*/profile.toml`（按编译记录目标过滤）为 `12377.121.6`，不再从旧路径猜测。
3. 恢复的编译记录/对象 JSON 末尾带单个逗号，`read_json` 容忍单个尾逗号。
4. `llvm-objdump --macho --section-headers` 的 LLVM 19 表格式解析 `__text` 大小。
5. `llvm-nm -S` 对 Mach-O 恒报 0，改用 `llvm-dwarfdump --debug-info` 实测对象大小（storage 8、lock 16、补丁对象 64）。
6. 只读 gdbstub 观测器真机修复：单步跨越已命中/读监视点前用 `s` 并读取 `OK` 应答避免失步；`s` 加入只读包集合；支持 LDAPR（`0xF8BFC000`）解码与基址派生（E3 允许 `base==S` 或 `S+k*sizeof`）；序列输出统一去 ANSI/CR 消除虚假的 `boot arguments changed`。
7. `image4_boot.fault_details` 兼容 QEMU 10 的 `...with SPSR` 行。
8. 运行记录在首个 `_panic/panic_npx` 帧截断，避免 panic 后帧污染公共事件与故障寄存器；观测模式无 `_panic` 行时由故障推出 `stop_reason`。
9. `boot --observe` 成功时将同目录普通记录绑定为 `normal_ref`；E4 在符号表缺尺寸时用锁区间回填。
10. 观测事件 kind 统一为 `observation`（`observer_only`），满足 E6 跨模式事件分类要求。
11. 构建清单把 `kern_trustcache` 的链接清单条目规范化为 `<base>/bsd/DEVELOPMENT/kern_trustcache.o`，使基线清单条目与规范化链接清单一致（C1）。
12. 候选重编时从恢复对象 DWARF 的编译目录推导归档构建路径前缀，用 `-fdebug-prefix-map` 与 `-fdebug-compilation-dir` 还原归档路径（仅影响调试信息与零填充节地址，不改变代码/输入），并把候选对象路径长度对齐到原对象条目长度，使链接器嵌入的字符串表规模与 B0 相同；由此 rebuild 对象与 B0 逐字节相同、已加载段一致（C2）。
13. 集合差异分类器按可追溯证据分类：`mutableRT` 指针值（落在声明对象内）、移位符号精确/固定偏移指针、ADRP/ADD/LDR/STR 立即数随 56 字节漂移的地址引用、链接器元数据（`__LINKEDIT` 与 Mach-O/prelinked 头字段）；无法归因则保留 `unexplained` 使 C4 失败。
14. C4 段边界核对只比较段名/相对起点/大小（段内容摘要另由集合差异清单逐条约束），并额外要求 shift 与 reserve 段边界一致。
15. r5 返工（代码评审 CHANGES_REQUESTED）：`compare` 不再按 rebuild 自报模式决定检查，三候选统一要求 `observed` 与完整观测；未观测或观测不完整只判 `not-isolated`（退出 5），汇总按观测模式输出脱敏观测与 `read_landing`。
16. `parity` 的 C1–C6 补齐 `run_refs`（启动前为空列表）、`evidence_refs`（指向清单字段、补丁与集合文件）与 `expected`/`actual`，并区分 `unknown`（缺证）与 `fail`（反证）；`E6` 缺普通组一致依据改记 `unknown`。
17. `experiment_sha` 改为按仓库 40 位小写十六进制提交号校验；项目基线与实验提交在记录与 `status.json` 中分别绑定，八份核心记录同时写入 `base_sha` 与 `experiment_sha`。
18. 测试版本先固定在实验提交 `007c49e81b7f7cf3a4e8864739e276b188237f90`，再于现有 LABVM 环境按只读输入与隔离规则重跑全部实验步骤生成最终记录；其后提交只改动 docs、reports 与 README，测试不再变动。
19. `reports/tests-0.28.txt` 按套列出四组历史私有回归的发现、运行、通过、失败、错误、跳过、退出码与依据；无记录项写 `unknown`，未通过（linked_boot 缺 `ios-obj-running`）与未运行（fileset/provider/catalogue 缺精确样本）原因保留。
20. r6 返工（代码评审 CHANGES_REQUESTED）：`compare` 新增 `observation_field_problems()`（`trustcache_layout.py:3709`），对每条观测的 `E2`–`E5` 按规格 r2 契约逐项校验必需子字段、类型与切片/摘要完整性，并在 `observation_problems()`（`trustcache_layout.py:3991`）中调用（`trustcache_layout.py:3997`）；空对象、`null`、缺键、类型不符（含布尔冒充整数）或切片不完整均记控制问题，只判 `not-isolated`（退出 5），不再产出有效布局结论。
21. `E5` 的 `flow`/`fault_base`/`fault_operand` 与 `E4` 的 `init_slice` 仅在对应情形下必需：复现旧故障的运行必须完整给出，越过旧故障点且读取不在锁内的 reserve 运行保留键但可为空/`null`，其余 `E2`–`E5` 子字段一律必需。
22. `experiment_sha()`（`trustcache_layout.py:232`）改用 `HEX40.fullmatch`（`trustcache_layout.py:235`）严格校验 40 位小写十六进制提交号，带尾随换行、前后空白或内嵌空白的取值返回 null。
23. 测试版本先固定在新的实验提交 `7c13ed396a539f8ee5257c676728cfc3088ce315`（仅改 `trustcache_layout.py` 与 `tests/test_trustcache.py`），再于现有 LABVM 环境按只读输入与隔离规则重跑全部实验步骤生成最终记录；其后提交只改动 docs、reports 与 README，测试不再变动。
24. r7 返工（代码评审 CHANGES_REQUESTED）：`compare` 新增 `_observation_item()`（`trustcache_layout.py:3709`），在 shift 二次读锁检查（`trustcache_layout.py:4086`）、`landing_summary()`（`trustcache_layout.py:4113`）与 `read_relative_offset`/`read_width` 汇总（`trustcache_layout.py:4153`）前逐项判断 `E2`/`E3`/`E4` 与 `observation` 是否为字典；整项类型错误（非空列表、字符串等）按缺项处理，派生字段置空或安全缺省、保留 `control_problems`，仍写出结构化 `not-isolated` JSON 并以退出码 5 结束，不再抛出 `AttributeError` 或退出 1。
25. 新增覆盖三候选 × `E2`–`E4` × 非空列表/字符串共 18 例的负例，断言返回 `not-isolated`、退出 5、控制问题保留且派生字段为空或安全缺省（`tests/test_trustcache.py:2829`）；增加 18 例 CLI 用例断言均写出可解析的 `not-isolated` JSON 且退出 5（`tests/test_trustcache.py:2902`）；增加三候选非字典 `observation` 6 例（`tests/test_trustcache.py:2875`）。
26. 修复前以同一批新增用例复现 18 例 `AttributeError`（原 `trustcache_layout.py:4115`）并使新用例失败；修复后 18 例 + 6 例均按契约返回 `not-isolated`（退出 5），既有正例仍为 `isolated-layout-effect`（退出 0），空对象/`null`/缺键/子字段负例保持拒绝。
27. 测试版本先固定在新的实验提交 `7917288bfb646a4ac3ee2d98a6dff057d8d269d6`（仅改 `trustcache_layout.py` 与 `tests/test_trustcache.py`），再于现有 LABVM 环境按只读输入与隔离规则重跑全部实验步骤生成最终记录；其后提交只改动 docs、reports 与 README，测试不再变动。

## 离线测试与构造负例

- 默认测试：`python3.13 -B -m unittest discover -s tests` → Ran 280 tests，OK（skipped=39）；`test_image4.py` 8 tests OK（文件未改动）；`test_trustcache.py` 94 tests OK（skipped=1，私有回归未设置变量）；`MarkdownLinks` 2 tests OK；空/缺失私有目录回归按预期失败（退出 1）。Ruff check/format 与 `git diff --check` 均为 0。
- 构造负例覆盖：摘要篡改、假/越界 `normal_ref`、缺证/超时/中断/写包/断档/越圈/错误基址位移宽度/填充区/其他符号/部分跨锁/流断裂/FAR 无法解释均为退出 3 或 4；C1–C6 任一破坏或缺失证据、补丁属性变化、未列出集合差异、锁不邻接、零区未验证、reserve 末端 65 字节、环境或开关不符均为 `not-isolated`（退出 5）；三候选任一非 `observed` 或观测缺项/不完整（缺 `E2`–`E5` 任一项、该项为空对象/`null`/缺键、单个运行不完整、子字段缺失或类型不符、切片不完整、有客户机写入、窗口不完整）均 `not-isolated`（退出 5）；reserve 末端等于 64 可继续；shift 前置零区不否决 C5；平台门禁、停止七分类、gdbstub 只读协议、私有回归分支均有正反例。
- r5 新增/加强的契约测试：三候选观测正反例与汇总 `read_landing`/脱敏观测核对；`parity` C1–C6 字段契约、缺证 `unknown` 与反证 `fail` 区分；`audit` E1–E6 字段契约与缺证 `unknown`；`experiment_sha` 40 位提交号正反例与记录携带；文档/报告对项目基线、实验提交、逐套统计、C 契约与观测汇总的一致性断言。
- r6 新增/加强的契约测试：三候选逐组逐项清空 `E2`–`E5`（空对象、`null`、缺键，共 12 组 × 3 变体）与只清空单次运行（`runs[0]`/`runs[1]` 各 12 例）均为 `not-isolated`（退出 5）；逐项删除必需子字段（含 `E4` 的锁与切片、`E5` 的 `flow` 步骤与 `fault_operand` 键）均阻止有效结论；类型不符（字符串/负数/布尔冒充整数/32 位以上 `opcode`、超宽 `value`、非 2 位对齐或大写十六进制切片、截断切片、畸形 `ESR`）同样阻止；正例仍为 `isolated-layout-effect`（退出 0）；reserve 越过旧故障点的缩减契约（`flow=[]`、`fault_base=null`、`fault_operand=null`、无 `init_slice`）在其余子字段齐全时仍有效、缺失任一项即阻止；`experiment_sha` 拒绝尾随换行、前后空白与内嵌空白。
- r7 新增/加强的契约测试：三候选 × `E2`–`E4` × 非空列表/字符串共 18 例负例（单次运行整项替换）断言 `not-isolated`、退出 5、保留 `control_problems` 且派生字段为空/安全缺省；同 18 例经 `trustcache_boot.py compare` CLI 断言写出可解析的 `not-isolated` JSON 且退出 5；三候选非字典 `observation` 6 例同样返回 `not-isolated`/退出 5；上述新增用例在修复前代码上均失败（`AttributeError`，原 `trustcache_layout.py:4115`），修复后通过；既有正例与空对象/`null`/缺键/子字段负例保持原结论。
- LABVM 私有回归结果见 [测试记录](../reports/tests-0.28.txt)。测试记录与状态报告已同步到 r7 完成状态。

## 复核命令

MACHOST 离线（无私有输入亦可）：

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

LABVM（私有输入与实验提交 `7917288bfb646a4ac3ee2d98a6dff057d8d269d6`，结果留在未提交的 `results/tc28/`）：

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

## 局限与未验证项

- 结论仅限本构建与已验证输入摘要；不证明内容信任验证、操作系统启动、IOKit 匹配或真机可用。r3 阶段遗留的离线 `BLOCKED`/`not-run` 状态已由本轮实跑结果取代；v0.27 九项中的 controls 1–5、controls 7 与 early 1 在本轮未完成重跑（`not-run`），仍为存档复核。
- 提交绑定：项目基线为 `95790b12c75b636c093bbf3dd78de8401f680500`（`status.json` 的 `base_sha`）；实验提交为 `7917288bfb646a4ac3ee2d98a6dff057d8d269d6`，写入八份核心记录的 `base_sha` 与 `experiment_sha`，以及两个 check 记录的 `experiment_sha`（其 `base_sha` 为 null）；smoke 与 build-summary 记录不含这两个字段，由 `status.json` 汇总关联。`T970_EXPERIMENT_SHA` 用 `fullmatch` 按仓库 40 位小写十六进制提交号严格校验（64 位摘要校验仅用于数据摘要，不用于提交号；带空白或尾随换行的取值拒绝）。
- rebuild 清单中的 `layout.rebuild_identical=false` 表示完整集合文件字节不等（仅 `__LINKEDIT` 中 5 处对象路径字符串相关差异）；C2 比较的已加载段逐字节一致。为复现归档链接结果，候选重编使用从恢复对象 DWARF 推导的归档路径作调试前缀并保持对象路径长度一致；未修改原树或归档输入。
- 历史私有回归（逐套统计见 [测试记录](../reports/tests-0.28.txt)）：linked_boot 在 LABVM 运行，发现 3、运行 3、通过 2、失败 0、错误 1、跳过 0、退出码 1（内核样本摘要与存档 `linked-0.18/scaled` 一致，但交付归档不含 `ios-obj-running`，`running_compare` 读取缺失的 `osfmk/DEVELOPMENT/timer_call.o` 报 `FileNotFoundError`，不记为通过）；fileset、provider、catalogue 的精确样本未随本轮输入交付到 LABVM，未运行，其私有回归计数均标 `unknown`（默认发现中相应私有用例仍跳过）。
- 测试版本固定在实验提交 `7917288bfb646a4ac3ee2d98a6dff057d8d269d6`；实验提交之后的提交仅改动 docs、reports 与 README，测试不再变动；最终测试在最终提交（同一测试版本 + 最终文档/报告）上运行。
- 只读 gdbstub 观测器在真实 QEMU/固件上验证了断点/读监视点、应答配对与 E2–E5 证据；仍未验证真机或其它固件版本。故障指令解码覆盖 AArch64 无符号偏移与未缩放 imm9 加载及 LDAPR，其他编码退化为寄存器差值推断且不据此判为旧故障。
- 私有输入归档与原始运行记录（含完整事件、原始字节与宿主信息）不进入仓库；仓库报告为脱敏投影（原始字节/运行值替换为摘要，`process_launch_id` 等不发布）。
- `canonical_adt_digest` 与 ABI 探针在本轮真实输入上运行并绑定；spec r2 未定义 `participants` 字段；`verify-exact` 属于仓库外私有工具 `sums.py`（F3），不在仓库允许路径内。

## 脱敏与提交边界

公开报告与提交只保留版本、去路径参数、摘要、相对偏移、宽度、分类、计数、事件序列摘要与计数、返回状态、布尔判断、局限与跳过依据；不含固件、组合内核、SDK、随机种子、原始地址/字节、完整寄存器或内存转储、设备标识或宿主绝对路径。报告 JSON 为私有原始记录的脱敏摘要/投影；原始记录只存放在 LABVM 的未提交 `results/` 与 MACHOST 私有工作区。本轮按 F1 用 `redact_selftest.sh`（OK 30）、`scan_commit.sh HEAD`（CLEAN diff / CLEAN commits）与 16 份发布文件逐一 `redact_scan.sh`（全部 CLEAN）复核。未新增或使用 GitHub Actions，提交沿用 `[skip ci]`。

## 勘误（v0.29 追加，不改正文）

以下八项由 v0.29 规格 r3 的勘误清单追加，只澄清字段含义与复现前置，不改写 v0.28 的任何判定、结论或存档记录：

1. `target_tc_return` 是 AMFI 扩展启动回调的返回值，不能作为静态 `loadModule` 的返回码；v0.29 起该字段的适用范围在运行记录中另记 `target_tc_return_scope: "amfi-extension-start"`。
2. `static_returned` 表示观测中出现了 `outer_return` 事件，`outer_returned` 表示旧分类器采纳了该事件；`reserve` 存档为前者 true、后者 false，不能据此断言外层已配对。
3. 旧的 `truncated` 出自裸模块解析。缓存附件的容器结构与模块数以本轮实测为准，未证实的写待确认；v0.29 的 `parse_cache_container` 只按容器格式解析，不据此认定附件可信。
4. 链接前须先由构建树设置 `PATH` 与 `LD_LIBRARY_PATH`，并实际试运行链接器确认可执行（`boot_runs.tool_environment` 与 `boot_runs.check_linker`）。
5. `ios-obj-running` 缺件指旧三主包恢复范围；`extra` 分卷另按 v0.29 的 step-0 清单核对。
6. `early model` 的摘要与集合差异条数仅属当次构建实例，不是固定值。
7. 旧 `status` 里的 `base_sha` 是项目基线，八份核心记录里的是实验提交，两份 check 记录为 null；v0.29 的新记录分开写 `project_base_sha` 与 `experiment_commit`。
8. 修复前三个方法均报错：`E2`–`E4` 的 18 例在旧记录第 4115 行，整个 `observation` 的 6 例中 2 例在旧记录第 4081 行报错、另 4 例正常拒绝；旧测试记录第 63、79 行同此说明。

9. v0.29 r4 实测：旧入口观察清单（`image4_boot.checkpoints`）下 guard 阶段（base/product/nvram）稳定给出各自的缺失项 panic；在该清单上增加任意一个观察地址（含从未执行的地址）会使这些启动改走另一条路径（`_bzero` 无效地址写故障后以未登记文本 panic）。本项只记录环境事实，不改写 v0.28 的判定、结论或存档记录。
