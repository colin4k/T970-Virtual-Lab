# v0.29 · 启动观察与可信输入管理（P1 · 离线实现 + 私有步骤段 r2）

**状态**：r2 在 r1 离线实现之上执行了私有步骤段：step-0 前置门禁通过，controls 冻结并复现公开摘要，B0 与 reserve 旧包核对可用，Q1 六件重建五件与历史 pin 完全一致、一件不等价单列；preflight 通过。step-6 的两次会话、aux 标定与旧入口冒烟在准入阶段被拒绝（`callsite-count`，零启动），因此矩阵未冻结、`repeat`/`publish` 未运行，**P1 未完成**。基线 `dc87b310889c89fedc4c38f05d5f412d75d208c7`，实验提交 `35c71446ce6655eee2598546f9b150abc2ad2e40`；设计修订 r3、规格修订 r3（[Plan r3](https://github.com/colin4k/T970-Virtual-Lab/issues/2#issuecomment-8295679858) · [规格 r3](https://github.com/colin4k/T970-Virtual-Lab/issues/2#issuecomment-8296110057)）。

- 证据：[状态](../reports/startup-0.29/status.json) · [会话 1](../reports/startup-0.29/session-1.json) · [会话 2](../reports/startup-0.29/session-2.json) · [重复性](../reports/startup-0.29/repeat.json) · [符号](../reports/startup-0.29/symbols.json) · [预检](../reports/startup-0.29/preflight.json) · [测试记录](../reports/tests-0.29.txt)

## 私有步骤段 r2 结果与阻塞（LABVM）

私有步骤在 LAB 内、LABVM 的独立受限层（`lab-dev`，由 `lab-restore` 派生；`lab-restore` 在停机后首次冻结）中执行；未修改 Tester/前段派生层或记录层，未使用 sudo（LABHOST），LABVM 内只按既有流程提权挂载只读输入盘。真实词表只在本机与私有记录中使用，公开正文只记数量、摘要与结果。

- **step-0（E1–E8）通过**：F1 四个工具摘要与 Plan r6 一致；真实词表 12 项（普通文件、0600、逐行 LF，覆盖 `redact.py` 全部必填实值与本轮私有别名实值）；自检 `OK 30`（zsh；bash 3.2 因全角标点解析失败，沿用既有说明）；每词单独注入返回 1、干净对照 0、缺项或坏权限 2。断网启动后 `restrict=on` 出现 1 次、仅回环监听；无 IPv4/IPv6 默认路由，DNS、镜像、宿主端口与外联全部关闭；输入盘只读挂载，九个输入逐一核对摘要一致；构建与启动 profile 检查均 `ready`；extra 分卷只读列目录（274,952 条目），按名单解出历史样本到独立历史目录：8 个对象两侧、`clock.adt`、内核镜像、`verify19/trial/internal.macho`（`75e0f359…`）共 19 项全部与公开摘要一致；B0、reserve 旧包清单（`7bf1e77f…`、`8dfcd455…`）与发布记录一致，未覆盖旧包、无需重建。
- **Q1 六件重建（独立副本，仅用交付归档内的源码、编译器与工具）**：副本位于 LABVM 内新建的独立目录（别名 `rebuild-root`，其目录别名复现历史构建根前缀，使链接器内嵌对象路径字符串与历史一致）；从 extra 分卷解出 `verify19` 树作 provider 根、其余从主包副本逐项迁移路径；只用归档内工具（`local/llvm/bin/clang-24`、`local/CommandLineTools/usr/bin/ld` 及配套库、仓库脚本）。五件与历史 pin 逐字节一致：`fileset-0.22 ordered/member.macho`（`df4f24d9…`）、`lab.macho`（`794f7fef…`）、`catalogue-0.26 linked/source.o`（`84d92018…`）、`attempt2.o`（`919683ec…`）、`attempt4.o`（`8271e0dd…`）。第六件 `catalogue-0.26 linked/member.macho` 实测 `d710bb7d…` 与历史 pin `3c0d5b53…` 不符：链接输出内嵌对象路径（N_OSO），同一输入改换输出目录即得到第三种摘要（已实测），历史云端仓库根路径不可从交付归档恢复，因此按规格单列差异、不改 pin，受影响套件判非等价。六件即使一致仍全部标重建件。逐件证据（构建方法、命令、工具版本、输入与来源成员摘要、历史字段、期望/实际/差异、独立副本别名与地点）保存在私有重建记录，公开摘要见 [状态](../reports/startup-0.29/status.json)。
- **step-1/step-4 符号与冻结对照**：固定缓存解析出的两个故障锚点为 `null-iokit-node`（AppleImage4 的节点读取函数内 `+0x24`）与 `static-cache-search-fault`（`_searchChainForUUID+0x20`，边界来源 `next-symbol`），接口字段 `amfi_interface_rel=0xa69f30` 与 v0.28 一致；探针记录 `TCReturn_t` 布局（4 字节，偏移 0/1/2）、23 项错误码表（`FF` 不入表）、3 种缓存版本与 20/22/24 字节条目及 152 个头文件摘要。`freeze controls` 在 LABVM 上得到成员 `64ce9ba9…`、集合 `ddaa497e…`，与发布值一致；真实缓存副本单改一字节后 `preflight` 退出 3、`run` 退出 3，启动 0 且无 `started` 记录。
- **step-6 准入阻塞（`callsite-count`）**：`preflight` 在真实环境通过（已准入、启动 0）。随后按规格解析静态加载外层函数 `_load_static_trust_cache`（相对区间 `0x26a7374..0x26a7878`）时，`static_load_sites` 在该区间找到 **三个**带链接间接调用 `blraa x8, x17`（相对偏移 `0x26a7494`、`0x26a758c`、`0x26a76a8`），而规格 BR-5/AC-R3-14 要求唯一调用点并对零/多处一律拒绝。准入因此以 `callsite-count` 拒绝：两个会话各写 `not-run`/退出 3/启动 0/无 `started`，四个 `aux`（旧入口一条 manifest+sha384、一条 early model，标定，重建）同样零启动拒绝，矩阵因未标定未冻结，`repeat`/`publish` 未运行。未猜测或挑选任何调用点，也未改动规格门槛。
- **step-5 逐套台账**：35 项环境变量套件与 5 项其他条件、P1 新增 1 项逐一登记并实跑：41 行中 5 行 `ran`（`linked_boot` 用已核 extra 样本 3 项通过、`provider` 10 项通过、`fileset` 用等价重建件 6 项通过并标重建、`trustcache` 旧私有结果 107 项通过、主机 C 编译器 1 项通过）、36 行 `not-run` 有原因（20 项 launching 因输入未交付 `input-missing` 且零启动；`catalogue` 因重建件不等价 `digest-mismatch` 且标 unverified；其余 offline 与 P1 会话套件 `input-missing`；OdinMac 3 项 `odinmac-missing`）。汇总非零但台账完整；`catalogue` 重建件另行实跑记录实际失败（历史 pin 校验拒绝，退出 1），不抹掉。
- **step-7**：本地与 LABVM 全量回归、Ruff/格式、`git diff --check`、真实词表 F1 自检与扫描、冻结路径与历史文档核对均通过；`T970_TEST_BOOT_RUNS` 显式运行因缺 `repeat.json` 如实失败（退出 1），不记为通过。

## 范围与假设

本段只在 MACHOST 做仓库内离线实现与离线测试：不连接 LABHOST/LABVM、不读取私有归档、不运行真实 QEMU、不执行任何 sudo。离线验收使用合成镜像、合成帧与进程替身；`image4_boot.py`、`trustcache_boot.py boot` 三条旧入口调用链用替身覆盖构建、符号读取与进程创建，其余路径真实执行。

假设（沿用 v0.28 与规格 r3）：旧的 `target_tc_return` 是 AMFI 扩展启动回调返回值，不能作为静态 `loadModule` 返回码；已知故障点的固定来源是 v0.27/v0.28 已发布记录，函数归属由成员符号表在启动前求取，不写死在入口代码里。仅虚拟实验，不部署，合并由用户决定。

## 路径与改动边界

改动只落在 18 项非冻结允许路径内：`README.md`、`boot_evidence.py`、`boot_runs.py`、`docs/startup-0.29.md`、`docs/trustcache-0.28.md`（仅末尾追加勘误）、`image4_boot.py`、`image4_collection.py`、`linked_boot.py`、`reports/startup-0.29/**`、`reports/tests-0.29.txt`、`tests/test_accounting.py`、`tests/test_boot_evidence.py`、`tests/test_boot_runs.py`、`tests/test_negative_inputs.py`、`tests/test_trustcache.py`、`tools/test_accounting.py`、`tools/xnu/trustcache_return_abi.c`、`trustcache_boot.py`。r2 的代码改动为 `boot_evidence.py`、`boot_runs.py`、`tools/test_accounting.py`、`tests/test_boot_evidence.py`、`tests/test_boot_runs.py`（实验提交），之后只改 `docs/`、`reports/`。

六项冻结路径零改动：`reports/tests-0.28.txt`、`reports/trustcache-0.28/**`、`tools/xnu/trustcache-reserve.patch`、`tools/xnu/trustcache-shift.patch`、`tools/xnu/trustcache_abi.c`、`trustcache_layout.py`。`tests/test_image4.py`、`docs/T970_Virtual_Lab_Agent_Handoff_2027-01-01.md` 与其他历史文档零改动；不改 v0.28 的判定与结论。不使用或新增 GitHub Actions；提交带 `[skip ci]`。

## 模块职责

- `boot_evidence.py`（纯函数，不启动进程、不写文件）：Mach-O 符号范围 `function_range`、静态加载调用点 `static_load_sites`、规则解析 `resolve_fault_rules`、故障归因 `attribute_fault`、附件容器 `parse_cache_container`、返回码解码 `decode_return`、调用闭合与分类 `classify_run`、行完成 `evaluate_row`（B-1…B-14）、覆盖 `run_coverage`/`coverage_sources`、重复性 `compare`、稳定摘要 `stable_sha256` 与输入指纹 `input_fingerprint`、异常顺序 `validate_exception_order`。
- `boot_runs.py`：P1 十行矩阵模板与冻结、`preflight`/`admit_suite`（同一套准入判定）、`run`、`aux`、`repeat`、`publish`（字段允许清单投影）、工具链 `tool_environment`/`check_linker`、Q1 重建证据 `validate_rebuild_record`。
- `tools/test_accounting.py`：35 项环境变量跳过登记（20 launching / 15 offline）与 5 项其它条件跳过（OdinMac 3、主机 C 编译器 1、`T970_TEST_TRUSTCACHE` 1，合计 40）、扫描核对、计数等式、QEMU 拒绝替身与逐套台账。
- `tools/xnu/trustcache_return_abi.c`：返回 ABI 探针（`TCReturn_t` 布局、错误码表、缓存容器版本、头文件可用性），不修改内核源码。

## P1 矩阵（十个固定行标识）

| row_id | bundle_role | stage | observer | limits | expected_stop | location | module_return |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ctl-base | controls | base | trace | default | missing-product | n/a | none |
| ctl-product | controls | product | trace | default | missing-manifest-properties | n/a | none |
| ctl-manifest | controls | manifest | trace | default | null-iokit-node | required | none |
| ctl-options | controls | options | trace | default | missing-chrp | n/a | none |
| ctl-nvram | controls | nvram | trace | default | missing-hash-method | n/a | none |
| ctl-sha384 | controls | sha384 | trace | default | missing-amfi | n/a | none |
| b0-sha384 | B0 | sha384 | trace | default | missing-model | n/a | none |
| b0-model | B0 | model | trace | default | exception | required | must-not-return |
| b0-model-short | B0 | model | trace | short | timeout | n/a | none |
| rsv-model | reserve | model | trace | default | loadModule 返回后 exception | optional | must-return |

冻结时把 `limits` 展开为 `{total_ms, after_entry_ms}`（默认 180000/75000 毫秒；短行仅改 `after_entry_ms`，取值 1–1000 毫秒，按 1、0.1、0.001 秒顺序标定）。每行有 `row_spec_sha256`（覆盖整条冻结规格），矩阵摘要覆盖 `matrix_id` 与全部行（行按 `row_id` 排序）。记录里的 `actual_spec` 必须与冻结行逐字段相符，否则 `repeat` 判 `invalid-matrix`（退出 5）。

## 行判定规则（B-1 至 B-14）

先按 B-1…B-7 首个命中判未完成，再用 B-8…B-14 判完成；`B-11`/`B-12` 只补充说明。

- **B-1** 证据冲突（调用方、顺序或返回证据矛盾）：未完成，`evidence_status=conflict`，立即停止其余启动并退出 4。
- **B-2** 跟踪截断或结束记录缺失：未完成（`incomplete`/`interrupted`），不计覆盖，退出 4，该会话重跑。
- **B-3** 进入内核前超时或 QEMU 提前退出：未完成，不计覆盖，退出 4。
- **B-4** 应观察到返回但证据缺失（closure 为 `evidence-missing`）：未完成，`incomplete_reason=return-evidence-missing`；用 `aux` 只读确认，确认已返回才同时把 `b0-model` 与 `rsv-model` 改为 gdbstub、重冻矩阵并两会话重跑，否则停报。
- **B-5** loadModule 配对成立后：**a** 无可用 uint32 W0（缺失或无效）→ `unknown`，`raw_return=decoded=null`，原因 `return-value-missing`；**b** 有实值但错误码未登记（含 `FF`）→ `unknown`，保留原码，原因 `unknown-code`。两支均 `evidence_status=incomplete`、`row_complete=false`、不计覆盖；`run` 退出 4 并停报，不换观察方式、不自动重跑。
- **B-6** 证据完整但与行要求不符（`must-return` 未返回、`must-not-return` 已返回或未调用、停止结果与预期不同）：未完成，`incomplete_reason=expectation-mismatch`，不计覆盖，退出 4，先查因。
- **B-7** 异常完整但函数无法确定且行 `location=required`：未完成，退出 4。
- **B-8** `must-not-return`：closure 为 `not-returned-proven`，随后是预期异常且定位完整 → 完成，`load_state=module-called`，计 `exception`。
- **B-9** `must-return`：返回码为成功，随后预期异常 → 完成，计 `returned` 与 `exception`。
- **B-10** `must-return`：返回码为登记的失败码，随后预期异常 → 完成，计 `rejected`（tc-return）与 `exception`，不强制成功覆盖。
- **B-11** 外层返回缺失或无法配对、内层已配对：不改变结论，`load_state` 停在 `module-returned`，`outer_status` 为 `not-returned` 或 `unresolved`。
- **B-12** 异常完整但函数无法确定且 `location=optional`：不影响完成，`stop` 仍为 `exception`，`location_status=unresolved` 并写原因。
- **B-13** 进入内核后超时且该行预期超时 → 完成，计 `timeout`。
- **B-14** `module_return=none` 的其他行，停止结果与预期一致 → 完成，按覆盖规则计数。

`not-returned-proven` 需五项同时成立：入口帧调用方正确；返回点在本次观察清单内；没有返回点帧也没有返回后才会出现的事件（白名单：`caller.resume`、`loop.next-call`、`outer.return`、`failure-branch`）；异常、panic 或进入内核后的超时发生在调用未闭合期间；跟踪到终止处完整且结束记录存在。普通 panic、时间推移或不可确认路径不算返回后事件。

### 覆盖规则

- `returned`：至少一次 loadModule 调用 closure 为 `returned` 且返回码解码为成功（`00`）。仅配对不计；外层状态不影响。
- `rejected`：closure 为 `returned` 且返回码为登记失败码（`tc-return`），或 `stop.outcome=rejected`（`guard-panic`）。两种来源分列，每次运行最多计一次。
- `exception`：`stop.outcome=exception`。`timeout`：`stop.outcome=timeout` 且 `phase=after-entry`。
- 只统计矩阵行中 `evidence_status=complete` 且 `row_complete=true` 的运行；`aux`、`suite-managed` 与离线样本不补足覆盖。
- `run` 十行完成即退出 0 并把缺失类别写入 `coverage_missing`；`repeat` 判定顺序：`invalid-matrix > insufficient > not-independent > not-comparable > divergent > coverage-insufficient > repeatable`（退出码 5/4/5/5/5/4/0）。

## 旧入口兼容（D1–D4）

规则来源与缺规则行为：

- **规则来源**：`image4_boot.py` 的 `run` 在启动前用成员符号表与返回 ABI 探针调用 `fault_rules()`，并把结果传入 `summarize(..., fault_rules=...)`；`trustcache_boot.py` 的 `boot_runs` 在启动前用 `--prelink`、`--cache` 与构建清单（`checkpoints.__amfi_interface__` 与 `return_abi`）调用 `fault_rules_for()`，再由 `_build_run(..., fault_rules=rules)` 传给 `summarize`。`build`、`compare` 不使用规则，行为不变；历史报告只读取、不重新归类。
- **缺规则行为**：`image4_boot` 沿输入错误路径抛 `ValueError`，命令行退出 1，不写报告；`trustcache_boot` 抛 `InputInvalid`，写 `not-run` 记录并退出 3；两者启动次数均为 0。直接调用 `image4_boot.summarize` 且不传规则时，两类故障均抛原有 `unclassified stop`，八个文字型 guard panic 分类不变。
- **D1** 五项核对（ELR 在函数范围、固定来源指令四字节一致、ESR 同步数据异常类别与方向相符、有效地址等于有效 FAR、同阶段前序检查点有序）任一不成立时，旧名称不再成立，`image4_boot` 退化为未分类并退出 1；函数内其他有效位置在新记录保留相对位置且 `known_site=false`。
- **D2** 符号缺失、重名或同址多名时，以前会启动，现在启动前停止（`symbol-missing` / `symbol-ambiguous`）。
- **D3** AMFI 接口地址取自构建元数据 `amfi_interface_rel`（`image4_boot`）或清单检查点 `__amfi_interface__`（`trustcache_boot`）；固定输入下数值与旧常量相同，缺失时启动前停止（`missing-interface-source`）。
- **D4** `trustcache_boot` 运行记录新增 `target_tc_return_scope: "amfi-extension-start"`；`compare` 不读取该键（`_stable_view` 对其不敏感）。

## 返回 ABI 探针与规则 JSON 契约

`tools/xnu/trustcache_return_abi.c` 与内核 `kern_trustcache` 使用同一编译参数与头文件，记录 `TCReturn_t` 的 sizeof/alignof/字段偏移、登记错误码表（`00`、`01`、`20`–`28`、`A0`–`AA`、`AF`；`FF` 为哨兵不入表）、缓存容器版本与条目大小（24 字节头加 20/22/24 字节条目）。宿主把常量与头文件摘要、发布锚点合并为（字段名固定）：

```json
{
  "schema": "trustcache-return-abi-1",
  "layout": {"component": {"shift": 0, "bits": 8}, "error": {"shift": 8, "bits": 8}, "uniqueError": {"shift": 16, "bits": 16}},
  "error_table": {"00": "Success", "01": "Error", "20": "Overflow"},
  "cache_types": ["0", "1", "2"],
  "fault_sites": [
    {"name": "null-iokit-node", "symbol": null, "site_rel": 0, "instruction": "00000000", "esr": "0x96000005", "access": "read", "far_rule": "null", "requires_events": []},
    {"name": "static-cache-search-fault", "symbol": null, "site_rel": 0, "instruction": "00000000", "esr": "0x96000005", "access": "read", "far_rule": "effective", "requires_events": ["amfi.return", "_load_static_trust_cache"]}
  ]
}
```

探针缺项、头文件缺失或表不含 `00` 时判 `abi-invalid`；布局无法确认时准入拒绝，遇未知码不扩表。`decode_return` 以 error 字节判定（改组件或细分码不改变结论），保留完整 W0；`trust_verified` 恒为 false。

## 输入准入（`preflight` 与 `admit_suite` 共用）

每项准入记录为 `{input, required, expected, actual, anchor, identity_status, content_origin, decision, reason}`；判定顺序：先判缺失（`input-missing`），再无依据或依据冲突（`source-unverified`），最后值差异（`digest-mismatch`）。整体原因优先级：`input-missing > source-unverified > digest-mismatch > version-unknown > version-mismatch > binding-invalid > bundle-invalid > code-changed > receipt-invalid > isolation-failed > tool-unavailable > symbol-missing > symbol-ambiguous > range-invalid > callsite-count > relocation-invalid > abi-invalid`。

七组必须停止项：必需输入缺失/摘要不符/无信任依据；XNU、QEMU、工具链或加载器版本未知或不符；EFI、加载器、设备树模板、读取器、固定缓存任一未核验；构建清单校验失败或其输入不是本轮已准入输入；缓存附件的摘要、长度或与加载器对应关系未核验；受控文件有改动或提交号未知；环境回执缺失、过期或隔离复核未通过。可未知项：附件 `content_origin`（合成/占位/真实）、附件模块数与容器解析结果、`tc-return` 是否出现。拒绝不造运行、不写 `started`、启动次数为 0，退出 3。

`linked_boot.launch`/`capture` 新增可选 `after_entry_seconds` 与 `on_launch`（默认 `None`，沿用 75/8 秒）；`image4_boot.run` 新增可选 `on_stage`（默认 `None`）。回调 `on_launch` 在创建进程前登记 `about-to-launch`，见内核入口时记 `entered-kernel`，结束时交付终态快照；总时限与入口后时限取先到者。

## 套件准入与 Q1 重建件

35 项环境变量用例按静态调用链分类：20 项 launching（启动前必须逐套准入）与 15 项 offline（不得启动）。准入条件：套件实际读取的每个文件都有预期摘要、实测摘要和信任依据；依据只有两类——仓库内已发布且能对应到该文件的摘要，或通过 `T970-SHA256SUMS` 核验的归档中同一路径成员的摘要。夹具自带的 `manifest.json` 与 `build-info.json` 只证明自洽，不算依据；两种依据冲突按 `source-unverified` 拒绝。拒绝原因：`input-missing`、`digest-mismatch`、`source-unverified`、`receipt-invalid`、`code-changed`；拒绝一套不阻塞其它套件。启动后输入摘要变化退出 4 并停余下 launching 套；套件自身失败保留实际计数、错误与非零退出码。offline 项在 PATH 首位放拒绝替身的 `qemu-system-aarch64`，尝试启动即记错；未核验输入标 `input_identity: unverified`，不作为已核验证据。

**Q1 选项 3（重建件）**：`fileset-0.22` 的 `ordered/member.macho`、`lab.macho` 与 `catalogue-0.26` 的 `linked/member.macho`、`linked/source.o`、`linked/attempt2.o`、`linked/attempt4.o` 六件只可在 LAB 内 LABVM 的独立工作副本中、只用交付归档内的源码、编译器与工具重建；不改 SOURCE、原归档、仓库、冻结层或历史 pin。离线证据校验（`boot_runs.validate_rebuild_record`）要求每件给出：构建方法与命令、工具版本、实际输入的别名/摘要/归档成员来源、输出 SHA-256、历史字段与期望/实际/差异、有效 step-0 回执引用、LABVM 内构建记录引用、独立副本路径别名、地点 `{tree: LAB, vm: LABVM, copy: independent}` 与来源成员清单。缺证、来源不可证、地点越界、归档外输入或工具及动用禁止来源（`network`、`host-system`、`other-repository`）一律拒绝为 `source-unverified`；pin 不符或不等价拒绝为 `digest-mismatch`。即使 pin 全匹配仍标重建件，按 `test_id` 单列实际六项计数与退出码，不冒充历史原件。重建本身留待私有步骤。

## 测试记账（`tools/test_accounting.py`）

登记 35 项环境变量跳过（launching 20、offline 15，同模块分开）、OdinMac 3、主机 C 编译器 1、`T970_TEST_TRUSTCACHE` 1，合计 40；P1 新增 `T970_TEST_BOOT_RUNS` 1 项另计（未设跳过并计数，空、缺目录或必需记录失败）。扫描测试源码核对登记表，未登记跳过即失败；分类不明一律按 launching 准入。计数等式：`发现 = 运行 + 跳过`、`运行 = 通过 + 失败 + 错误 + 预期失败 + 意外通过`；导入错误单列并计错误一次。默认发现与显式私有运行分表；未运行整套的计数写 `null`（unknown），已知零启动写 `0`，不把 not-run 并入 skipped；汇总有任一非零即非零。

## 复核命令（MACHOST 离线）

```bash
python3.13 -B -m unittest discover -s tests -v
python3.13 -B -m unittest discover -s tests -p test_boot_evidence.py -v
python3.13 -B -m unittest discover -s tests -p test_boot_runs.py -v
python3.13 -B -m unittest discover -s tests -p test_negative_inputs.py -v
python3.13 -B -m unittest discover -s tests -p test_accounting.py -v
python3.13 -B -m unittest discover -s tests -p test_trustcache.py -v
python3.13 -B -m unittest discover -s tests -p test_image4.py -v
python3.13 -B -m tools.test_accounting --all --scan-only
T970_TEST_TRUSTCACHE='' python3.13 -B -m unittest discover -s tests -p test_trustcache.py -v
T970_TEST_BOOT_RUNS='' python3.13 -B -m unittest discover -s tests -p test_boot_runs.py -v
ruff check --no-cache . && ruff format --check --no-cache .
git diff --check dc87b310889c89fedc4c38f05d5f412d75d208c7 HEAD
git diff --exit-code dc87b310889c89fedc4c38f05d5f412d75d208c7 HEAD -- reports/tests-0.28.txt reports/trustcache-0.28 tools/xnu/trustcache-reserve.patch tools/xnu/trustcache-shift.patch tools/xnu/trustcache_abi.c trustcache_layout.py tests/test_image4.py
```

LABVM 私有命令（r2 已执行；输入与产物留在私有环境，不重组公开路径）：

```bash
python3 -B trustcache_layout.py check --profile build|boot --work ... --prelink ... --cache ... --json results/p1/env/check-*.json
python3 -B boot_runs.py preflight --work ... --prelink ... --cache ... --json results/p1/preflight.json
python3 -B boot_runs.py freeze --group controls --work ... --prelink ... --cache ... --bundle results/p1/controls
python3 -B boot_runs.py run --matrix ... --controls ... --b0 ... --reserve ... --work ... --prelink ... --cache ... --session results/p1/session-1|session-2
python3 -B boot_runs.py aux --purpose legacy-smoke|calibration|rebuild --out ... -- <entry> ...
python3 -B -m tools.test_accounting --all --private --receipt ... --resolved ... --json ... --text ...
python3 -B -m unittest discover -s tests
```

`repeat` 与 `publish` 未运行（无有效会话）；矩阵未冻结（标定被拒）。

## 离线实测结果

MACHOST（本地 Mac，macOS arm64，Python 3.13.12，Ruff 0.17.5 由离线 uv 工具缓存调用）：

| 检查 | 命令 | 退出码 | 结果 |
| --- | --- | --- | --- |
| 全量默认发现 | `python3.13 -B -m unittest discover -s tests -v` | 0 | Ran 458 tests；通过 418；跳过 40（35 环境变量 + OdinMac 3 + 私有 trustcache 1 + P1 `T970_TEST_BOOT_RUNS` 1）；失败 0；错误 0 |
| 证据模型套件 | `python3.13 -B -m unittest discover -s tests -p test_boot_evidence.py -v` | 0 | Ran 43 tests；通过 43；跳过 0 |
| 会话与准入套件 | `python3.13 -B -m unittest discover -s tests -p test_boot_runs.py -v` | 0 | Ran 51 tests；通过 50；跳过 1（`T970_TEST_BOOT_RUNS` 未设） |
| 八类反例矩阵 | `python3.13 -B -m unittest discover -s tests -p test_negative_inputs.py -v` | 0 | Ran 38 tests；通过 38；跳过 0 |
| 记账套件 | `python3.13 -B -m unittest discover -s tests -p test_accounting.py -v` | 0 | Ran 33 tests；通过 33；跳过 0 |
| 旧套件回归 | `python3.13 -B -m unittest discover -s tests -p test_trustcache.py -v` | 0 | Ran 107 tests；通过 106；跳过 1（私有变量未设）；原 94 项保留 |
| 历史可读回归 | `python3.13 -B -m unittest discover -s tests -p test_image4.py -v` | 0 | Ran 8 tests；通过 8；文件零改动 |
| 记账扫描 | `python3.13 -B -m tools.test_accounting --all --scan-only` | 0 | 35 环境变量（launching 20、offline 15）+ OdinMac 3 + cc 1 + trustcache 1 = 40；P1 新增 1；problems 空 |
| 空私有变量负例 | `T970_TEST_TRUSTCACHE='' python3.13 -B -m unittest discover -s tests -p test_trustcache.py -v` | 1 | 仅 `PrivateTrustcache.test_private_artifacts` 失败（`T970_TEST_TRUSTCACHE is set but empty`），其余通过 |
| 空私有变量负例 | `T970_TEST_BOOT_RUNS='' python3.13 -B -m unittest discover -s tests -p test_boot_runs.py -v` | 1 | 仅 `PrivateBootRuns.test_private_runs` 失败（`T970_TEST_BOOT_RUNS is set but empty`），其余通过 |
| Ruff 与空白 | `ruff check --no-cache . && ruff format --check --no-cache .` | 0 | All checks passed；所有文件已格式化 |
| 补丁空白 | `git diff --check dc87b310889c89fedc4c38f05d5f412d75d208c7 HEAD` | 0 | 无空白错误 |

## 验收证据索引

离线 54 条覆盖（离线实现段）：

- AC-R3-06–12：`tests/test_boot_evidence.py`（`FunctionRange`、`FaultAttribution`、`StaticLoadSites`）与 `tests/test_trustcache.py` 的 `LegacyEntry`（三条旧入口调用链、缺规则零启动、D1–D4、`target_tc_return_scope`、`test_image4.py` 未改）。
- AC-R3-14–22：`tests/test_boot_evidence.py`（`StaticLoadSites`、`PairingAndClosure`、`CompletionRules`、`CrossCases`）。
- AC-R3-23–31：`tests/test_boot_runs.py`（`Admission`、`SuiteAdmission`、`RebuildEvidence`、`Persistence`、`CrossSessionCases`、`Aux`、`Publish`、`CliEntry`）。
- AC-R3-32–41：`tests/test_boot_evidence.py` 的 `CrossCases`（X1–X10 单次运行）；X11–X14 在 `tests/test_boot_runs.py` 的 `CrossSessionCases`。
- AC-R3-46–53：`tests/test_negative_inputs.py`（版本、符号、区域、分支、认证、ADT、注册、异常八类成对用例与恒真检查反证）。
- AC-R3-55–58：`tests/test_accounting.py`（登记表与扫描、计数等式、默认与私有分表、offline 替身、启动后变化停余下 launching）。
- AC-R3-67–69：本文件、`README.md` 的 v0.29 一节、`docs/trustcache-0.28.md` 末尾勘误、`reports/startup-0.29/**`、`reports/tests-0.29.txt`、以及 `tests/test_accounting.py` 的文档与冻结路径检查；私有变量未设跳过并计数、空值失败。

56–66、70、71 等其余条目为私有实测或依赖私有结果，本段未运行，见 [测试记录](../reports/tests-0.29.txt) 的 `not-run` 与未知计数。

## 前序回归（AC-R2-01 至 AC-R2-41）

原 AC-R2 全文与期望保留，按前序报告区分重跑与存档复核；本轮只做离线检查，未连接 LABVM：

| 前序条目 | 本轮方式 |
| --- | --- |
| AC-R2-01 | 离线复核准备/交付流程与准入代码；私有双检查未重跑（not-run） |
| AC-R2-02 | 离线复核身份与受限核验；私有核验未重跑（not-run） |
| AC-R2-03 | 离线复核门禁字段与拒绝原因；私有未重跑（not-run） |
| AC-R2-04 | 空间复算 03-space 定义与公式见规格；私有复算未重跑（not-run） |
| AC-R2-05 | 离线复核隔离检查项；私有未重跑（not-run） |
| AC-R2-06 | 离线复核环境回执校验；私有未重跑（not-run） |
| AC-R2-07 | B0 构建次数存于冻结清单；存档复核，未重建（not-run） |
| AC-R2-08 | B0 差异清单存档复核；未重建（not-run） |
| AC-R2-09 | 普通组观测在离线用例中以替身合成；真实重跑未执行（not-run） |
| AC-R2-10 | 旧观测与只读协议存档复核（`GdbStubObserver` 测试保留） |
| AC-R2-11 | 只读协议与绑定存档复核 |
| AC-R2-12 | 绑定存档复核（`normal_ref` 测试保留） |
| AC-R2-13 | 旧入口兼容离线重跑（`LegacyEntry` 与 D1–D4） |
| AC-R2-14 | 离线审计分支重跑（`test_trustcache.py` 保留） |
| AC-R2-15 | 离线审计缺证 `unknown` 与反证 `fail` 区分保留 |
| AC-R2-16 | 离线审计 E1–E6 字段契约保留 |
| AC-R2-17 | 离线 parity 桌面检查保留 |
| AC-R2-18 | 离线 parity C1–C6 字段契约保留 |
| AC-R2-19 | 离线 compare 观测契约保留 |
| AC-R2-20 | 离线非字典观测负例保留 |
| AC-R2-21 | 离线观测字段类型负例保留 |
| AC-R2-22 | 离线 `experiment_sha` 40 位提交号校验保留 |
| AC-R2-23 | 三候选构建与配平存档复核；未重建（not-run） |
| AC-R2-24 | 三候选观测与布局存档复核；未重建（not-run） |
| AC-R2-25 | 布局结论 `isolated-layout-effect` 存档复核，未改写 |
| AC-R2-26 | 布局对照 `compare` 行为保留（新增 `target_tc_return_scope` 被忽略） |
| AC-R2-27 | 布局 `read_landing` 汇总存档复核 |
| AC-R2-28 | r7 非字典项负例保留（18 例 + 6 例） |
| AC-R2-29 | `not-isolated` 结论与退出 5 存档复核 |
| AC-R2-30 | 反例与判定分支离线重跑（`TrustcacheStopClassification`） |
| AC-R2-31 | 反例与判定分支离线重跑（`TrustcacheBootGuards`） |
| AC-R2-32 | 反例与判定分支离线重跑（`TrustcacheBootFlow`） |
| AC-R2-33 | 八配置与九行历史映射存档复核（`test_image4.py` 8 项通过） |
| AC-R2-34 | 私有门禁与计数离线对照（`PrivateTrustcache` 跳过并计数） |
| AC-R2-35 | 历史四套登记与新套件准入离线实现（`SuiteAdmission`/`RebuildEvidence`） |
| AC-R2-36 | 两端回归、链接与差异检查（MACHOST 与 LABVM 默认发现均通过） |
| AC-R2-37 | 旧版变更范围与宣告存档复核；本轮范围检查在离线测试中 |
| AC-R2-38 | 两端回归与差异检查（MACHOST 与 LABVM 默认发现均通过） |
| AC-R2-39 | 两端回归与差异检查（MACHOST 与 LABVM 默认发现均通过） |
| AC-R2-40 | 私有门禁与计数（离线记账通过；私有逐套台账已记录，launching 均准入拒绝零启动） |
| AC-R2-41 | 旧版宣告存档复核；本轮宣告见本文件与 README |

## 限制与未验证项

- **step-6 未启动任何 QEMU**：规格 BR-5/AC-R3-14 要求静态加载函数内唯一带链接间接调用，而真实 `_load_static_trust_cache` 有 3 处 `blraa x8, x17`（同一接口字段 `TrustCache.loadModule`），准入按 `callsite-count` 拒绝。需要规格/架构决定如何在该函数的多条编译分支中唯一识别实际执行的调用点（或修改规则），本段不猜测、不改门槛。
- 两次会话与 `repeat`/`publish` 因此为 `not-run`，没有 20 次冷启动、没有 `tc-return` 观测、没有覆盖类别，P1 的私有实测条目 61–66 与 70 未满足。
- `catalogue-0.26 linked/member.macho` 重建件与历史 pin 不等价（链接输出内嵌对象路径，历史构建根路径不可恢复），受影响套件已标 `unverified` 并单列；其余五件与 pin 一致但仍为重建件，不冒充历史原件。
- 35 项环境变量套件中 20 项 launching 与多数 offline 的私有夹具未随交付归档提供或未提取，按 `input-missing` 记 `not-run`、计数 unknown；历史旧私有结果（v0.28）实跑通过，但不作为 P1 证据。
- 离线证据仍来自合成镜像、合成帧与假进程；真实探针在本机与 LABVM 上已编译并解析，但未在 25F71 AMFI 上完成返回码运行复核。
- 本段未修改架构、规格或验收标准，不代表 P1 完成，也不构成评审或测试通过。
