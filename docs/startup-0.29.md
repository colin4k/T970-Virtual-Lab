# v0.29 · 启动观察与可信输入管理（P1 · r5/r6 观察中性对照 + 私有重跑）

**状态**：r5 在规格 r5 / Plan r6 下补齐三臂观察中性对照（A/B/C，固定 6 次启动）、三份摘要逐臂绑定与 `--observation-check`、`private-id-missing` 与 B-3b 并发、旧入口与新入口共用的固定缓存锚点，并在 LABVM 重跑私有步骤：step-0 复核通过、`preflight` 准入（启动 0 次）、三组构建候选集合冻结（各 3 个候选、同一摘要 `d59ee81b…`）、五类观察集合（每组 108 点）、**观察中性对照 `neutral`**（退出 0）、旧入口冒烟 2 + 1 次真实启动、标定 3/3 after-entry timeout（1000 ms）、矩阵冻结（`matrix_sha256 = 745a14dc…`）、两个独立会话各 10 次冷启动、`repeat` 为 `repeatable`（退出 0，逐行一致、两会话四类覆盖齐全）。P1 尚待独立测试与评审复核，开发方不宣称 P1 完成（README 仍写 **P1 未完成**）。基线 `dc87b310889c89fedc4c38f05d5f412d75d208c7`，冻结实验提交 `87993fe4bc05cd3d63cab02abf38060ffb6673d3`；设计修订 r6、规格修订 r5（[Plan r6](https://github.com/colin4k/T970-Virtual-Lab/issues/2#issuecomment-8300827170) · [规格 r5](https://github.com/colin4k/T970-Virtual-Lab/issues/2#issuecomment-8300939452)）。

- 证据：[状态](../reports/startup-0.29/status.json) · [会话 1](../reports/startup-0.29/session-1.json) · [会话 2](../reports/startup-0.29/session-2.json) · [重复性](../reports/startup-0.29/repeat.json) · [符号、候选与观察集合](../reports/startup-0.29/symbols.json) · [预检](../reports/startup-0.29/preflight.json) · [测试记录](../reports/tests-0.29.txt)

## r5 相对实现 r4 的修订（file:line）

- **三臂观察中性对照（BR-12/BR-13）**：`boot_evidence.py` 新增 `OBSERVATION_CLASSES`、`observation_points`、`observation_digest`、`observation_arms`、`observation_gap`、`handled_fault_indices`、`handled_faults`；`boot_runs.py` 新增 `observation_set`（成员符号 + 集合镜像 + 扩展观察点 + 调用点集合 → `{watch, observation_set, observation_sha256, addresses}`）、`watch_for_arm`、`projection_sequence`、`observation_verdict`、`observation_check_problems`、`build_observation_check`、`_private_observation_check` 与 `aux --purpose observation-check`（固定顺序 A B C C B A、固定 6 次）。
  - **B 与 C 的新增观察点必须零命中**：判定在投影之前、按整段跟踪计数；命中即 `probe-point-hit`，优先于 `observer-interference`，退出 4，不冻结矩阵、不启动会话；`incomplete`（记录不全、跟踪截断、缺命中次数、缺私有标识）> `baseline-unstable`（两次 A 臂不同或得不到预期停止）> `probe-point-hit` > `observer-interference`（零命中但停止或公共投影与 A 不同）> `cause-unconfirmed`（三臂一致但实现 r4 的 ctl-base 序列对不上）> `neutral`。仅 `neutral` 退出 0。
  - 固定未执行点的集合变化只改摘要、不改分类与公共序列（`ObservationArms.test_unexecuted_point_only_changes_the_digest`）。
- **三份摘要逐臂绑定**：对照记录含 `arm_digests {A,B,C}`、`arms[]`（各臂 `observation_sha256`、`added_points`、`observation_set`）、`launches[6]`（`ordinal/arm/run_id/observation_sha256/stop/panic_frame/expected_stop/probe_hits/sequence_sha256/hits/complete`）、`r4_comparison` 与自身摘要 `check_record_sha256`。`freeze --group matrix` 与每次 `run` 均必传 `--observation-check`（缺参按 3 优先于一般参数错误），按固定输入逐臂重求三份摘要并复核结论；任一臂缺失或不符、记录被改、非 `neutral`、伪结论、提交/QEMU/controls 构建摘要不符均 `observation-unverified`（退出 3、零启动、无 `started`）；最后才比行摘要，`ctl-base` 等于 C 臂，不符 `observation-set-mismatch`（退出 3）。
- **观察集合分类与共享求值**：`image4_collection.py` 新增 `fixed_view`、`extension_points`（固定缓存视图 + 集合镜像 → 扩展观察点，含 `extension-entry`/`extension-return`/`guard-panic`，同名多址逐址保留，缺类、缺返回点、缺 `panic_npx` 或缺入口即拒绝，并逐个扩展核对代码字节）、`anchor_ranges`（每锚点唯一归属，缺符号、归属错误、代码字节不符或两处皆可解分别拒绝）；`assemble` 改用 `extension_points`，前后输出字节一致。`boot_runs.observation_set` 把 v0.28 内核检查点与异常向量（含 4 个物理地址的冷启动点，按同一内核相对位置记）记为 `kernel`，`_panic` 与全部 `panic_npx` 记为 `guard-panic`，`image4.return`/`amfi.return`/`amfi_policy`/`oskext.start.return` 记为 `extension-return`，`loadModule` 入口、三个候选返回点、外层入口与返回点记为 `p1-call`。controls 清单没有 `checkpoints` 字段时仍能得到完整五类集合（实现 r4 缺陷的回归用例）；B0/reserve 清单已有的命名检查点必须落在求出的集合内且名称一致。
- **`private-id-missing` 与 B-3b 并发**：`boot_evidence.classify_run` 记录 `handled_faults` 并在首个 `_panic`/`panic_npx` 帧前出现注册帧缺入口帧时给出 `observation-gap`；`evaluate_row` 顺序 B-1 > B-2 > B-3 > B-3a `callsite-evidence-missing` > **B-3b `observation-gap`** > B-4 > B-5a > B-5b > B-6 > B-7，其后 `private-id-missing`。任一命中保留主因与动作、缺项并列为次因；仅缺私有标识时主因为 `private-id-missing`（incomplete、零覆盖、保留 `null`、禁止补造）。
- **停止归因（BR-4 / X25–X28）**：以首个 `_panic` 或 `panic_npx` 帧读文本；异常向量之后、首个 panic 帧之前若又出现异常处理函数（`_sleh_synchronous`）以外的观察点，该异常进入 `handled_faults` 且不得作为停止原因；此时由 panic 文字决定停止结果，未登记即 `unknown`（`panic-unregistered`），不得记作 `exception`。异常后直接进入处理函数并到达 panic 才按异常判定。
- **旧入口固定缓存锚点（BR-14）**：`image4_collection.prepare` 把 `fault_anchors`（唯一归属、逐字节核对）与 `observation_points` 写入元数据；`image4_boot.fault_rules`、`trustcache_boot.fault_rules_for` 与 `boot_runs` 均交给 `boot_evidence.resolve_rules_from_anchors`；旧 `resolve_fault_rules` 仅用于内核归属与离线用例；缺锚点或缺探针在启动前拒绝。`legacy-smoke` 一次命令只调用一次旧入口，实际次数只由 `linked_boot.launch` 的启动回调计数（`image4_boot.main/run` 新增 `on_launch`），首次启动前拒绝记 `not-run`、`actual_launches=0`、退出 3；计划次数由 `--stage` 推出，显式值不符退出 2。
- **公开投影补全**：`boot_runs.public_run` 新增 `calls[].callsite_id/callsite_status/activation` 与实测 `handled_faults`（`vector/offset_rel/fault_class/access/function/function_offset/category/known_site`）、`observation_sha256`。

## 规则、矩阵与命令

- **十行矩阵**（`reports/startup-0.29/symbols.json` 与 `session-*.json` 逐行可见）：`ctl-base`、`ctl-product`、`ctl-manifest`、`ctl-options`、`ctl-nvram`、`ctl-sha384`、`b0-sha384`、`b0-model`、`b0-model-short`（`after_entry_ms=1000`）、`rsv-model`。每行冻结 `callsites_sha256`（`d59ee81b…`）与 `observation_sha256`（controls 行 `0cf7f1de…`，B0/reserve 行 `50c57885…`，均等于该构建 C 臂摘要）。
- **完成规则**：B-1 冲突 > B-2 跟踪截断/中断 > B-3 入口前后超时或提前退出 > B-3a 调用点证据缺失 > B-3b 观察缺口 > B-4 返回证据缺失 > B-5a 返回码缺失 > B-5b 未登记返回码 > B-6 预期不符 > B-7 定位未知 > `private-id-missing`；随后 B-8 覆盖、B-9 重跑、B-10 套件准入、B-11 完成口径、B-12 观察集合、B-13 观察中性、B-14 旧入口锚点。覆盖四类 `returned`/`rejected`/`exception`/`timeout`，`rejected` 可只来自 `guard-panic`（此时 `tc-return` 记 `not-observed`）；缺覆盖由 `repeat` 判 `coverage-insufficient`（退出 4）。
- **重复性结论优先级**（`repeat`）：`invalid-matrix` > `insufficient` > `not-independent` > `not-comparable` > `divergent` > `coverage-insufficient` > `repeatable`（退出 0 / 4 / 5）。
- **允许差异 D1–D4**（旧入口与共享规则的兼容边界）：D1 新记录多出函数名与偏移并标 `known_site=false`，旧入口不扩名；D2 已登记 guard panic 文本优先于同次已处理异常；D3 外层返回状态 `outer-returned` 参与「loadModule 返回后 exception」判定；D4 旧入口返回字段 `target_tc_return_scope` 保留 `amfi-extension-start` 语义。旧入口的规则来自固定缓存锚点与 `tools/xnu/trustcache_return_abi.c` 返回探针，缺规则时在启动前停止、启动替身 0 次。
- **复核命令**：`python3.13 -B -m unittest discover -s tests -v`、分套 `-p test_boot_evidence.py | test_boot_runs.py | test_negative_inputs.py | test_accounting.py | test_trustcache.py | test_image4.py`、`ruff check --no-cache .`、`ruff format --check --no-cache .`、`git diff --check`、`git diff --exit-code <base> HEAD -- <冻结 6 路径> tests/test_image4.py`；私有侧 `boot_runs.py preflight / freeze --group callsites / aux --purpose observation-check / aux --purpose legacy-smoke / aux --purpose calibration / freeze --group matrix / run / repeat / publish`、`T970_TEST_BOOT_RUNS=$PWD/<OUT> python3 -B -m unittest discover -s tests -p test_boot_runs.py -v`、`python3 -B -m tools.test_accounting --all --private`。

## 私有步骤结果（LABVM，冻结实验提交 87993fe4）

- **step-0 复核**：真实词表 12 项（普通文件、0600、逐行 LF、覆盖必填实值），`redact_selftest.sh` 输出 `OK 30`，逐词注入 12/12 命中、净样本 0、缺必填项/权限不符/文件缺失均退出 2；四个 F1 工具摘要与 r4 一致。LABVM 干净关机后在 `lab-dev` 重启（`chain_guard` 输出 `CHAIN-OK lab-dev > lab-restore > prep > base`），`restrict=on` 恰一处、只监听回环地址；DNS、镜像站、实验主机与外部地址均不可达、IPv6 未配置；只读输入盘九件摘要 9/9 一致；`trustcache_layout.py check --profile build|boot` 均 `ready`（退出 0）；环境回执复核并重写为本次启动记录（层与底层摘要未变、19 个历史样本全部 `verified`）；未新建或覆盖任何磁盘层。
- **preflight**：`admitted`（退出 0，启动 0 次，无 `started`）。
- **候选与观察集合**：三组构建各 3 个候选（相对 `_load_static_trust_cache` 的 `+288`、`+536`、`+820`；返回点为调用后下一指令，`return_shared=false`），`callsites_sha256 = d59ee81b…`，与实现 r4 记录一致；controls 成员/集合仍为发布值 `64ce9ba9…`/`ddaa497e…`。每组观察集合 108 点：`kernel` 81、`extension-entry` 6、`extension-return` 4、`guard-panic` 11、`p1-call` 6。三臂摘要：controls A `66785622…`、B `3c6ca61f…`、C `0cf7f1de…`；B0/reserve A `7de64782…`、B `6fa9ece9…`、C `50c57885…`。B 臂只多探针点（`21395644`），C 臂再多 5 个 p1-call 点（`34787356`、`40530804`、`40531096`、`40531344`、`40531628`）。
- **观察中性对照**：顺序 A B C C B A 共 6 次启动（退出 0，`verdict=neutral`、`concurrent_reasons=[]`、`check_record_sha256 = 4a116d45…`，`planned=6`、`actual=6`）；六次记录完整、全部由 `panic_npx` 帧得到已登记的 `missing-product`；B、C 两臂各两次的探针命中次数均为 0；六次投影到 A 的观察点后名称与相对位置序列逐项相同（`sequence_sha256 = 4deb120b…`），且 C 臂去掉扩展点后与实现 r4 两个会话的 `ctl-base` 序列逐项相同（`r4_matches=true`）。对照记录不含私有字段，命中次数按整段跟踪照实列出。
- **旧入口冒烟**：`legacy-smoke` 第一条命令（`--stage manifest --stage sha384`）实际启动 2 次、退出 0，停止为 `null-iokit-node`、`missing-amfi`；第二条（`--early-amfi --stage model`）实际启动 1 次、退出 0，停止为 `static-cache-search-fault`；两次 aux 的 `planned` 分别为 2 与 1、`actual` 与之一致，逐次留下 `started` 与结束记录。
- **标定**：`calibration` 3/3 次 after-entry timeout（`after_entry_ms=1000`），aux 退出 0；不补矩阵覆盖。
- **矩阵冻结**：10 行，`matrix_sha256 = 745a14dc…`；`observation_check` 绑定 `check_record_sha256 = 4a116d45…` 与三臂摘要；行内 `callsites_sha256`、`observation_sha256` 与该构建 C 臂一致。
- **两个会话**：`session-1`（`8bea42ef…`）与 `session-2`（`4abf35e9…`）各 10 次冷启动，均退出 0、完成 10/10 行，四类覆盖齐全（`returned` 只来自 `rsv-model` 的配对返回 `raw=0`/`Success`；`rejected` 只来自 `guard-panic`，`tc-return` 记 `not-observed`；`exception` 来自 `ctl-manifest` 的 `null-iokit-node` 与 `b0-model` 的 `static-cache-search-fault`；`timeout` 来自 `b0-model-short` 的 after-entry 超时）。
  - `ctl-base` → `missing-product`、`ctl-product` → `missing-manifest-properties`、`ctl-nvram` → `missing-hash-method`（三者首个 panic 帧均为 `panic_npx`）；`ctl-options` → `missing-chrp`、`ctl-sha384` → `missing-amfi`、`b0-sha384` → `missing-model`；`b0-model` 的调用 closure 为 `not-returned-proven`、随后 `exception`（`static-cache-search-fault`，定位已解出）；`b0-model-short` 为 after-entry `timeout`；`rsv-model` 配对返回后外层已返回、随后另一异常（`location_status=unresolved`、`outer_status=returned`、`load_state=outer-returned`），完成并计 `returned` 与 `exception`。每行含扩展入口帧，观察集合摘要与矩阵逐行一致；每行 `handled_faults` 记实测已恢复异常（`ctl-base` 27、`b0-model` 37、`b0-model-short` 0 等），逐条给出向量与相对位置。
  - **候选执行情况**：实际执行的候选只有 `cs-1`（`rsv-model` 两会话各一次，`activation=1`、`callsite_id=cs-1`、`callsite_status=matched`）；`cs-2` 与 `cs-3` 在 20 次运行中均未到达，按未执行列出，不计失败、不补覆盖。入口与返回证据只适用于已证明的调用链（外层入口 X30 指向外层返回候选、入口 SP 与顺序配对），不推断未执行候选行为。
- **repeat / publish**：`repeat` 结论 `repeatable`（退出 0），`independent=true`、`differences=[]`、两会话覆盖均无缺项；`publish` 写出 `status.json`/`session-1.json`/`session-2.json`/`repeat.json`（退出 0）。实现 r4 的两个会话（`results/p1/session-1-r4`、`results/p1/session-2-r4`，提交 `a849197`）列为**作废会话**，原因：观察清单不完整（控制行缺扩展观察点），原记录保留不拼接。
- **私有记账**：`tools.test_accounting --all --private` 41 行：5 行实跑（`linked_boot`、`provider`、`fileset`、旧 `trustcache`、主机 C 编译器），36 行保留原因（32 `input-missing`、3 `odinmac-missing`、1 `digest-mismatch`），`problems` 空、汇总退出 1；显式 `T970_TEST_BOOT_RUNS` 套件通过（`repeatable`）。Q1 六件重建件沿用 r2 已核验结果（5 件等价、`catalogue-0.26 linked/member.macho` 非等价）。

## 对实现 r4 结论的更正（保留原记录）

实现 r4 的记录（提交 `a849197`，[r4 回执](https://github.com/colin4k/T970-Virtual-Lab/issues/2#issuecomment-8300587977)）写着：在旧入口观察清单上「增加任意一个观察地址（包括从未执行的地址）」就会把 `ctl-base`/`ctl-product`/`ctl-nvram` 翻成未登记 `panic("%s", …)` 停止，据此认为该行为取决于观察过滤集合、无法与规格要求的观察清单共存。本轮 r5/r6 的私有对照与旧入口冒烟显示该结论需要更正：

- r4 的清单缺的是**扩展观察点**（6 个扩展入口、`image4.return`/`amfi.return`/`amfi_policy`、`panic_npx`），`freeze_controls` 丢弃了 `prepare` 返回的扩展点，`_row_watch` 又以空集合调用 `image4_boot.checkpoints` 并把清单改写清掉。r4 的三行在缺少 `panic_npx` 的清单下只能落到 `_panic` 的 `%s` 通用格式。
- r5 用同一构建、同一阶段与时限、固定顺序 A B C C B A 的 6 次启动重做对照：完整五类清单（C 臂）与只少探针点的 B 臂都稳定得到 `panic_npx` 的已登记 `missing-product`，公共投影与 A 臂逐项相同（`neutral`、退出 0）。因此「加任何观察地址都会翻行为」的推断不成立；真实原因是清单不完整。
- 原记录（r4 报告、私有 `results/p1` 与提交 `a849197`）保留未改；作废的两会话在 `reports/startup-0.29/status.json` 的 `superseded_sessions` 列出原因，r4 的私有产物仍在原路径只读保存。

## 范围、路径与边界

改动只落在 24 项允许路径内的非冻结文件：实验提交改 `boot_evidence.py`、`boot_runs.py`、`image4_boot.py`、`image4_collection.py`、`trustcache_boot.py`、`tests/test_boot_evidence.py`、`tests/test_boot_runs.py`、`tests/test_trustcache.py`；其后只改 `docs/`、`reports/` 与 `README.md`。六项冻结路径（`trustcache_layout.py`、`reports/tests-0.28.txt`、`reports/trustcache-0.28/**`、`tools/xnu/trustcache-{reserve,shift}.patch`、`tools/xnu/trustcache_abi.c`）、`tests/test_image4.py` 与历史文档零改动；不使用或新增 GitHub Actions；提交带 `[skip ci]`，普通推送、不 force、不改 main。私有输入、别名与原始记录只留在 MACHOST 私有工作区与 LAB 内，公开报告为脱敏投影。

## 假设与局限

- `handled_faults` 逐条列出已恢复异常的向量与相对位置；未逐次解析异常记录的 ESR/FAR/ELR，故 `fault_class`/`access`/`function` 记 `null`（未知值保留 `null` 并在此说明），停止归因与覆盖不受影响。
- `rejected` 覆盖只来自 guard-panic，`tc-return` 记 `not-observed`；`rsv-model` 的停止定位保持 `unresolved`（`other-fault`，有原因、相对偏移与异常类别，两会话一致）。
- 冷启动检查点在 MMU 打开前按物理地址观察，观察集合按同一内核相对位置记录；跨机器不保证相同观察效果。
- `legacy-smoke` 覆盖两条 profile 命令；旧入口 gdbstub 观察方式（B-4 后备）未在本轮真实触发。
- 标定不补矩阵覆盖；两个会话不构成稳定性结论；仅虚拟实验，不部署、不构成内容信任、真机或其他固件结论；`trust_verified` 恒 `false`；合并由用户决定。

## 未验证项与未运行项

- 未运行：独立测试（Tester）、代码评审（Reviewer）、部署（Deployer 不适用）、`suite-managed` 启动套件（`test_accounting` 记 not-run：`input-missing`/`digest-mismatch`/`odinmac-missing`）。
- 未验证：A/B/C 三臂之外的其他观察清单变体；`cause-unconfirmed` 的真实触发（仅离线用例）；旧入口 gdbstub 路径；真机与内容信任。
- 限制：见上节。`not-run` 的 36 个套件保留原因为台账事实，不是通过或跳过。

## 前序 41 项追溯保留（AC-R2-01 至 AC-R2-41）

| 项 | 模式（保留原义） | 关联 |
|---|---|---|
| AC-R2-01 | 重跑双检查、身份和受限核验，原准备与交付存档复核 | AC-R3-01–05,23–25 |
| AC-R2-02 | 重跑双检查、身份和受限核验，原准备与交付存档复核 | AC-R3-01–05,23–25 |
| AC-R2-03 | 重跑双检查、身份和受限核验，原准备与交付存档复核 | AC-R3-01–05,23–25 |
| AC-R2-04 | 重跑空间核算，联网对照及锁版冻结存档复核 | AC-R3-02–03 |
| AC-R2-05 | 重跑双检查、身份和受限核验，原准备与交付存档复核 | AC-R3-01–05,23–25 |
| AC-R2-06 | 重跑双检查、身份和受限核验，原准备与交付存档复核 | AC-R3-01–05,23–25 |
| AC-R2-07 | B0 构建次数和差异存档复核，本次核包 | AC-R3-61 |
| AC-R2-08 | B0 构建次数和差异存档复核，本次核包 | AC-R3-61 |
| AC-R2-09 | 重跑普通组并对存档 | AC-R3-63–64 |
| AC-R2-10 | 旧观测、只读协议、绑定存档复核，模拟重跑 | AC-R3-68,70 |
| AC-R2-11 | 旧观测、只读协议、绑定存档复核，模拟重跑 | AC-R3-68,70 |
| AC-R2-12 | 旧观测、只读协议、绑定存档复核，模拟重跑 | AC-R3-68,70 |
| AC-R2-13 | 重跑兼容 | AC-R3-09–12 |
| AC-R2-14 | 重跑离线审计分支，原探针、来源和构建门禁存档复核 | AC-R3-68,70 |
| AC-R2-15 | 重跑离线审计分支，原探针、来源和构建门禁存档复核 | AC-R3-68,70 |
| AC-R2-16 | 重跑离线审计分支，原探针、来源和构建门禁存档复核 | AC-R3-68,70 |
| AC-R2-17 | 重跑离线审计分支，原探针、来源和构建门禁存档复核 | AC-R3-68,70 |
| AC-R2-18 | 重跑离线审计分支，原探针、来源和构建门禁存档复核 | AC-R3-68,70 |
| AC-R2-19 | 重跑离线审计分支，原探针、来源和构建门禁存档复核 | AC-R3-68,70 |
| AC-R2-20 | 重跑离线审计分支，原探针、来源和构建门禁存档复核 | AC-R3-68,70 |
| AC-R2-21 | 重跑离线审计分支，原探针、来源和构建门禁存档复核 | AC-R3-68,70 |
| AC-R2-22 | 重跑离线审计分支，原探针、来源和构建门禁存档复核 | AC-R3-68,70 |
| AC-R2-23 | 三候选构建、配平、观测和布局存档复核，离线对照重跑 | AC-R3-61,68,70 |
| AC-R2-24 | 三候选构建、配平、观测和布局存档复核，离线对照重跑 | AC-R3-61,68,70 |
| AC-R2-25 | 三候选构建、配平、观测和布局存档复核，离线对照重跑 | AC-R3-61,68,70 |
| AC-R2-26 | 三候选构建、配平、观测和布局存档复核，离线对照重跑 | AC-R3-61,68,70 |
| AC-R2-27 | 三候选构建、配平、观测和布局存档复核，离线对照重跑 | AC-R3-61,68,70 |
| AC-R2-28 | 三候选构建、配平、观测和布局存档复核，离线对照重跑 | AC-R3-61,68,70 |
| AC-R2-29 | 三候选构建、配平、观测和布局存档复核，离线对照重跑 | AC-R3-61,68,70 |
| AC-R2-30 | 重跑反例与判定分支 | AC-R3-68 |
| AC-R2-31 | 重跑反例与判定分支 | AC-R3-68 |
| AC-R2-32 | 重跑反例与判定分支 | AC-R3-68 |
| AC-R2-33 | 重跑八配置并复核九行历史映射 | AC-R3-63 |
| AC-R2-34 | 重跑私有门禁与计数 | AC-R3-69–70 |
| AC-R2-35 | 重做四套登记，能核验者重跑，其余按 Q1 与实际错误记账 | AC-R3-59–60 |
| AC-R2-36 | 重跑两端回归、扫描、链接及差异检查 | AC-R3-68,70–71 |
| AC-R2-37 | 旧版变更范围及宣告存档复核，本轮重做范围检查 | AC-R3-67,71 |
| AC-R2-38 | 重跑两端回归、扫描、链接及差异检查 | AC-R3-68,70–71 |
| AC-R2-39 | 重跑两端回归、扫描、链接及差异检查 | AC-R3-68,70–71 |
| AC-R2-40 | 重跑私有门禁与计数 | AC-R3-69–70 |
| AC-R2-41 | 旧版变更范围及宣告存档复核，本轮重做范围检查 | AC-R3-67,71 |
