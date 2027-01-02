# v0.29 · 启动观察与可信输入管理（P1 · 真实启动链 + 私有重跑 r4）

**状态**：r4 把 P1 的真实启动链接上（`_private_row_launcher` / `_private_aux` 经 `linked_boot.launch` 启动并经 `classify_run` 分类），补齐 `freeze --group callsites` 与三构建绑定的 `freeze --group matrix`，并在 LABVM 重跑私有步骤：step-0 复核与 `preflight` 通过、三组构建候选集合冻结（各 3 个候选、同一摘要）、短时限标定（1000 ms，3/3 after-entry timeout）、矩阵冻结、两个独立会话各 10 次冷启动。两个会话都完成 **7/10 行**并凑齐四类覆盖（`returned`/`rejected`/`exception`/`timeout`）；`ctl-base`、`ctl-product`、`ctl-nvram` 三行停止在未登记 panic 而非各自 guard panic，`repeat` 结论 `insufficient`（退出 4），旧入口冒烟因 r2 缺陷失败，**P1 未完成**。基线 `dc87b310889c89fedc4c38f05d5f412d75d208c7`，实验提交 `beb2dd5364ce14426850aa8f164b9e8f30606cad`；设计修订 r4、规格修订 r4（[Plan r4](https://github.com/colin4k/T970-Virtual-Lab/issues/2#issuecomment-8297819221) · [规格 r4](https://github.com/colin4k/T970-Virtual-Lab/issues/2#issuecomment-8298038998)）。

- 证据：[状态](../reports/startup-0.29/status.json) · [会话 1](../reports/startup-0.29/session-1.json) · [会话 2](../reports/startup-0.29/session-2.json) · [重复性](../reports/startup-0.29/repeat.json) · [符号与候选](../reports/startup-0.29/symbols.json) · [预检](../reports/startup-0.29/preflight.json) · [测试记录](../reports/tests-0.29.txt)

## 本段实现（实验提交 beb2dd53）

- **真实启动链**（`boot_runs.py`）：`_private_row_launcher` 按行取构建角色，从 `boot.identify` 的符号表与冻结的候选集合构造生产观察清单，经 `linked_boot.launch` 以 `scaled` 用例启动集合镜像；`adt_extra` 按行 `stage` 扩展 ADT 并记录本行随机种子摘要；把序列帧、故障记录、panic 文本、终态与私有标识（`process_launch_id`、`seed_sha256`、`trace_sha256`）交给 `classify_run`/`evaluate_row`。启动子进程的 `PATH` 与 `LD_LIBRARY_PATH` 由构建树推导（构建树优先，宿主仅在找不到时兜底），并在 `T970_EFI` 未设置时只接受摘要等于公开值的固件。
- **观察清单**：生产清单 = v0.28 检查点集（`boot.watchpoints` + `image4_boot.checkpoints` + 清单检查点，OSKext 启动返回改名 `oskext.start.return`）∪ 规格 r4 新增点（`amfi.load-module` 入口、三个候选返回点、`_load_static_trust_cache` 入口、外层返回点），`observed_points` 逐行记录；缺点或冲突在启动前以 `callsite-unobserved` 拒绝（退出 3、零启动）。
- **帧读取与映射**：集合成员镜像的 `__TEXT` 基址比原内核偏移 0x4000，`read_frames` 的固定常量校验会失败；`boot_runs._read_point_frames` 改以成员自身 `__TEXT` 段推导 (va, pa) 并保持同样的入口/参数/窗口校验，同时按镜像节表把相对地址映射为文件偏移，供取指与 panic 文本读取。
- **停止判据**：已登记的 guard panic 文本优先于同一次运行中已处理的故障记录（与旧入口一致）；未登记的 panic 仍让位给 panic 之前发生的故障；`loadModule 返回后 exception` 接受 `module-returned` 与 `outer-returned` 两种状态（外层在本轮真实运行中已配对返回）。
- **gdbstub 观察方式**（B-4 后备）：`boot_runs._PointObserver` 只读包一层 gdbstub 观察器，在检查点记录位置与 `X00/X01/X19/X30/SP`，缺失字段保留 `null` 不补造。
- **冻结 CLI**：`freeze --group callsites` 对三组构建只读求候选集合（编译探针、不启动），写出 `callsites_sha256`、候选表、外层入口/返回点与 `field_offset`；`freeze --group matrix` 读入三组构建，把候选集合摘要写进对应行，并核对 controls 与发布摘要一致（不符退出 3）。
- **BR-5 证明补强**：真实构建里 `loadModule` 字段经 `_amfi` 接口指针全局间接取得（`adrp/add` 取全局地址、`ldr` 解引用、`ldr [x8,#0x120]` 取字段、`blraa x8,x17`）；`static_load_sites` 增加接口指针全局锚点（由成员符号表唯一给出），无锚点时仍以 `callsite-unresolved` 拒绝。
- **旧入口探针**：`image4_collection.prepare` 现在把返回 ABI 探针写入元数据，供旧入口规则解析使用。

## 私有步骤段 r4 结果（LABVM）

- **step-0 复核**：真实词表 12 项（普通文件、0600、逐行 LF、覆盖必填实值），自检 `OK 30`；LABVM 在 `lab-dev` 重启，`chain_guard` 通过（`lab-dev > lab-restore > prep > base`），断网启动、只读输入盘九件与回执复核通过；未新建或覆盖任何磁盘层。`preflight` 在实验提交上重新准入（退出 0、启动 0）。
- **候选集合与矩阵**：三组构建（controls、B0、reserve）各得 3 个候选（相对 `_load_static_trust_cache` 的 `+288`、`+536`、`+820`，返回点为调用后下一指令，`return_shared=false`），`callsites_sha256 = d59ee81b…`，三组一致；controls 成员/集合仍为发布值 `64ce9ba9…`/`ddaa497e…`。`freeze --group matrix --after-entry-short 1.0` 冻结 10 行（`matrix_sha256 = cc11a8bd…`），短行 `after_entry_ms=1000`。
- **aux 标定**：`calibration` 3/3 次行为 after-entry timeout（行完成、覆盖 `timeout`），aux 退出 0；不补矩阵覆盖。
- **两个会话**：`session-1-r4` 与 `session-2-r4` 各 10 次冷启动，均退出 4、完成 7 行，四类覆盖齐全（`rejected` 只来自 guard-panic，`tc-return` 记 `not-observed`）：`ctl-manifest`（`null-iokit-node`，`exception`）、`ctl-options`（`missing-chrp`）、`ctl-sha384`（`missing-amfi`）、`b0-sha384`（`missing-model`）、`b0-model`（`static-cache-search-fault`，`not-returned-proven`，`exception`）、`b0-model-short`（after-entry `timeout`）、`rsv-model`（同一配对返回 `raw=0`、外层已返回、随后另一异常，`returned + exception`）。`ctl-base`、`ctl-product`、`ctl-nvram` 未完成（`expectation-mismatch`）。
- **repeat / publish**：`repeat` 结论 `insufficient`（退出 4），差异只有三行未完成，未比较覆盖与独立性；`publish` 写出公开投影（退出 4）。
- **旧入口冒烟**：两条 `legacy-smoke` 均在进程内调用 `image4_boot.py` 时失败（`ValueError`），零次真实启动。

## 阻塞与发现（如实记录，未重试掩盖）

1. **三行 guard 行无法重现预期停止**：在规格要求的观察清单下，`ctl-base`/`ctl-product`/`ctl-nvram` 先出现 8 次已处理异常（`_bzero` 以无效地址执行 `dc zva`，ESR 0x9600004f），随后以未登记文本（`panic("%s", …)`，与纯虚调用路径一致）停止；同一镜像、同一 ADT 在同一主机用旧入口观察清单（`image4_boot.run`）稳定给出 `missing-product`。对照实验显示：**在旧入口清单上增加任意一个观察地址**（包括从未执行的地址）就翻成上述停止，因此该行为取决于观察过滤集合而非候选证明或配对逻辑；规格 r4 又要求把 `loadModule` 入口、候选返回点、外层入口与返回点全部加入清单，两者在本次环境下不可同时满足。未改动规格门槛、未剔除必需观察点、未挑选用例。
2. **旧入口规则解析缺陷（r2 遗留）**：`image4_boot.fault_rules` 只在成员镜像内解析锚点，扩展锚点（`null-iokit-node` 在 AppleImage4 内）报 `symbol-missing: no function contains site`；`boot_runs._private_resolve` 已改用固定缓存锚点，但旧入口未同步。本段未改代码以保持实验提交与全部私有记录绑定一致。
3. **私有记账**：41 行中 5 行实跑通过（`linked_boot` 3、`provider` 10、`fileset` 6、旧 `trustcache` 107、主机 C 编译器 1），36 行有原因（32 `input-missing`、3 `odinmac-missing`、1 `digest-mismatch`），台账完整、`problems` 空、汇总非零；显式 `T970_TEST_BOOT_RUNS` 套件因 `repeat` 非 `repeatable` 如实失败。

## 范围、路径与边界

改动只落在 24 项允许路径内的非冻结文件：实验提交改 `boot_evidence.py`、`boot_runs.py`、`image4_boot.py`、`image4_collection.py`、`tests/test_boot_evidence.py`、`tests/test_boot_runs.py`；其后只改 `docs/`、`reports/` 与 `README.md`。六项冻结路径、`tests/test_image4.py`、交接手册与其他历史文档零改动；不使用或新增 GitHub Actions；提交带 `[skip ci]`，普通推送、不 force、不改 main。私有输入、别名与原始记录只留在 MACHOST 私有工作区与 LAB 内，公开报告为脱敏投影。

## 假设与局限

- 集合镜像是运行镜像（成员运行时把扩展映射到同一地址空间），观察地址取成员符号表的绝对 VA；相对地址一律相对 `0xFFFFFFF007004000` 记。
- `loadModule` 字段经 `_amfi` 全局指针间接取得，锚点由成员符号表唯一给出；歧义或缺失时整组拒绝。
- 仅虚拟实验，不部署；不构成内容信任、真机或其他固件结论；两个会话不构成稳定性结论；`trust_verified` 恒 false。合并由用户决定。
