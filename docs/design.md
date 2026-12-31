# 设计与适用范围

## 三个上游的职责

| 上游 | 使用的接口 | 适配边界 |
|---|---|---|
| [OdinMac](https://github.com/colin4k/OdinMac/tree/71a8b4779680b3c453fd839e18594edc29891449/tools/probe) | parse_pit、archive_md5、measure_member、fingerprint | 只导入离线函数，不启动 Heimdall、samloader 或 CDC |
| [UniXNU-gts7xlwifi](https://github.com/rui12366B/UniXNU-gts7xlwifi/blob/c7e2944c15122790c0bf8bcef392e2e7f3686793/board.toml) | SM8250 的 board.toml、firmware 加载模式、ESP 目录约定 | 记录真机目标，不复刻高通板级驱动 |
| [UniXNU-qemu](https://github.com/xVanTuring/UniXNU-qemu/blob/bd9c4a84cb8917aa58fe411689d0264d1c5473b7/scripts/run-qemu.py) | board.toml、virt/GICv3、4 vCPU、6144 MiB、EFI 驱动模式及 VirtIO 接口 | 独立启动最小探针，不需要上游 IPSW 或完整工具链 |

sources.json 固定研究时使用的提交及文件标识。profiles/boards.json 保存提取出的配置和原文件摘要。运行时以可信本地检出为准，提供的源码目录与固定版本不同会反映在 matches_pins 中。

## 数据与映射

DVK5 和 DWB2 的 JSON 来自此前原版 AP、BL、CSC 的离线测量。每份有 87 个 CSC PIT 条目和 41 条镜像记录，只含元数据。source_pit_sha256 对应原始 CSC PIT。若传入设备 PIT，比较解析后的所有条目，同时报告原始摘要是否与 CSC 相同。没有根据 JSON 重建二进制 PIT。

本实验按这两套样本的每块 4096 字节计算固定容量。USERDATA 的 block_count 为零，保持未知。file_offset 仅用于区分样本记录组，没有解释为实际 UFS 路由。XBL 和 XBL_CONFIG 分别保留 ID 38/40 和 39/41。每组在回放中只记录一个逻辑事件，无法推断真机副本同步。相同的 AP 和 BL VBMETA 合并到 AP 位置，使 DTBO 以前的事件顺序与故障日志一致。摘要不同则拒绝合并。

## 两类实验

1. 回放器按存档顺序遍历逻辑镜像。每个目标只在内存中保留一页长度与 SHA-256 摘要数据。注入错误发生在目标页更新之前，停止后续事件并核对恢复前后的状态摘要。没有模拟三星协议、PIT 写入、掉电后的部分块损坏或硬件恢复。
2. UEFI 探针由 QEMU 从临时只读 FAT 卷启动。另一块 1 GiB 稀疏磁盘在起始位置保存实验目录 T970LAB1 和 87 个条目摘要。按 BOOT 和 DTBO 的参考偏移各放最多 4096 字节。EFI 通过 Block I/O 读取目录、检查两个 ID 和容量，核对 Android 与 DTBO 文件标识。负例清零虚拟 DTBO 首块。该磁盘不含其余镜像或 GPT。探针从不执行待测包的内容，实验结束即删除临时目录。

scan 对 LZ4 流解压后做 SHA-256，Android sparse 格式另行统计含空洞的展开容量。当前只处理标准 28/12 字节头、4 KiB 块、64 GiB 以内的解码流和逻辑镜像。对没有全局校验值的独立 CRC 记录会停止。BOOT 和 DTBO 仅检查部分头字段和范围。未验证 AVB、三星签名、硬件防回滚、设备锁状态、SUPER 内部文件系统或真实分区中的字节。

## 启动链当前缺口

上游真机配置描述了现有 512 MiB ESP（sda37）、SHNGROOT（sda39）和 winre 日志区域。两版三星 CSC PIT 均未列出这些同名分区。PIT 的 ID 不能直接当作 Linux 分区号。需要单独取得实际 GPT 和对应的 UEFI 存储映射才能确认。禁止把上游编号硬编码成三星固件刷写目标。

真机配置的 DRAM 地址跨度为 8192 MiB、启动窗口为 640 MiB。两者都不表示当前设备可用 RAM。QEMU 的 6144 MiB 与 4096 MiB 启动窗口来自虚拟板配置，CPU 列表也需与 ADT 一致。

下一阶段应先接入合法取得的 QEMU 版 UniXNU EFI、DarwinBoot、ARM64 Mach-O 和配套 ADT，记录首条内核日志及退出原因。之后再研究 macOS 专用内核和用户空间。当前没有实测 macOS，也没有将三星 AP 当作 EFI 磁盘的路径。
