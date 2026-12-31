# T970 Virtual Lab 0.1.0 云端测试

**结论**　ARM64 UEFI 探针可以从虚拟磁盘读取国行固件的 BOOT 和 DTBO 头，也能识别被清零的 DTBO 首块。测试止于 EFI 应用。它不能预测三星是否批准写入 DTBO，不能证明移植系统可启动。

## 环境

- Linux x86_64、Python 3.12.16、QEMU 10.0.13、TCG、Cortex-A710 × 4、6144 MiB、GICv3
- EDK II 2025.02，分别使用 QEMU_EFI.fd 和 64 MiB AAVMF_CODE.fd
- ARM64 探针使用 Zig 0.13.0 编译，SHA-256 为 `34d1c3b645d74739369494c70a9985d1347c6677d6c3a13812055cdcffa7f307`
- 直接在云端命令行运行。未使用 GitHub Actions、物理 USB、真实平板或 Apple Silicon HVF。

## 结果

| 实验 | 观测 | 记录 |
|---|---|---|
| 自动化回归 | 15 项通过，0 跳过，包含 OdinMac 和 QEMU 集成 | [输出](../reports/tests.txt) |
| 国行 T970ZCU2DVK5 原版 AP | 6.54 GiB 归档，包尾 MD5 匹配。10 个镜像的解码 SHA-256 和展开容量均与参考记录一致 | [AP 报告](../reports/ap.json) |
| QEMU 真实镜像头 | UEFI_ENTRY → AP_HEADERS_OK。清零虚拟 DTBO 首块后，返回预期的 PROBE_FAILED | [串口与校验](../reports/ap.json) |
| QEMU 合成标记 | 正例 FIXTURE_OK，负例 PROBE_FAILED | [串口与校验](../reports/uefi.json) |
| 国行三包元数据 | 41 个镜像归并成 40 个逻辑目标，回放后状态摘要恢复 | [完整回放](../reports/complete.json) |
| 注入 DTBO -5 | 29 项模拟成功，第 30 项 DTBO 注入失败，跳过后续 10 项，恢复内存快照 | [故障回放](../reports/fault.json) |
| 港版 DWB2 → 国行 DVK5 布局 | SUPER 和 PRISM 均超出容量，停止回放 | [跨布局检查](../reports/dwb2-to-dvk5.json) |

## 两处确定的容量冲突

| 分区 | DWB2 展开大小 | DVK5 固定容量 | 超出 |
|---|---:|---:|---:|
| SUPER | 9700 MiB | 9500 MiB | 200 MiB |
| PRISM | 1350 MiB | 900 MiB | 450 MiB |

比较采用历史测量记录，假设目标保持国行布局。没有验证重新分区、跨区刷写或回刷的可行性。两版布局中 USERDATA 的容量都无法仅凭 PIT 确认。

## 证据范围

本轮重新读取了原版国行 AP。完整 BL、CSC、港版包及 PIT 条目使用先前测量的参考数据。测试用二进制 PIT 由字段合成，只用于检查解析器。真实 AP 测试在拆分为独立项目后复跑，JSON 与迁移前逐字节相同。固件解码后只有 BOOT 和 DTBO 的前 4096 字节被投影到虚拟盘，其余镜像只参与主机侧检查。

上游真机项目已假设存在 EFI 系统分区。国行和港版 PIT 都没有名为 ESP 的条目，因此当前没有证据可将上游 sda37 或 sda39 映射到原厂布局。详细限制见 [设计说明](design.md)。
