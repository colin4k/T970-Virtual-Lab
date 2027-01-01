# 0.2.0 · DarwinBoot 启动交接实验

## 进度与证据

云端实际运行了这条链路。

**EDK II → UniXNU.efi → DarwinBoot.efi → ExitBootServices → ARM64 Mach-O 测试程序**

测试程序由 DarwinBoot 上游的 Kernel.S 生成。它在 UEFI 退出后通过 PL011 输出结果。看到 DarwinBoot 即将退出启动服务的消息只代表准备交接。判定成功还要求后续测试程序确认启动参数、RAMDisk、合成 TrustCache 数据、零填充及 MMU 关闭状态，并从指定入口输出 PASS。脚本在终端标识出现后结束该 QEMU 子进程，测试程序本身最后停在 WFE。

| 实验 | QEMU 配置 | 判定 |
|---|---|---|
| tablet-window | Cortex-A710，4 核，6144 MiB | 实测窗口 0x28000000（640 MiB），测试程序执行通过 |
| validation | Cortex-A710，1 核，1024 MiB | 上游驱动拒绝 33 个异常请求、8 组无效 GOP 字段，之后正常交接 |
| bad-adt | Cortex-A710，4 核，6144 MiB | 设备树替换为无效测试数据，加载器拒绝，控制权返回菜单。未进入测试程序 |

[启动记录与输入摘要](../reports/handoff.json) · [首次失败分类](../reports/first-attempt.json) · [自动化回归](../reports/tests-0.2.txt)

validation 使用较小的虚拟内存，因为上游有一项测试明确要求申请 1 GiB 连续内存失败。该组结果不能外推至 6 GiB 环境。640 MiB 来自 SM-T970 配置中的 owned_memory_size。实验没有重现其物理内存分布、UFS、GPU 或三星引导链。报告内的 xnu_booted 始终为 false。所有实验只用合成载荷，不读取用户设备或真实 OS 镜像。

## 首轮失败与修正

按固定版本原样执行上游测试时，先出现 DARWINBOOT-VALIDATION 失败，随后测试程序也报告失败。对照实现后发现两项测试假设过期。

| 测试输入或断言 | 处理方式 |
|---|---|
| 4097 字节 RAMDisk 在旧测试中预期为 8192 字节 | 当前加载器按 16 KiB 对齐，修正为 16384 字节 |
| 旧测试使用 8 GiB + 2 MiB 代表超限 | 当前解析器允许到 16 GiB。改用 16 GiB + 2 MiB，保留拒绝超限的预期 |
| 生成器只允许 256 或 512 MiB | 加入 640 MiB，并在生成时读取仓库中的真机配置 |

改动仅作用于临时目录中的 Kernel.S 和 make-fixtures.py 副本。原始加载器、UEFI、验证驱动和错误处理均未改动。生成器在预期源文本没有唯一匹配时停止。上游 [DarwinBoot.c](https://github.com/UniXNU/DarwinBoot/blob/e27fa7b0708023282b7bc9850e2b913efe96b51c/DarwinBootPkg/Driver/DarwinBoot.c) 与 [WindowSize.h](https://github.com/UniXNU/DarwinBoot/blob/e27fa7b0708023282b7bc9850e2b913efe96b51c/DarwinBootPkg/Driver/WindowSize.h) 给出了对应规则。

## 在 Linux 重建

实测环境为 Debian 13 x86_64、Python 3.12、Clang/LLD 19.1.7、QEMU 10.0.13 TCG、EDK II 2025.02。以下命令在仓库根目录执行。依赖安装示例适用于 Debian 13，有包管理权限时使用。云端采用临时目录安装工具，不要求修改宿主系统。

```bash
sudo apt-get install build-essential uuid-dev python3 curl ca-certificates clang-19 lld-19 llvm-19 qemu-system-arm qemu-efi-aarch64
export PATH="/usr/lib/llvm-19/bin:$PATH"
export T970_EFI=/usr/share/qemu-efi-aarch64/QEMU_EFI.fd
bash tools/build-handoff.sh
mkdir -p results
python3 -B lab.py --json "results/handoff-$(date +%s).json" handoff --case all
```

[构建锁文件](../tools/inputs.lock) 列出 5 份源码归档的提交和 SHA-256。首次构建会下载、校验并编译，后续复用 vendor/cache。若上游重新打包导致哈希变化，先核对归档差异。构建产物在 out/build.* 下，out/current 仅在全部生成成功后更新。产物目录可能包含源码或编译路径，不应整体上传。仓库不分发上游编译产物。

通过 --case 单独选择一个场景。默认 tablet-window，每次最多等待 60 秒，可用 --seconds 调整。串口数据上限 2 MiB。程序仅连接只读临时 ESP，禁用虚拟网卡和 QEMU monitor。--bundle 应只用于可信的本地构建，清单校验只能识别文件变化。失败报告的日志尾部可能带本地路径，分享前请检查。

## 在 Mac 复用构建结果

只需把自己在 Linux 构建的 esp 目录及同级 manifest.json 一起复制到 Mac 的 local/abi 目录，保留目录结构。此路径支持在 Mac 上用 TCG 复测，尚未在 macOS 上实际运行。handoff 暂不支持 HVF。

```bash
brew install qemu
python3 -B lab.py handoff --bundle local/abi --case all
```

## 日志分析与测试

```bash
python3 -B lab.py --json results/trace.json trace /path/to/serial.log
T970_TEST_HANDOFF=1 T970_TEST_QEMU=1 python3 -B -m unittest discover -s tests -v
```

完整回归还要设置 README 中的 ODINMAC_ROOT。trace 接受最多 16 MiB 的串口记录，按 UniXNU 启动标记划分会话，输出事件类型、行号和首个故障，不保存原始文本。该命令返回 0 只说明日志解析成功。即使识别到 Darwin Kernel Version 也只归为 kernel_banner_only。它不证明已启动 macOS。Panic 分类使用模拟日志做单元测试，本次没有真实 XNU Panic。

## 为什么还不能直接构建 macOS

对照 [UniXNU 的 macOS 配置](https://github.com/UniXNU/UniXNU/blob/259c9acd044f58fecffc9ff9d530de89bfdf34a5/profiles/os/macos-27.3-26C5035r/profile.toml) 与 [两套固定板级配置](../sources.json)，得到 [静态审计结果](../reports/macos-inputs.json)。下列命令在两个现有版本上应返回 2。

```bash
python3 -B lab.py --tablet-repo ../UniXNU-gts7xlwifi --qemu-repo ../UniXNU-qemu audit-macos --core ../UniXNU
```

- 上游 macOS 27.3 配置要求 26C5035r、arm64e 和 XNU 12377.121.6。两份 board.toml 仍指定 21H461，缺少 macOS 专用的配置映射、覆盖项和内核片段。QEMU 的 kernelcache 摘要还指向另一版本。
- audit-macos 只比较 OS、board 和指定覆盖项，不会运行上游脚本，也不会替代 SoC 配置和硬件检查。上游 [arm64e 要求](https://github.com/UniXNU/UniXNU/blob/259c9acd044f58fecffc9ff9d530de89bfdf34a5/docs/porting/arm64e.md) 包括各核心的指针认证支持及可用性。尚无这台平板的对应实测证据。
- 本轮源码归档足够编译 EFI 组件。上游完整内核预演还依赖 Git 子模块，设备预演需要 SM8250 公共源码，直接 Git 拉取遇到证书错误。云端没有配置上游 Linux XNU 专用工具链、macOS SDK 和目标系统镜像。没有尝试修改平板或者禁用验证。

下一步先独立核实真机的 arm64e 前提，再分开处理 QEMU 与真机配置。即使虚拟机能运行目标内核，也不能由此推断 SM8250 上可运行相同的系统。
