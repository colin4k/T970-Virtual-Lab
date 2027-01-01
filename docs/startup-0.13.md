# 0.13 · 进入 XNU 的启动表分发器

云端 Linux 的 QEMU TCG 在四次冷启动中都完成了 XNU 的 TUNABLES 阶段。最直接的证据是同一份 Mach-O 在不同输入下，内核变量 `interrupt_masked_debug_mode` 出现了预期的四次读数。实验停在第一条 TIMEOUTS 记录的入口，尚未执行超时或锁初始化。此结果不能用于判断实体 SM-T970 的启动或刷写兼容性。

## 四次实测

[运行记录](../reports/startup.json)中每次都使用相同的 19.2 MHz 合成时基和 4＋3＋1 CPU 拓扑。下面前三列输入对应根节点和 chosen 节点下的 machine-timeouts/interrupt-masked-debug-mode 属性，以及同名启动参数。

| 实验 | 根节点 | /chosen | 命令行 | 内核读回值 |
| --- | ---: | ---: | ---: | ---: |
| startup-default | 无 | 无 | 无 | 2 |
| startup-root | 1 | 无 | 无 | 1 |
| startup-chosen | 1 | 0 | 无 | 0 |
| startup-args | 1 | 0 | 1 | 1 |

最后两组设备树逐字节相同。第四组额外传入 `-restore diag=970 serverperfmode=1`。QMP 读取到 restore_boot 为真、arm_diag 为 970、serverperfmode 为 1，前三组这些变量均为零。这里只观察变量赋值，未执行恢复流程。

## 启动表和实验边界

1. 上一版静态清单中有 49 条记录。加入 entry 阶段原始 startup.o 后，startup_debug 和 serverperfmode 各增加一条。BSD qsort.o 由独立构建树生成。
2. [第一次运行](../reports/startup-control.json)进入排序和分发后，在第一个回调处发生同步异常。静态镜像中 51 个函数地址槽均为零。该记录来自开发过程中的初版镜像，只保留了指纹、调用序列和异常寄存器。常规构建命令生成下面的实验版本。
3. [实验注册代码](../guest/startup/register.inc)编译进独立的 machine_routines.c，由[调试输出观察点](../guest/arm-init/observe.S)在首次分发前调用一次。它使用 XNU 自己的回调类型和编译器赋值，为本次需要执行的记录提供函数，保留原来的参数地址、排序等级和子系统。其余阶段没有完整注册。该做法仅用于验证固定的实验镜像，真实加载器的回调初始化问题仍待解决。
4. [主机校验](../startup_check.py)在启动前检查表长、三条 DT 记录的位置、机型回调和各参数结构的符号类型。更换目标文件、链接顺序或设备树时应重新核对。当前布局固定为 51 条，每条 24 字节。镜像和设备树来自本地可信构建。
5. 原始 kernel_startup_bootstrap 调用 BSD qsort，随后请求初始化至 LOCKS。主机检查排序结果、参数集合、startup_phase 和游标。进入 TIMEOUTS 首条记录时，前 17 条已完成，含 13 次普通 tunable 处理、3 次 DT tunable 处理和一次机器相关回调。此时 startup_phase 为 1，游标正指向排序后的第 18 条记录。此处的 machine_timeout_init 由观察点提供，执行时钟采样后停止，未调用真实实现。
6. 下一步需单独验证 osfmk/kern/machine.c 的 machine_timeout_init 和超时单位换算，再接入锁初始化。当前没有运行完整调度器、次级 CPU 或 macOS。

## Linux 复现

沿用 [0.12 的准备步骤](clock-0.12.md#linux-复现)，需要 entry、runtime、bootcpu 三组构建产物和同一套工具链。startup 使用新的临时源码树，不改写前述产物。请为实验镜像和报告使用新的目录或文件名。

```bash
python3 -B tools/xnu/bootstrap.py startup -j4 >out/xnu/startup.log 2>&1
python3 -B tools/xnu/arm_init.py --startup --lib-stage runtime
python3 -B lab.py --json out/startup.json startup --case all --seconds 180
T970_TEST_STARTUP=out/xnu python3 -B -m unittest discover -s tests -p test_startup.py -v
```

独立目录重建的 Mach-O 和 build-info.json 均与首次实验构建逐字节相同。全量回归沿用 0.12 的测试变量，并设置 T970_TEST_STARTUP。实时用例还会改动读回数据的副本和寄存器快照，验证错误的排序、游标、变量值和调用参数能被拒绝。

## 完整内核和下一阶段

[本轮完整构建](../reports/build-kernel-0.13.json)在云端续编 420 秒，超时退出码 124。日志仍有警告，编译器错误计数为零。ARM64e 目标文件从 1,010 个增至 1,011 个。上一轮仅单独编译验证的 init_sysent.o 本次已在完整构建目录生成，输入 C 文件与 0.12 的重新生成记录摘要一致。完整内核尚未链接。[固定入口集合](../reports/providers-0.13.json)的 598 个缺失符号中仍有 515 个找到候选定义。

[后续依赖清单](../reports/timeout-dependencies.json)记录了本次 init_sysent 文件摘要和三个超时函数的直接分支重定位。machine_timeout_init 委托给 machine_timeout_init_with_suffix。后者引用了 strlcat、strlcpy 和 strlen。当前实验镜像已有 strlcpy 和 strlen，尚缺 strlcat。静态计数不包含间接调用，也不能说明执行时各分支走了多少次。

```bash
rc=0
timeout -k 15 420 python3 -B tools/xnu/bootstrap.py kernel -j8 >out/xnu/kernel13.log 2>&1 || rc=$?
python3 -B tools/xnu/evidence.py --kernel --log out/xnu/kernel13.log --exit-code "$rc" >out/kernel13.json
python3 -B tools/xnu/providers.py reports/entry-link.json >out/providers13.json
target=DEVELOPMENT_ARM64_BCM2837/osfmk/DEVELOPMENT
llvm-objdump -dr out/xnu/ios-obj-kernel/$target/machine.o | sed -n '/<_machine_timeout_init_with_suffix>:/,/^$/p' | grep ARM64_RELOC_BRANCH26
```
