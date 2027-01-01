"""Compile the lab's start callback and run the selected requests in a private XNU build."""

import json
import subprocess
from pathlib import Path

if __package__:
    from . import verify_provider as build
else:
    import verify_provider as build

BOOTSTRAP = "12b0df9a60ce3381989fda1454aec3860763a3f6bf5fb230b1289569f80ba0a7"


def prepare(
    work, base, out, env, objects, *, duo=False, lifecycle=False, catalogue=False
):
    original = work / "xnu-kernel/libsa/bootstrap.cpp"
    build.check(build.sha(original) == BOOTSTRAP, "unexpected libsa source")
    cpp = out / "bootstrap.cpp"
    text = original.read_text()
    anchor = "\tloadKernelExternalComponents();"
    build.check(text.count(anchor) == 1, "unknown boot order")
    # Use XNU's normal dependency resolver. The noinline function gives the
    # QEMU trace a stable point at which to read the OSReturn argument.
    text = text.replace(
        "static void bootstrapRecordStartupExtensions(void);",
        """static __attribute__((noinline)) void lab_probe_result(OSReturn result)
{
    __asm__ volatile("" : : "r"(result) : "memory");
}
static void bootstrapRecordStartupExtensions(void);""",
    )
    request = 'lab_probe_result(OSKext::loadKextWithIdentifier("org.t970lab.StartProbe", false));'
    if lifecycle:
        marker = "static void bootstrapRecordStartupExtensions(void);"
        build.check(text.count(marker) == 1, "missing lifecycle anchor")
        fragment = Path(__file__).with_name("lifecycle.inc").read_text()
        if catalogue:
            hook = "// Optional IO catalogue observer goes here."
            publish = "\tOSKext::sendAllKextPersonalitiesToCatalog(true);"
            build.check(
                fragment.count(hook) == text.count(publish) == 1,
                "catalogue hook mismatch",
            )
            observer = Path(__file__).with_name("catalogue.inc").read_text()
            fragment = fragment.replace(
                hook, "#define T970_LAB_CATALOGUE 1\n" + observer
            )
            text = text.replace(
                publish, "\tlab_catalogue(6);\n" + publish + "\n\tlab_catalogue(7);"
            )
        text = text.replace(marker, fragment + marker)
        request = "lab_lifecycle();"
    cpp.write_text(text.replace(anchor, anchor + "\n\t" + request))
    old = base / "libsa/DEVELOPMENT/bootstrap.cpo"
    row = json.loads(Path(str(old) + ".json").read_text().strip().rstrip(","))
    cmd = row["arguments"]
    build.check(
        row["file"] == str(original)
        and row["directory"] == str(old.parent)
        and cmd.count("-o") == 1
        and cmd[cmd.index("-o") + 1] == old.name
        and "-fptrauth-function-pointer-type-discrimination" in cmd,
        "wrong compile flags",
    )
    cmd[cmd.index(str(original))] = str(cpp)
    cmd[cmd.index("-o") + 1] = str(out / old.name)
    subprocess.run(cmd, cwd=old.parent, env=env, check=True)
    src = Path(__file__).resolve().with_name("start_probe.c")
    flags = [
        work / "local/llvm/bin/clang",
        "-target",
        "arm64e-apple-ios27.0",
        "-isysroot",
        work / "sdk",
        "-DKERNEL",
        "-DKERNEL_PRIVATE",
        "-I",
        work / "sdk/System/Library/Frameworks/Kernel.framework/Headers",
        "-I",
        work / "ios-obj-kernel/EXPORT_HDRS/osfmk",
        "-ffreestanding",
        "-fptrauth-function-pointer-type-discrimination",
        "-O2",
        "-c",
    ]

    def compile_object(source, name, *args):
        subprocess.run([*flags, *args, source, "-o", out / name], env=env, check=True)

    if duo:
        if lifecycle:
            for count in range(1, 5):
                compile_object(
                    src,
                    f"attempt{count}.o",
                    "-DLAB_CONSUMER",
                    f"-DLAB_READY_ON={count}",
                )
        else:
            compile_object(src, "probe.o", "-DLAB_CONSUMER")
        for name, status in (
            [("source", 0)] if lifecycle else [("source", 0), ("reject", 5)]
        ):
            compile_object(
                src.with_name("tick_source.c"),
                name + ".o",
                f"-DLAB_START_RESULT={status}",
            )
    else:
        compile_object(src, "probe.o")
    lines = build.replace_one(objects.read_text().splitlines(), old, out / old.name)
    new = out / "probe.filelist"
    new.write_text("\n".join(lines) + "\n")
    blank = out / "reserve.bin"
    blank.write_bytes(bytes(32768 if duo else 16384))
    return new, blank
