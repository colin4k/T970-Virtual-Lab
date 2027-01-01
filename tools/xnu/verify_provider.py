"""Private Linux verification build. Requires a trusted local XNU build tree.

No downloads. Keep all third-party code, objects and linked images outside git.
The only export is a summary of input digests and link checks.
"""

import argparse
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

TARGET = "DEVELOPMENT_ARM64_BCM2837"
IMAGE = "mach.development.bcm2837.unstripped"
ARGS = "t970lab=970 -noprogress ml-timeout-global-scale=100"
REV = "11fba65b12d8830630e248dfa8344caf8b065f26"
SOURCE = "fd04cb46cb733fdd8e6334702081a33b202ae7645140f59fa55b7d47de7e688f"
PATCH = "patches/xnu-12377/source-corecrypto14-bootstrap.patch"
PINS = {
    PATCH: "7f678a620312094e5a31fb98659a01ba0e6e6318658e329feb16e4e006f614dd",
    "scripts/build-corecrypto-14.py": "1d0dfaf7b4ef550f9facea04bf25f64d1d8dabdc8668d5b61d3a52a0e4e76efa",
    "scripts/kernel_target.py": "f2351aebc029a69673ead76e1a0b49845fd940e285da82cd693a89084991c4bf",
    "scripts/xnu_symbols.py": "1347d93c030c08cd76ce3aab54a0174cb682ddeb0c5b08c168e5ca7899131fa7",
    "scripts/pbxproj.py": "8fe71e16f45db4ad1964fd748b7bed2a450ea55483fa8faddc2ad85519452ecf",
    "scripts/seal-source-crypto-kernel.py": "b8f304c8d88ffa3f49277f407d1aa72734944cacd59c58d010609744af24c0a3",
}


def check(value, message):
    if not value:
        raise ValueError(message)


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def environment(work):
    clt = work / "local/CommandLineTools/usr/bin"
    xc = work / "local/XcodeDefault.xctoolchain/usr/bin"
    env = dict(os.environ)
    for key in (
        "CPATH",
        "CROSS_EXTRA_FLAGS",
        "XNU_CLANG_DROP_FLAGS",
        "C_INCLUDE_PATH",
        "CPLUS_INCLUDE_PATH",
    ):
        env.pop(key, None)
    env.update(
        PATH=f"{clt}:{work}/local/bin:{xc}:" + env["PATH"],
        XNU_TOOLCHAIN_BIN=f"{clt} {xc}",
        CROSS_CLANG=str(work / "local/llvm/bin/clang"),
        LC_ALL="C",
        PLATFORM="iPhoneOS",
        UNIXNU_SDKROOT=str(work / "sdk"),
        KERNEL_SDKROOT=str(work / "sdk"),
        UNIXNU_SDK_VERSION="27.0",
        UNIXNU_XNU_ARCH="arm64e",
        UNIXNU_IOS_VERSION="27.0",
        DARWIN_TRIPLE="arm64e-apple-ios27.0",
        RC_ProjectSourceVersion="12377.121.6",
    )
    return env


def prepare(work, root, archive):
    # The pinned feed normally checks git HEAD and status. Use a fresh, exact
    # archive instead. Do not accept unpacked trees or user-supplied digests.
    with archive.open("rb") as f:
        check(
            hashlib.file_digest(f, "sha256").hexdigest() == SOURCE,
            "unexpected provider archive",
        )
        f.seek(0)
        root.mkdir(mode=0o700)
        with tarfile.open(fileobj=f, mode="r:gz") as tf:
            tf.extractall(root / "refer", filter="data")
    src = root / "refer" / ("corecrypto-2023-" + REV)
    check((src / "License.txt").is_file(), "missing notice")
    src.rename(root / "refer/corecrypto-2023")
    for link, target in [
        (".cache/fakeroot", "sdk"),
        ("build/xnu/ios-obj", "ios-obj-kernel"),
    ]:
        dest = root / link
        dest.parent.mkdir(parents=True)
        dest.symlink_to(work / target)
    scripts = root / "scripts"
    scripts.mkdir()
    for module in ["kernel_target", "xnu_symbols", "pbxproj"]:
        shutil.copyfile(work / f"core/scripts/{module}.py", scripts / f"{module}.py")
    code = (work / "core/scripts/build-corecrypto-14.py").read_text()
    start = code.index("if subprocess.check_output(['git', '-C', SOURCE, 'rev-parse'")
    adapter = scripts / "build.py"
    adapter.write_text(code[:start] + code[code.index("OUT.mkdir(", start) :])
    check(
        sha(adapter)
        == "7d2bd5491f173480923b1b673ecfc9ef2dfc751f83a319b595253e0d000f2e41",
        "unexpected build adapter",
    )
    return adapter


def compile_bootstrap(work, trial, obj, env):
    source = Path("osfmk/prng/prng_random.c")
    original = work / "xnu-kernel" / source
    check(
        sha(original)
        == "584dc0e00b65096c426697b66c029fb0aefe1769e78905d0eafefeb8203a7153",
        "unexpected XNU PRNG source",
    )
    copy = trial / source
    copy.parent.mkdir(parents=True)
    shutil.copyfile(original, copy)
    subprocess.run(
        ["git", "apply", work / "core" / PATCH],
        cwd=trial,
        env=dict(env, GIT_CEILING_DIRECTORIES=str(trial.parent)),
        check=True,
    )
    check(
        "STARTUP(SYSCTL, STARTUP_RANK_LAST, source_corecrypto14_bootstrap)"
        in copy.read_text(),
        "missing bootstrap",
    )
    row = json.loads(Path(str(obj) + ".json").read_text().strip().rstrip(","))
    cmd = row["arguments"]
    check(
        row["directory"] == str(obj.parent)
        and row["file"] == str(original)
        and cmd.count("-o") == 1
        and cmd[cmd.index("-o") + 1] == obj.name
        and "-fptrauth-function-pointer-type-discrimination" in cmd,
        "unexpected compile command",
    )
    result = trial / obj.name
    cmd[cmd.index(str(original))] = str(copy)
    cmd[cmd.index("-o") + 1] = str(result)
    with (trial / "bootstrap.log").open("w") as log:
        subprocess.run(
            [*cmd, "-DXNU_SOURCE_CORECRYPTO14=1"],
            cwd=obj.parent,
            env=env,
            stderr=log,
            check=True,
        )
    return result


def replace_one(lines, old, new):
    check(
        len(lines) == 1087 and lines.count(str(old)) == 1,
        "expected a single PRNG object",
    )
    return [str(new) if line == str(old) else line for line in lines]


def relink(
    directory,
    filelist,
    output,
    env,
    extra=(),
    *,
    chained=False,
    member=False,
    reserve=None,
    regions=(),
):
    cmd = shlex.split((directory / ".LDFLAGS").read_text().rstrip("\0\n"))
    lib = cmd.pop()
    check(
        lib.endswith("/libcc_kext.a") and "-Wl,-threaded_starts_section" in cmd,
        "need standalone v0.18 inputs",
    )
    if member:
        old = "-Wl,-image_base,0xfffffff007004000"
        check(chained and cmd.count(old) == 1, "unexpected fileset base")
        cmd[cmd.index(old)] = "-Wl,-image_base,0xfffffff007008000"
        # KC __DATA_CONST must cover __LASTDATA_CONST without mapping executable bytes.
        (i,) = [i for i, arg in enumerate(cmd) if arg.startswith("-Wl,-segment_order,")]
        order = cmd[i].split(":")
        check(
            order.count("__LASTDATA_CONST") == 1 and order.count("__DATA_CONST") == 1,
            "unknown segment order",
        )
        order.remove("__LASTDATA_CONST")
        order.insert(order.index("__DATA_CONST") + 1, "__LASTDATA_CONST")
        if regions:
            check(reserve is None, "mixed reservation layouts")
            cmd.append("-Wl,-no_zero_fill_sections")
            for anchor, name, prot, region in regions:
                check(
                    "," not in str(region) and region.stat().st_size % 16384 == 0,
                    "invalid reservation",
                )
                order.insert(order.index(anchor) + 1, name)
                cmd.extend(
                    [
                        f"-Wl,-sectcreate,{name},__slots,{region}",
                        f"-Wl,-segprot,{name},{prot},{prot}",
                    ]
                )
        if reserve is not None:
            check(
                reserve.stat().st_size in (16384, 32768) and "," not in str(reserve),
                "bad lab reservation",
            )
            cmd.append("-Wl,-no_zero_fill_sections")
            for anchor, name, prot in [
                ("-Wl,-segment_order,__TEXT", "__LAB_HEADER", "r--"),
                ("__LASTDATA_CONST", "__LAB_CONST", "r--"),
                ("__LAST", "__LAB_CODE", "r-x"),
                ("__DATA", "__LAB_DATA", "rw-"),
            ]:
                order.insert(order.index(anchor) + 1, name)
                cmd.extend(
                    [
                        f"-Wl,-sectcreate,{name},__slots,{reserve}",
                        f"-Wl,-segprot,{name},{prot},{prot}",
                    ]
                )
        cmd[i] = ":".join(order)
    if chained:
        # XNU MakeInc.def LDFLAGS_KERNEL_ONLY_SUBARCH_arm64e for KC inputs.
        i = cmd.index("-Wl,-threaded_starts_section")
        cmd[i : i + 1] = ["-Wl,-add_split_seg_info", "-Wl,-kernel"]
    archives = shlex.split(
        next(directory.glob("mach*.link/*.linkarchives")).read_text()
    )
    tail = ["lastkerneldataconst.o", "lastkernelconstructor.o", "nonlto.o", "version.o"]
    subprocess.run(
        [*cmd, "-filelist", filelist, *tail, "-o", output, lib, *archives, *extra],
        cwd=directory,
        env=env,
        check=True,
    )


def link(work, root, trial, env):
    build = root / "build/corecrypto-2023"
    archive = build / "libcorecrypto_kernel_noasm-namespaced.a"
    meta = json.loads((build / "build-report-namespaced.json").read_text())
    survey = json.loads((build / "link-survey-namespaced.json").read_text())
    plain = json.loads((build / "link-survey.json").read_text())
    check(
        meta["archive_sha256"] == sha(archive)
        and meta["source_revision"] == REV
        and meta["target"] == env["DARWIN_TRIPLE"]
        and meta["namespace_isolated"]
        and meta["compiled_sources"]
        == meta["object_architecture_and_deployment_audited"]
        == 529
        and not survey["missing_kernel_names"]
        and meta["failures"] == 0
        and not survey["duplicate_kernel_names"],
        "provider audit failed",
    )
    d = work / "ios-obj-kernel" / TARGET
    before = sha(d / IMAGE)
    baseline = trial / (IMAGE + ".noctf")
    relink(d, d / "link.filelist", baseline, env)
    check(sha(baseline) == before, "control link is not byte-identical")
    baseline.unlink()
    obj = d / "osfmk/DEVELOPMENT/prng_random.o"
    new = compile_bootstrap(work, trial, obj, env)
    filelist = trial / "link.filelist"
    lines = replace_one((d / "link.filelist").read_text().splitlines(), obj, new)
    filelist.write_text("\n".join(lines) + "\n")
    kernel = trial / "internal.macho"
    relink(d, filelist, kernel, env, [archive])
    subprocess.run(
        [
            sys.executable,
            "-B",
            work / "core/scripts/seal-source-crypto-kernel.py",
            kernel,
            "--kernel-args",
            ARGS,
        ],
        env=env,
        check=True,
    )
    seal = json.loads(kernel.with_suffix(".macho.crypto-hmac.json").read_text())
    check(
        sha(kernel) == seal["kernel_sha256"] and sha(d / IMAGE) == before,
        "changed image",
    )
    check(
        not subprocess.check_output(["llvm-nm", "-u", kernel]).strip(),
        "unresolved symbols",
    )
    return {
        "source_revision": REV,
        "source_archive_sha256": SOURCE,
        "source_authenticated_by_apple": False,
        "target": meta["target"],
        "compiled_sources": meta["compiled_sources"],
        "provider_archive_sha256": sha(archive),
        "namespace_collisions_before": len(plain["duplicate_kernel_names"]),
        "namespace_collisions_remaining": len(survey["duplicate_kernel_names"]),
        "baseline_sha256": before,
        "control_link_identical": True,
        "replaced_objects": ["prng_random.o"],
        "kernel_sha256": sha(kernel),
        "undefined_symbols": 0,
        "post_integrity_field_populated": True,
        "runtime_selftests_executed": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, default=Path("out/xnu"))
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--json", required=True, type=Path)
    args = parser.parse_args()
    work = args.work.resolve()
    check(not args.json.exists(), "choose a new summary path")
    for name, pin in PINS.items():
        check(sha(work / "core" / name) == pin, "mismatched UniXNU input " + name)
    env = environment(work)
    root = work / "provider-check"
    adapter = prepare(work, root, args.archive)
    for flags in ([], ["--namespace"]):
        subprocess.run([sys.executable, "-B", adapter, *flags], env=env, check=True)
    trial = root / "trial"
    trial.mkdir()
    report = link(work, root, trial, env)
    with args.json.open("x") as f:
        f.write(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
