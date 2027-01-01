"""Compare the threaded control with a fresh, private, chained provider link."""

import argparse
import json
import subprocess
import sys
from pathlib import Path

if __package__:
    from . import verify_provider as build
else:
    import verify_provider as build


def link(
    work,
    root,
    report,
    out,
    *,
    member=False,
    probe=False,
    duo=False,
    lifecycle=False,
    catalogue=False,
):
    build.check(not catalogue or lifecycle, "catalogue requires lifecycle")
    build.check(not lifecycle or duo, "lifecycle requires duo")
    build.check(not duo or probe, "duo requires probe")
    build.check(not probe or member, "probe requires member")
    meta = json.loads(report.read_text())
    base = work / "ios-obj-kernel" / build.TARGET
    trial = root / "trial"
    original = trial / "internal.macho"
    archive = root / "build/corecrypto-2023/libcorecrypto_kernel_noasm-namespaced.a"
    check = build.check
    for name, pin in build.PINS.items():
        check(build.sha(work / "core" / name) == pin, "changed UniXNU input")
    check(
        meta["control_link_identical"]
        and meta["source_revision"] == build.REV
        and build.sha(original) == meta["kernel_sha256"]
        and build.sha(archive) == meta["provider_archive_sha256"]
        and build.sha(base / build.IMAGE) == meta["baseline_sha256"],
        "inconsistent provider inputs",
    )
    expected = build.replace_one(
        (base / "link.filelist").read_text().splitlines(),
        base / "osfmk/DEVELOPMENT/prng_random.o",
        trial / "prng_random.o",
    )
    filelist = trial / "link.filelist"
    check(filelist.read_text().splitlines() == expected, "modified object list")
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    env = build.environment(work)
    for chained in [False, True]:
        name = "member.macho" if member else "chained.macho"
        dst = out / (name if chained else "internal.macho")
        reserve = None
        if probe and chained:
            if __package__:
                from .probe_build import prepare
            else:
                from probe_build import prepare
            filelist, reserve = prepare(
                work,
                base,
                out,
                env,
                filelist,
                duo=duo,
                lifecycle=lifecycle,
                catalogue=catalogue,
            )
        build.relink(
            base,
            filelist,
            dst,
            env,
            [archive],
            chained=chained,
            member=member and chained,
            reserve=reserve,
        )
        subprocess.run(
            [
                sys.executable,
                "-B",
                work / "core/scripts/seal-source-crypto-kernel.py",
                dst,
                "--kernel-args",
                build.ARGS,
            ],
            env=env,
            check=True,
        )
        check(
            not subprocess.check_output(["llvm-nm", "-u", dst]).strip(),
            "undefined symbols",
        )
        if not chained:
            check(build.sha(dst) == meta["kernel_sha256"], "control digest mismatch")
            dst.unlink()
    check(build.sha(original) == meta["kernel_sha256"], "control changed")
    return {
        "control_sha256": meta["kernel_sha256"],
        "chained_sha256": build.sha(out / name),
        **({"member_offset": 16384} if member else {}),
        "threaded_relink_identical": True,
        "undefined_symbols": 0,
        **(
            {"probe_sha256": build.sha(out / "probe.o")}
            if probe and not lifecycle
            else {}
        ),
        **(
            {
                "sources": {
                    name: build.sha(out / (name + ".o"))
                    for name in ("source", "reject")
                }
            }
            if duo and not lifecycle
            else {}
        ),
        **(
            {
                "attempts": [
                    build.sha(out / f"attempt{count}.o") for count in range(1, 5)
                ],
                "source_sha256": build.sha(out / "source.o"),
            }
            if lifecycle
            else {}
        ),
        **({"catalogue": True} if catalogue else {}),
        "chained_boot_verified": False,
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("work", "root", "build", "out", "json"):
        p.add_argument("--" + key, required=True, type=Path)
    p.add_argument(
        "--member",
        action="store_true",
        help="reserve a 16 KiB fileset header before the linked kernel",
    )
    p.add_argument(
        "--probe", action="store_true", help="compile and request the lab module"
    )
    p.add_argument(
        "--duo", action="store_true", help="build a consumer and both provider variants"
    )
    p.add_argument(
        "--lifecycle",
        action="store_true",
        help="trace repeated synchronous requests and state snapshots",
    )
    p.add_argument(
        "--catalogue",
        action="store_true",
        help="observe IO catalogue visibility on each request and bulk publication",
    )
    a = p.parse_args()
    build.check(not a.json.exists(), "use a new report path")
    result = link(
        a.work.resolve(),
        a.root.resolve(),
        a.build,
        a.out.resolve(),
        member=a.member,
        probe=a.probe,
        duo=a.duo,
        lifecycle=a.lifecycle,
        catalogue=a.catalogue,
    )
    with a.json.open("x") as f:
        f.write(json.dumps(result, indent=2) + "\n")
