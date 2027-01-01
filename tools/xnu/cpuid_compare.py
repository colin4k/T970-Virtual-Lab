"""Identify code differences between the full tree and the two CPU probes."""

import argparse
import hashlib
import json
from pathlib import Path

if __package__:
    from .timeout_compare import extract
else:
    from timeout_compare import extract

FUNCTIONS = {
    "cpuid.o": ("_do_cpuid", "_do_cacheid", "_do_debugid", "_do_mvfpid", "_cpuid_info"),
    "machine_cpuid.o": (
        "_machine_read_midr",
        "_machine_read_clidr",
        "_machine_write_csselr",
        "_machine_read_ccsidr",
        "_machine_do_debugid",
        "_machine_do_mvfpid",
    ),
    "sched_prim.o": ("_sched_update_pset_load_average",),
    "cpu.o": ("_cpu_init",),
    "processor.o": ("_processor_bootstrap", "_processor_init"),
}


def compare(work):
    report = {}
    for obj, names in FUNCTIONS.items():
        files = {}
        for role in ("kernel", "cpuid", "ccidx"):
            stage = (
                "entry"
                if obj in ("processor.o", "cpu.o") and role != "kernel"
                else role
            )
            path = (
                work
                / ("ios-obj-" + stage)
                / "DEVELOPMENT_ARM64_BCM2837/osfmk/DEVELOPMENT"
                / obj
            )
            files[role] = {
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "functions": extract(path, names, allow_leaf=True),
            }
        for role in ("cpuid", "ccidx"):
            differences = [
                name
                for name in names
                if files["kernel"]["functions"][name] != files[role]["functions"][name]
            ]
            expected = (
                ["_machine_read_ccsidr"]
                if obj == "machine_cpuid.o" and role == "ccidx"
                else []
            )
            if differences != expected:
                raise ValueError(
                    f"{role} unexpected differences in {obj}: {differences}"
                )
            files[role]["changed_functions"] = differences
        report[obj] = files
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--work", type=Path, default=Path(__file__).resolve().parents[2] / "out/xnu"
    )
    print(json.dumps(compare(parser.parse_args().work), indent=2))
