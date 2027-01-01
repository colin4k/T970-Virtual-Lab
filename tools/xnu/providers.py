"""Locate candidate definitions in a separate, possibly incomplete XNU build."""

import argparse
import json
import subprocess
from collections import defaultdict
from pathlib import Path

from bootstrap import ROOT, sha
from entry_link import TARGET
from evidence import object_inventory


def candidates(folder, paths, missing):
    found = defaultdict(set)
    for offset in range(0, len(paths), 128):
        batch = paths[offset : offset + 128]
        output = subprocess.check_output(
            ["llvm-nm", "-g", "-P", "-A", "--defined-only", *batch],
            cwd=folder,
            text=True,
        )
        for line in output.splitlines():
            if not line.strip():
                continue
            path, _, row = line.partition(": ")
            if path not in batch:
                raise ValueError("unexpected llvm-nm path")
            symbol, kind, *_ = row.split()
            if symbol in missing and kind not in ("U", "u", "w", "v"):
                found[symbol].add(path)
    return {key: sorted(value) for key, value in sorted(found.items())}


def direct_references(entry, found):
    """Only count direct references also present in the strict ld64 errors."""
    missing = set(entry["strict"]["missing"])
    result = {}
    for name, refs in entry["dependencies"].items():
        direct = set(refs["missing_in_strict"])
        if not direct <= missing:
            raise ValueError("inconsistent strict link report")
        result[name] = {
            "direct_missing_count": len(direct),
            "with_candidates": sorted(direct & found.keys()),
            "without_candidates": sorted(direct - found.keys()),
        }
    return result


def audit(work, report):
    entry = json.loads(report.read_text())
    missing = set(entry["strict"]["missing"])
    if (
        not missing
        or len(missing) != entry["strict"]["missing_count"]
        or entry["stage"] != "entry"
        or entry["strict"]["exit_code"] == 0
    ):
        raise ValueError("expected an entry link failure with unique missing symbols")
    folder = work / "ios-obj-kernel" / TARGET
    objects = object_inventory(folder)
    if not objects or any(
        v["subtype"] != 2 or v["caps"] != 128 for v in objects.values()
    ):
        raise ValueError("expected an ARM64e kernel build")
    # Exclude the entry units themselves. Never feed a mix of trees into ld.
    extra = sorted(set(objects) - entry["inputs"].keys())
    found = candidates(folder, extra, missing)
    sources = sorted({path for group in found.values() for path in group})
    return {
        "entry_report_sha256": sha(report),
        "kernel_objects": len(objects),
        "other_objects_scanned": len(extra),
        "missing_in_entry_link": len(missing),
        "symbols_with_candidates": len(found),
        "direct_references": direct_references(entry, found),
        "candidate_objects": {path: objects[path]["sha256"] for path in sources},
        "candidates": found,
        "link_attempted": False,
        "kernel_boot_verified": False,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, default=ROOT / "out/xnu")
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    print(json.dumps(audit(args.work, args.report), indent=2))
