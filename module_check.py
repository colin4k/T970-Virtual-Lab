"""Correlate four lab boots: Mach KPI metadata present versus absent."""

import argparse
import json
from pathlib import Path

from extension_check import check_runs
from inventory import require
from lab_fileset import NAME, PAD
from lab_module import BUNDLE

DEPENDENCIES = 0xDC00800E  # kOSKextReturnDependencies (OSKextLib.h)


def check_one(r, link, mode):
    layout, kernel, events = r["layout"], r["kernel"], r["path"]
    module = layout["module"]
    require(
        layout["sha256"] == kernel["sha256"]
        and kernel["link_format"] == "fileset"
        and kernel["undefined_symbols"] == 0
        and kernel["member_sha256"] == link["chained_sha256"]
        and module["object_sha256"] == link["probe_sha256"]
        and layout["entries"] == [NAME, BUNDLE]
        and layout["lab_executables"] == 1
        and layout["code_identical"]
        and layout["fixups_equal"]
        and 2 <= layout["authenticated"] < layout["fixups"]
        and module["mode"] == mode
        and module["callbacks"] == 2
        and module["imported"] == "_mach_absolute_time"
        and module["branch_verified"]
        and module["mappings_verified"]
        and len(module["payload_sha256"]) == 64,
        "different module or member",
    )
    ready = mode == "ready"
    n = int(ready)
    count = 1 + n
    pre = r["prelink"]
    require(
        pre["primary_calls"] == 1
        and pre["dictionary_results"] == [1]
        and pre["matched_callers"] == pre["init_calls"] == count
        and pre["init_results"] == [1] * count
        and events.count("initWithInfo")
        == events.count("initWithInfo.return")
        == count,
        "metadata mismatch",
    )
    require(
        events.count("probe_result") == 1
        and events.count("loadKernelExternalComponents") == 1
        and events.count("probe_stop") == 0,
        "missing or duplicate request",
    )
    # A collection can load KPI resources before making the explicit request.
    # Count the actual return path, not arbitrary OSKext::load invocations.
    i = events.index("loadKernelExternalComponents")
    j = events.index("probe_result")
    request = events[i + 1 : j]
    calls = ["OSKext::load", "resolveDependencies"]
    success = [
        "OSKext::start",
        "validateKextMapping",
        "initialize_cpp",
        "probe_start",
        "clock_return",
        "callback_return",
    ]
    require(
        events.index("readPrelinkedExtensions") < i < j < events.index("ConfigureIOKit")
        and request[:2] == calls
        and all(
            events.count(k) == n
            for k in ("OSKext::start", "probe_start", "clock_return", "callback_return")
        )
        and (request[-len(success) :] == success if ready else request == calls),
        "wrong start sequence",
    )
    probe = r["probe"]
    require(
        probe["load_results"] == ([0] if ready else [DEPENDENCIES])
        and probe["matched_callers"]
        == probe["correct_arguments"]
        == probe["start_entries"]
        == n
        and probe["stop_entries"] == 0
        and probe["clock_nonzero"] == [True] * n
        and probe["callback_results"] == [0] * n,
        "incorrect callback evidence",
    )
    provider = r["provider"]
    require(
        provider["post_test_entries"] == 19
        and provider["post_sequence_complete"]
        and provider["default_post_mode"]
        and provider["post_status"] == 0
        and provider["amfi_register_entries"] == provider["img4_register_entries"] == 0
        and events[-1] == "_trust_cache_runtime_init"
        and r["stop"]["kind"] == "panic"
        and r["stop"]["reason"] == "image4-unavailable"
        and not any(
            r[k] for k in ("matching_entry", "bsd_entry", "boot_complete_verified")
        ),
        "unexpected boot outcome",
    )


def compare(folder):
    def load(name):
        return json.loads((folder / (name + ".json")).read_text())

    link = load("link")
    require(
        link["member_offset"] == PAD
        and link["threaded_relink_identical"]
        and link["undefined_symbols"] == 0,
        "unexpected link",
    )
    groups = {}
    for mode in ("ready", "missing"):
        pair = [load(mode + "-" + trial) for trial in ("first", "repeat")]
        check_runs(pair, pair[0]["layout"]["sha256"])
        for r in pair:
            check_one(r, link, mode)
            require(r["layout"] == pair[0]["layout"], "inconsistent repeat layout")
        groups[mode] = pair
    runs = groups["ready"] + groups["missing"]
    require(len({r["observation_id"] for r in runs}) == 4, "reused observation")
    for key in (
        "loader_sha256",
        "efi_sha256",
        "qemu",
        "case",
        "args",
        "adt_bytes",
        "stop",
    ):
        require(all(r[key] == runs[0][key] for r in runs), "different controls: " + key)
    a, b = runs[0]["layout"], runs[-1]["layout"]
    require(
        a["sha256"] != b["sha256"]
        and b
        == {**a, "sha256": b["sha256"], "module": {**a["module"], "mode": "missing"}},
        "different executable content",
    )
    return {
        "member_count": len(a["entries"]),
        "lab_bundle": BUNDLE,
        "common_payload_sha256": a["module"]["payload_sha256"],
        "clock_import": a["module"]["imported"],
        "fixups": a["fixups"],
        "authenticated_fixups": a["authenticated"],
        "observations": {
            mode: {
                "loader_results": [hex(r["probe"]["load_results"][0]) for r in pair],
                "start_calls": [r["probe"]["start_entries"] for r in pair],
                "callback_results": [r["probe"]["callback_results"] for r in pair],
                "nonzero_clock_reads": sum(
                    r["probe"]["clock_nonzero"].count(True) for r in pair
                ),
            }
            for mode, pair in groups.items()
        },
        "all_stop_at": "image4-unavailable",
        "apple_extension_execution_verified": False,
        "boot_complete_verified": False,
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder", type=Path)
    print(json.dumps(compare(p.parse_args().folder), indent=2))
