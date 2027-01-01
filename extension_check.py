"""Correlate the pinned component audit with two independent QEMU observations."""

import argparse
import json
from pathlib import Path

from inventory import require
from linked_boot import EXTENSIONS
from provider_trace import callback_path
from tools.xnu.verify_provider import ARGS


def check_runs(runs, kernel_sha256):
    require(len(runs) == 2, "expected two observations")
    require(
        all(r.get("observation_id") for r in runs)
        and runs[0]["observation_id"] != runs[1]["observation_id"],
        "duplicate observation",
    )
    for key in (
        "case",
        "args",
        "kernel",
        "loader_sha256",
        "efi_sha256",
        "qemu",
        "adt_bytes",
    ):
        require(runs[0][key] == runs[1][key], "different inputs: " + key)
    for run in runs:
        require(
            run["case"] == "scaled"
            and run["args"] == ARGS
            and run["kernel"]["sha256"] == kernel_sha256,
            "different kernel or profile",
        )
        events = run["path"]
        require(
            callback_path(events)
            and run["provider"]["verified_through_first_vm_callback"],
            "incomplete provider trace",
        )
        counts = {name: events.count(name) for name in EXTENSIONS.values()}
        require(
            counts == run["extension_entries"]
            and 0 <= run["vnguard_registrations"] <= counts["mac_policy_register"],
            "inconsistent extension counts",
        )
        require(
            events.count("_img4_interface_register")
            == run["provider"]["img4_register_entries"]
            and events.count("_amfi_interface_register")
            == run["provider"]["amfi_register_entries"],
            "inconsistent interface counts",
        )
        ordered = iter(events)
        require(
            all(
                name in ordered
                for name in [
                    "_InitIOKit",
                    "readStartupExtensions",
                    "ConfigureIOKit",
                    "_mac_policy_initmach",
                    "loadSecurityExtensions",
                    "_trust_cache_runtime_init",
                ]
            ),
            "incomplete extension startup sequence",
        )


def compare(folder):
    def load(name):
        return json.loads((folder / (name + ".json")).read_text())

    static = load("audit")
    runs = [load("first"), load("repeat")]
    check_runs(runs, static["local_sha256"])
    pairs = static["bindings"]
    require(
        pairs["kernel_targets"] == pairs["name_matches"] + len(pairs["unmatched"]),
        "inconsistent symbol counts",
    )
    abi = static["interfaces"]
    return {
        "same_stop": runs[0]["stop"] == runs[1]["stop"],
        "both_stop_missing_image4": all(
            r["stop"].get("reason") == "image4-unavailable"
            and r["path"][-1] == "_trust_cache_runtime_init"
            for r in runs
        ),
        "booter_path_without_prelink": static["local_prelink_info_bytes"] == 0
        and all(
            "readBooterExtensions" in r["path"]
            and "readPrelinkedExtensions" not in r["path"]
            for r in runs
        ),
        "observed_kext_starts": [r["extension_entries"]["OSKext::start"] for r in runs],
        "only_vnguard_registered": all(
            r["vnguard_registrations"]
            == r["extension_entries"]["mac_policy_register"]
            == 1
            for r in runs
        ),
        "unmatched_targets": len(pairs["unmatched"]),
        "amfi_layout_conflict": abi["entitlements_field_is_fixup"],
        "stock_component_execution_verified": False,
        "boot_compatibility_verified": False,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    print(json.dumps(compare(parser.parse_args().folder), indent=2))
