"""Compare scaled standalone and single-kernel collection boot observations."""

import argparse
import json
from pathlib import Path

from extension_check import check_runs
from inventory import require
from lab_fileset import NAME, PAD


def compare(folder):
    def load(name):
        return json.loads((folder / (name + ".json")).read_text())

    link, layout = load("link"), load("layout")
    require(
        link["member_offset"] == PAD
        and link["threaded_relink_identical"]
        and link["undefined_symbols"] == 0
        and layout["member_sha256"] == link["chained_sha256"]
        and layout["entries"] == [NAME]
        and layout["code_identical"]
        and layout["fixups_equal"]
        and 0 < layout["authenticated"] < layout["fixups"]
        and layout["external_extensions"] == 0,
        "unexpected collection",
    )
    record = load("probe-layout")
    require(
        layout["lab_metadata_records"] == 0
        and layout["sha256"] != record["sha256"]
        and record == {**layout, "sha256": record["sha256"], "lab_metadata_records": 1},
        "different codeless inputs",
    )
    control = load("control")
    empty = [load("first"), load("repeat")]
    probes = [load("probe"), load("probe-repeat")]
    check_runs(empty, layout["sha256"])
    check_runs(probes, record["sha256"])
    runs = empty + probes
    for field in ("case", "args", "qemu", "efi_sha256", "loader_sha256", "adt_bytes"):
        require(
            control[field] == empty[0][field] == probes[0][field],
            "different boot inputs: " + field,
        )
    require(
        len({r["observation_id"] for r in [control, *runs] if r.get("observation_id")})
        == 5,
        "reused observation",
    )
    stop = control["stop"]
    require(
        control["kernel"]["link_format"] == "chained"
        and control["kernel"]["sha256"] != layout["member_sha256"]
        and stop["kind"] == "exception"
        and stop["nearest_symbol"] == "_static_if_init"
        and stop["offset"] == "0x40"
        and stop["static_if_frame"]["base_plus_8_is_far"]
        and control["path"][-1] == "_static_if_init"
        and not control["arm_vm_init_entered"],
        "missing standalone control fault",
    )
    for run in runs:
        kernel = run["kernel"]
        require(
            kernel["member_sha256"] == layout["member_sha256"]
            and kernel["link_format"] == "fileset"
            and kernel["undefined_symbols"] == 0,
            "unexpected member",
        )
        path = run["path"]
        order = iter(path)
        require(
            all(
                n in order
                for n in (
                    "_arm_init",
                    "_PE_set_kc_header",
                    "_OSRuntimeSignStructorsInFileset",
                    "_static_if_init",
                    "_cpu_data_init",
                    "_arm_vm_init",
                    "_kernel_bootstrap",
                    "_InitIOKit",
                    "readStartupExtensions",
                    "readPrelinkedExtensions",
                    "loadSecurityExtensions",
                    "_trust_cache_runtime_init",
                )
            )
            and run["arm_vm_init_entered"]
            and run["kernel_bootstrap_entered"]
            and run["iokit_entry"],
            "incomplete collection path",
        )
        provider = run["provider"]
        require(
            provider["post_status"]
            == provider["registration_status"]
            == provider["module_status"]
            == 0
            and provider["default_post_mode"]
            and provider["post_sequence_complete"]
            and provider["post_test_entries"] == 19,
            "incomplete self-tests",
        )
        counts = run["extension_entries"]
        require(
            counts["readPrelinkedExtensions"] == 1
            and counts["readBooterExtensions"]
            == counts["OSKext::start"]
            == counts["OSKext::load"]
            == 0
            and provider["img4_register_entries"]
            == provider["amfi_register_entries"]
            == 0
            and path[-1] == "_trust_cache_runtime_init"
            and run["stop"]["kind"] == "panic"
            and run["stop"]["reason"] == "image4-unavailable"
            and not any(
                run[k]
                for k in ("matching_entry", "bsd_entry", "boot_complete_verified")
            ),
            "different extension outcome",
        )
    require(all(r["stop"] == runs[0]["stop"] for r in runs), "different stop")
    for n, group in enumerate((empty, probes)):
        for r in group:
            events = r["path"]
            start = events.index("readPrelinkedExtensions") + 1
            segment = (
                ["addCollection"]
                + (["initWithInfo", "initWithInfo.return"] if n else [])
                + ["addCollection.return"]
            )
            require(
                events[start : start + len(segment)] == segment
                and r["prelink"]
                == {
                    "primary_calls": 1,
                    "dictionary_results": [1],
                    "factory_calls": 0,
                    "init_calls": n,
                    "matched_callers": n,
                    "init_results": [1] * n,
                },
                "collection dictionary or record failure",
            )
    return {
        "standalone_stop": stop["nearest_symbol"] + "+" + stop["offset"],
        "collection_sha256": layout["sha256"],
        "probe_sha256": record["sha256"],
        "collection_runs": len(runs),
        "empty_init_calls": [r["prelink"]["init_calls"] for r in empty],
        "codeless_init_results": [r["prelink"]["init_results"][0] for r in probes],
        "collection_fixups": layout["fixups"],
        "authenticated_fixups": layout["authenticated"],
        "passed_static_if": True,
        "prelink_reader_entered": True,
        "post_entries_per_run": [r["provider"]["post_test_entries"] for r in runs],
        "processor_init_calls": [r["processor_init_calls"] for r in runs],
        "collection_stop": runs[0]["stop"]["reason"],
        "external_extensions_loaded": False,
        "boot_complete_verified": False,
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("reports", type=Path)
    print(json.dumps(compare(p.parse_args().reports), indent=2))
