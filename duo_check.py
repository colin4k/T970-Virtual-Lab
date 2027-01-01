"""Check an explicit consumer request, a version mismatch and a failed provider."""

import argparse
import hashlib
import json
from pathlib import Path

import lab_module as lab
from extension_check import check_runs
from inventory import require
from lab_fileset import NAME, PAD
from module_check import DEPENDENCIES

LOAD_ERROR = 0xDC008015  # kOSKextReturnDependencyLoadError in OSKextLib.h
RESULTS = {"paired": 0, "incompatible": DEPENDENCIES, "reject": LOAD_ERROR}


def check_members(run, mode, kernel_hash, client_hash, source_hash):
    layout, kernel, events = run["layout"], run["kernel"], run["path"]
    mod = layout["module"]
    source = mod["source"]
    require(
        layout["sha256"] == kernel["sha256"]
        and kernel["member_sha256"] == kernel_hash
        and kernel["link_format"] == "fileset"
        and kernel["undefined_symbols"] == 0
        and layout["entries"] == [NAME, lab.BUNDLE, lab.SOURCE]
        and layout["code_identical"]
        and layout["fixups_equal"]
        and 4 <= layout["authenticated"] < layout["fixups"]
        and layout["lab_executables"] == 2
        and layout["external_extensions"] == 0
        and mod["mode"] == mode
        and mod["object_sha256"] == client_hash
        and source["object_sha256"] == source_hash
        and mod["imported"] == lab.ADJUST
        and source["imported"] == lab.CLOCK
        and source["callbacks"] == mod["callbacks"] == 2
        and mod["cross_call_verified"]
        and mod["branch_verified"]
        and mod["mappings_verified"]
        and len(mod["payload_sha256"]) == hashlib.sha256().digest_size * 2,
        "invalid module layout",
    )
    pre = run["prelink"]
    require(
        pre["primary_calls"] == 1
        and pre["dictionary_results"] == [1]
        and pre["matched_callers"] == pre["init_calls"] == 3
        and pre["init_results"] == [1] * 3
        and events.count("initWithInfo") == events.count("initWithInfo.return") == 3,
        "registration failed",
    )


def check_stop(run):
    events = run["path"]
    post = run["provider"]
    require(
        post["post_status"] == 0
        and post["post_test_entries"] == 19
        and post["post_sequence_complete"]
        and post["default_post_mode"]
        and post["img4_register_entries"] == post["amfi_register_entries"] == 0
        and events[-1] == "_trust_cache_runtime_init"
        and run["stop"]["kind"] == "panic"
        and run["stop"]["reason"] == "image4-unavailable"
        and not any(
            run[k] for k in ("matching_entry", "bsd_entry", "boot_complete_verified")
        ),
        "unexpected stop",
    )


def check_one(run, link, mode):
    events = run["path"]
    good = mode == "paired"
    started = mode != "incompatible"
    variant = "reject" if mode == "reject" else "source"
    check_members(
        run,
        mode,
        link["chained_sha256"],
        link["probe_sha256"],
        link["sources"][variant],
    )
    check_stop(run)
    require(
        events.count("loadKernelExternalComponents")
        == events.count("probe_result")
        == 1,
        "missing or duplicate request",
    )
    i, j = events.index("loadKernelExternalComponents"), events.index("probe_result")
    require(
        events.index("readPrelinkedExtensions") < i < j < events.index("ConfigureIOKit")
        and events[i + 1 : i + 3] == ["OSKext::load", "resolveDependencies"],
        "misplaced request",
    )
    # Recursive dependency walks can revisit the kernel resource. Check the
    # actual start and return sequence separately from resolver call counts.
    init = ["summary_cleared", "OSKext::start", "validateKextMapping", "initialize_cpp"]
    expected = []
    if started:
        expected = init + ["source_start", "clock_return", "callback_return"]
    if good:
        expected += (
            ["summary_write_fault", "_sleh_synchronous"] * 5
            + init
            + ["probe_start", "adjust", "adjust_return", "callback_return"]
        )
    tracked = set(
        init
        + [
            "source_start",
            "clock_return",
            "callback_return",
            "summary_write_fault",
            "_sleh_synchronous",
            "probe_start",
            "adjust",
            "adjust_return",
            "probe_stop",
            "source_stop",
        ]
    )
    request = events[i + 1 : j]
    require(
        [e for e in events if e in tracked] == ["initialize_cpp", *expected]
        and [e for e in request if e not in ("OSKext::load", "resolveDependencies")]
        == expected,
        "wrong callback order or summary trace",
    )
    p = run["probe"]
    require(
        p["source_entries"]
        == p["source_callers"]
        == p["source_arguments"]
        == int(started)
        and p["start_entries"]
        == p["matched_callers"]
        == p["correct_arguments"]
        == p["adjust_callers"]
        == int(good)
        and p["stop_entries"] == p["source_stop_entries"] == 0
        and p["clock_nonzero"] == [True] * int(started)
        and p["adjust_inputs"] == [970] * int(good)
        and p["adjust_outputs"] == [993] * int(good)
        and p["callback_results"] == ([0, 0] if good else [5] if started else [])
        and p["load_results"] == [RESULTS[mode]],
        "unexpected callback or load status",
    )


def compare(folder):
    def read(name):
        return json.loads((folder / (name + ".json")).read_text())

    link = read("link")
    require(
        link["threaded_relink_identical"]
        and link["undefined_symbols"] == 0
        and link["member_offset"] == PAD
        and len(set(link["sources"].values())) == 2,
        "invalid build",
    )
    runs = []
    results = {}
    for mode in lab.DUO:
        pair = [read(mode + "-" + tag) for tag in ("first", "repeat")]
        for r in pair:
            check_one(r, link, mode)
        check_runs(pair, pair[0]["layout"]["sha256"])
        require(pair[0]["layout"] == pair[1]["layout"], "different repeat layout")
        runs.extend(pair)
        results[mode] = [
            {
                "load": hex(r["probe"]["load_results"][0]),
                "starts": [
                    e for e in r["path"] if e in ("source_start", "probe_start")
                ],
                "returns": r["probe"]["callback_results"],
                "calls": [
                    list(t)
                    for t in zip(
                        r["probe"]["adjust_inputs"],
                        r["probe"]["adjust_outputs"],
                        strict=True,
                    )
                ],
                "handled_summary_faults": r["path"].count("summary_write_fault"),
            }
            for r in pair
        ]
    require(len({r["observation_id"] for r in runs}) == 6, "reused observation")
    for k in (
        "case",
        "args",
        "loader_sha256",
        "efi_sha256",
        "qemu",
        "adt_bytes",
        "stop",
    ):
        require(all(r[k] == runs[0][k] for r in runs), "different " + k)
    a, b, c = [r["layout"] for r in runs[::2]]
    require(
        len({x["sha256"] for x in (a, b, c)}) == 3
        and b
        == {
            **a,
            "sha256": b["sha256"],
            "module": {**a["module"], "mode": "incompatible"},
        }
        and c["module"]["payload_sha256"] != a["module"]["payload_sha256"]
        and c
        == {
            **a,
            "sha256": c["sha256"],
            "module": {
                **a["module"],
                "mode": "reject",
                "source": {
                    **a["module"]["source"],
                    "object_sha256": link["sources"]["reject"],
                },
                "payload_sha256": c["module"]["payload_sha256"],
            },
        },
        "uncontrolled payload change",
    )
    return {
        "members": a["entries"],
        "fixups": a["fixups"],
        "authenticated": a["authenticated"],
        "explicit_request": lab.BUNDLE,
        "import": lab.ADJUST,
        "observations": results,
        "all_stop_at": runs[0]["stop"]["reason"],
        "boot_complete_verified": False,
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder", type=Path)
    print(json.dumps(compare(p.parse_args().folder), indent=2))
