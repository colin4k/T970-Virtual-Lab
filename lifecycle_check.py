"""Validate repeated requests and state readback within each independent boot."""

import argparse
import json
from pathlib import Path

from duo_check import check_members, check_stop
from extension_check import check_runs
from inventory import require
from lab_fileset import PAD
from lifecycle import MODES

START_ERROR = 0xDC008017  # kOSKextReturnStartStopError
REGISTERED = 1
PENDING = 1 | 2 | 8  # present, loaded, C++ initialized
RUNNING = PENDING | 4
CLIENT, SOURCE = 1, 2
ORDER = (CLIENT, SOURCE, CLIENT, CLIENT, SOURCE)


def expected(ready_on):
    """A successful start suppresses subsequent starts. A failed start does not."""
    states = [[0, 0, REGISTERED, REGISTERED]]
    attempts = []
    results = []
    client = REGISTERED
    for step, target in enumerate(ORDER, 1):
        start = target == CLIENT and client != RUNNING
        if start:
            client = RUNNING if len(attempts) + 1 == ready_on else PENDING
            attempts.append(ready_on - len(attempts))
        results.append(START_ERROR if start and client == PENDING else 0)
        states.append([step, target, client, RUNNING])
    return states, attempts, results


def check_one(run, link, mode):
    idx = MODES.index(mode)
    check_members(
        run, mode, link["chained_sha256"], link["attempts"][idx], link["source_sha256"]
    )
    check_stop(run)
    states, counts, results = expected(idx + 1)
    p = run["probe"]
    n = len(counts)
    require(
        p["snapshots"] == states
        and p["countdown"] == counts
        and p["load_results"] == results
        and p["callback_results"] == [0] + [5 if x > 1 else 0 for x in counts],
        "request state or status mismatch",
    )
    require(
        p["source_entries"] == p["source_callers"] == p["source_arguments"] == 1
        and p["start_entries"]
        == p["correct_arguments"]
        == p["matched_callers"]
        == p["adjust_callers"]
        == n
        and p["clock_nonzero"] == [True]
        and p["stop_entries"] == p["source_stop_entries"] == 0
        and p["adjust_inputs"] == [970] * n
        and p["adjust_outputs"] == [993] * n,
        "unexpected callback evidence",
    )
    events = run["path"]
    require(
        events.count("loadKernelExternalComponents") == 1
        and events.count("snapshot") == len(states)
        and events.count("probe_result") == len(results),
        "wrong request count",
    )
    lo = events.index("loadKernelExternalComponents")
    hi = events.index("readBuiltinPersonalities")
    require(
        events.index("readPrelinkedExtensions")
        < lo
        < hi
        < events.index("ConfigureIOKit"),
        "snapshot outside explicit load window",
    )
    init = ["OSKext::start", "validateKextMapping", "initialize_cpp"]
    walk = (
        ["OSKext::load"]
        + ["resolveDependencies"] * 4
        + ["OSKext::load"] * 2
        + ["resolveDependencies", "OSKext::load"]
    )
    flow = ["snapshot"]
    for i, target in enumerate(ORDER):
        if i == 0:
            flow += (
                walk
                + ["summary_cleared"]
                + init
                + ["source_start", "clock_return", "callback_return"]
            )
            flow += ["summary_write_fault", "_sleh_synchronous"] * 5 + [
                "summary_cleared"
            ]
        else:
            flow.append("OSKext::load")
        if target == CLIENT and states[i][2] != RUNNING:
            branch = "countdown_fail" if results[i] else "countdown_ok"
            flow += init + [
                "probe_start",
                "adjust",
                "adjust_return",
                branch,
                "callback_return",
            ]
        flow += ["probe_result", "snapshot"]
    require(
        events[lo + 1 : hi] == flow
        and events.count("OSKext::start") == n + 1
        and events.count("summary_cleared") == 2
        and events.count("summary_write_fault") == 5
        and events.count("callback_return") == n + 1
        and not any(e.startswith("vector-") for e in events),
        "callback outside expected request or duplicate initialization",
    )


def compare(folder):
    def read(name):
        return json.loads((folder / (name + ".json")).read_text())

    link = read("link")
    require(
        link["member_offset"] == PAD
        and link["threaded_relink_identical"]
        and link["undefined_symbols"] == 0
        and len(set(link["attempts"])) == len(link["attempts"]) == 4,
        "unexpected lifecycle link",
    )
    runs = []
    observations = {}
    for mode in MODES:
        pair = [read(mode + "-" + tag) for tag in ("first", "repeat")]
        for r in pair:
            check_one(r, link, mode)
        check_runs(pair, pair[0]["layout"]["sha256"])
        a, b = pair
        require(
            a["layout"] == b["layout"] and a["probe"] == b["probe"],
            "inconsistent repeated trial",
        )
        p = a["probe"]
        observations[mode] = {
            "boots": len(pair),
            "source_starts": p["source_entries"],
            "client_starts": p["start_entries"],
            "counter_reads": p["countdown"],
            "load_results": [hex(x) for x in p["load_results"]],
            "client_state": [
                {
                    REGISTERED: "registered",
                    PENDING: "loaded-not-started",
                    RUNNING: "started",
                }[row[2]]
                for row in p["snapshots"]
            ],
            "source_state": [
                "registered" if row[3] == REGISTERED else "started"
                for row in p["snapshots"]
            ],
        }
        runs.extend(pair)
    require(len({r["observation_id"] for r in runs}) == len(runs), "reused observation")
    for key in (
        "loader_sha256",
        "efi_sha256",
        "args",
        "case",
        "adt_bytes",
        "qemu",
        "stop",
    ):
        require(all(r[key] == runs[0][key] for r in runs), "different " + key)
    base = runs[0]["layout"]
    for r in runs:
        other = r["layout"]
        allowed = {
            k: other["module"][k] for k in ("mode", "object_sha256", "payload_sha256")
        }
        require(
            other
            == {
                **base,
                "sha256": other["sha256"],
                "module": {**base["module"], **allowed},
            },
            "different provider or geometry",
        )
    require(
        len({r["layout"]["sha256"] for r in runs}) == 4
        and len({r["layout"]["module"]["payload_sha256"] for r in runs}) == 4,
        "identical variants",
    )
    probes = [r["probe"] for r in runs]
    client_results = [status for p in probes for status in p["callback_results"][1:]]
    return {
        "boots": len(runs),
        "totals": {
            "snapshots": sum(len(p["snapshots"]) for p in probes),
            "source_starts": sum(p["source_entries"] for p in probes),
            "client_requests": sum(
                sum(row[1] == CLIENT for row in p["snapshots"]) for p in probes
            ),
            "client_starts": len(client_results),
            "client_failures": client_results.count(5),
            "client_successes": client_results.count(0),
            "already_started_client_requests": sum(
                after[1] == CLIENT and before[2] == RUNNING
                for p in probes
                for before, after in zip(
                    p["snapshots"][:-1], p["snapshots"][1:], strict=True
                )
            ),
        },
        "requests": sum(len(r["probe"]["load_results"]) for r in runs),
        "order": ["StartProbe" if k == CLIENT else "TickSource" for k in ORDER],
        "states_include_initial": True,
        "per_boot": observations,
        "all_stop_at": runs[0]["stop"]["reason"],
        "boot_complete_verified": False,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    print(json.dumps(compare(parser.parse_args().folder), indent=2))
