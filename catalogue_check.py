"""Compare query results, catalogue submissions and actual start state in QEMU."""

import argparse
import json
from pathlib import Path

import catalogue_trace as cat
import lifecycle_check as life
from extension_check import check_runs
from inventory import require
from lab_fileset import PAD

TRIALS = (2, 4)


def expected_samples(idx, profile):
    states, _, _ = life.expected(idx)
    clients = [s[2] for s in states] + [states[-1][2]] * 2
    out = []
    for i, client in enumerate(clients):
        present = profile != "empty" and (
            i == 7 or (profile == "eager" and client == life.RUNNING)
        )
        out.append(
            {
                "step": i,
                "count": int(present),
                "identity": 3 if present else 0,
                "generation": 1 + int(present),
                "eager": int(profile != "bulk"),
                "client": client,
            }
        )
    return out


def check_one(run, link, idx, profile):
    require(run["layout"]["module"]["catalogue"] == profile, "wrong catalogue profile")
    # Reuse all request/state checks on the projection without IO catalogue checkpoints.
    events = run["path"]
    life.check_one(
        {**run, "path": [e for e in events if e not in cat.POINTS]},
        link,
        f"attempt{idx}",
    )
    observed = run["catalogue"]
    require(
        observed["samples"] == expected_samples(idx, profile),
        "catalogue snapshots differ",
    )
    check_events(events, observed, idx, profile)


def check_events(events, observed, idx, profile):
    # The lifecycle checker already validates the kernel walk, start order,
    # arguments, return values and every request. Pin IO events to that walk.
    query = ["catalogue_query", "catalogue_sample"]
    publish = ["catalogue_publish"] if profile != "bulk" else []
    add = ["catalogue_add"]
    notice = ["catalogue_notify"]
    submit = profile == "eager" and idx == 2
    load = ["OSKext::load"]
    callback = ["callback_return"]
    done = ["probe_result", "snapshot"] + query
    expected = ["loadKernelExternalComponents", "snapshot"] + query
    # The first consumer attempt requests kernel resources and its provider,
    # then returns failure without publishing the consumer's personality.
    expected += (
        load
        + load
        + publish
        + load
        + load
        + publish
        + callback
        + publish
        + callback
        + done
    )
    expected += load + publish + done
    for attempt in (2, 3):
        expected += load
        if attempt == 2 or idx == 4:
            expected += callback
        if idx == 2:
            expected += publish
            if submit:
                expected += add
                if attempt == 2:
                    expected += notice
        expected += done
    expected += load + publish + done
    expected += ["readBuiltinPersonalities"] + query + ["catalogue_bulk"] + add
    if profile != "empty" and not submit:
        expected += notice
    expected += query + ["ConfigureIOKit"]
    tracked = set(expected) | set(cat.POINTS)
    start = events.index("loadKernelExternalComponents")
    require(
        [e for e in events[start:] if e in tracked] == expected
        and not set(events[:start]).intersection(cat.POINTS),
        "unexpected IOCatalogue event order",
    )
    require(
        observed["bulk_matching"] == [1]
        and observed["add_matching"] == [1] * expected.count("catalogue_add"),
        "matching option changed",
    )


def compare(folder):
    def read(name):
        return json.loads((folder / (name + ".json")).read_text())

    link = read("link")
    require(
        link["member_offset"] == PAD
        and link["threaded_relink_identical"]
        and link["undefined_symbols"] == 0
        and link["catalogue"] is True
        and len(set(link["attempts"])) == len(link["attempts"]) == 4,
        "invalid catalogue link",
    )
    runs = []
    summary = {}
    for idx in TRIALS:
        control = None
        for profile in cat.PROFILES:
            key = f"{profile}-{idx}"
            pair = [read(key + "-" + tag) for tag in ("first", "repeat")]
            for r in pair:
                check_one(r, link, idx, profile)
            a, b = pair
            check_runs(pair, a["layout"]["sha256"])
            require(
                all(a[k] == b[k] for k in ("layout", "probe", "catalogue")),
                "repeat mismatch",
            )
            layout = a["layout"]
            if control is None:
                control = a
            base = control["layout"]
            require(
                layout
                == {
                    **base,
                    "sha256": layout["sha256"],
                    "module": {**base["module"], "catalogue": profile},
                }
                and a["probe"] == control["probe"],
                "different executable payload or startup outcome",
            )
            samples = a["catalogue"]["samples"]
            summary[key] = {
                "first_visible_step": next(
                    (s["step"] for s in samples if s["count"]), None
                ),
                "visible_without_start": any(
                    s["count"] == 1 and s["client"] != life.RUNNING for s in samples
                ),
                "boots": len(pair),
                "counts": [s["count"] for s in samples],
                "generations": [s["generation"] for s in samples],
                "client_started_at_end": samples[-1]["client"] == life.RUNNING,
                "add_calls_per_boot": a["path"].count("catalogue_add"),
                "notifications_per_boot": a["path"].count("catalogue_notify"),
            }
            runs.extend(pair)
    require(len({r["observation_id"] for r in runs}) == len(runs), "reused boot")
    require(
        len({r["layout"]["sha256"] for r in runs}) == len(summary), "identical variants"
    )
    for key in (
        "case",
        "args",
        "loader_sha256",
        "efi_sha256",
        "qemu",
        "adt_bytes",
        "stop",
    ):
        require(all(r[key] == runs[0][key] for r in runs), "different " + key)
    return {
        "boots": len(runs),
        "boots_visible_without_start": sum(
            x["boots"] for x in summary.values() if x["visible_without_start"]
        ),
        "total_queries": sum(len(r["catalogue"]["samples"]) for r in runs),
        "total_load_requests": sum(len(r["probe"]["load_results"]) for r in runs),
        "stages": [
            "initial",
            "client_1",
            "provider_1",
            "client_2",
            "client_3",
            "provider_2",
            "before_bulk",
            "after_bulk",
        ],
        "per_scenario": summary,
        "all_stop_at": runs[0]["stop"]["reason"],
        "hardware_match_verified": False,
        "boot_complete_verified": False,
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder", type=Path)
    print(json.dumps(compare(p.parse_args().folder), indent=2))
