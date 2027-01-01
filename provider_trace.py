"""Extra read-only checkpoints for the internal provider verification run."""

import itertools
import struct

from inventory import require
from native import VA

ENTRY = "_source_corecrypto14_bootstrap"
START = "_corecrypto_kext_start"
POST = "_fipspost_post"
REGISTER = "_register_crypto_functions"
PRNG = "_register_and_init_prng"
VM = "_vm_map_store_crypto_init"
SIZE = "_cc_kext_random_kmem_ctx_size"
INIT = "_cc_kext_random_kmem_init"
# Kernel C target in the pinned 14.0 project. Verify entry order separately
# from the aggregate status returned to the module.
POST_TESTS = tuple(
    "_fipspost_post_" + suffix
    for suffix in [
        "hmac",
        "integrity",
        "indicator",
        "aes_ecb",
        "aes_cbc",
        "rsa_sig",
        "ecdsa",
        "ecdh",
        "aes_ccm",
        "aes_cmac",
        "hkdf",
        "pbkdf",
        "drbg_hmac",
        "kdf_ctr",
        "kdf_ctr_cmac",
        "aes_gcm",
        "aes_xts",
        "tdes_ecb",
        "drbg_ctr",
    ]
)
POINTS = (
    *POST_TESTS,
    ENTRY,
    START,
    POST,
    PRNG,
    VM,
    SIZE,
    "_crypto_random_kmem_init",
    INIT,
    "_vm_commpage_init",
    "_mac_policy_initmach",
    "_img4_interface_register",
    "_amfi_interface_register",
    "_trust_cache_runtime_init",
    "_load_static_trust_cache",
    "_machine_lockdown",
    "_kernel_do_post",
    "_PE_lockdown_iokit",
)
RETURNS = ((START, POST), (START, REGISTER), (ENTRY, START))
REQUIRED = (*POINTS, "_kpis")


def call_return(image, caller, callee, limit):
    """Resolve a unique direct BL within the caller. Do not patch guest code."""
    begin, end = caller - VA, limit - VA
    require(
        0 <= begin < end <= len(image) and begin % 4 == end % 4 == callee % 4 == 0,
        "invalid function range",
    )
    hits = []
    for off in range(begin, end, 4):
        word = struct.unpack_from("<I", image, off)[0]
        if word >> 26 == 0b100101:
            delta = ((word & 0x3FFFFFF) ^ (1 << 25)) - (1 << 25)
            if VA + off + 4 * delta == callee:
                hits.append(VA + off + 4)
    require(len(hits) == 1 and hits[0] < limit, "missing or ambiguous direct call")
    return hits[0]


def extend(image, sy, watch):
    require(all(n in sy for n in REQUIRED), "missing provider checkpoints")

    def add(pc, label):
        require(pc not in watch, "checkpoint collision")
        watch[pc] = label

    for name in POINTS:
        add(sy[name], name)
    for caller, callee in RETURNS:
        start = sy[caller]
        limit = min(addr for addr in sy.values() if addr > start)
        add(call_return(image, start, sy[callee], limit), callee + ".return")


def callback_path(events):
    flow = [
        ENTRY,
        START,
        POST,
        *POST_TESTS,
        POST + ".return",
        REGISTER,
        REGISTER + ".return",
        PRNG,
        START + ".return",
        "_PE_init_iokit",
        "_InitIOKit",
        VM,
        "_crypto_random_kmem_ctx_size",
        SIZE,
        "_crypto_random_kmem_init",
        INIT,
    ]
    ordered = iter(events)
    return all(step in ordered for step in flow)


def context_counts(events):
    # The module initializes its own context before XNU starts per-CPU setup.
    vm = events[events.index(VM) :] if VM in events else []
    return {
        "kmem_init_entries": events.count(INIT),
        "vm_context_init_entries": sum(
            a == "_crypto_random_kmem_init" and b == INIT
            for a, b in itertools.pairwise(vm)
        ),
    }


def summarize(rows, sy):
    # Consume only the trace before the first observed stop. Never export
    # registers, provider buffers or random data.
    events = [name for name, _, _ in rows]

    def observed(name):
        return [regs for n, regs, _ in rows if n == name]

    def status(name):
        calls = observed(name)
        result = observed(name + ".return")
        require(len(result) <= len(calls) <= 1, "unexpected provider call count")
        if not result:
            return None
        require(
            events.index(name) < events.index(name + ".return"), "return before call"
        )
        return result[0]["X00"] & 0xFFFFFFFF

    post = status(POST)
    registered = status(REGISTER)
    start = status(START)
    mode = observed(POST)
    table = observed(REGISTER)
    default = bool(mode and mode[0]["X00"] & 0xFFFFFFFF == 0)
    expected = bool(table and table[0]["X00"] == sy["_kpis"])
    reached = callback_path(events)
    entries = [name for name in events if name in POST_TESTS]
    return {
        "post_test_entries": len(entries),
        "post_sequence_complete": tuple(entries) == POST_TESTS,
        "default_post_mode": default,
        "post_status": post,
        "registration_status": registered,
        "kpi_table_matched": expected,
        "module_status": start,
        "prng_init_entries": events.count(PRNG),
        **context_counts(events),
        "img4_register_entries": events.count("_img4_interface_register"),
        "amfi_register_entries": events.count("_amfi_interface_register"),
        "verified_through_first_vm_callback": bool(
            reached
            and tuple(entries) == POST_TESTS
            and default
            and expected
            and post == registered == start == 0
        ),
    }


def compare(folder):
    """Verify the control and two independent observations, without booting an image."""
    import json

    from tools.xnu.verify_provider import ARGS

    def load(name):
        return json.loads((folder / (name + ".json")).read_text())

    build = load("build")
    control = load("control")
    trials = [load("first"), load("repeat")]
    require(
        build["control_link_identical"]
        and build["baseline_sha256"] == control["kernel"]["sha256"]
        and build["kernel_sha256"] != build["baseline_sha256"],
        "invalid control link",
    )
    require(
        control["args"] == ARGS
        and control["case"] == "scaled"
        and control["stop"].get("nearest_symbol") == "_crypto_random_kmem_ctx_size"
        and control["stop"].get("far") == "0x150"
        and REGISTER not in control["path"],
        "unexpected control",
    )
    ids = [t.get("observation_id") for t in trials]
    require(all(ids) and ids[0] != ids[1], "need two separate runs")
    for run in trials:
        require(callback_path(run["path"]), "missing ordered callback path")
        require(
            all(
                run[k] == control[k]
                for k in (
                    "args",
                    "case",
                    "adt_bytes",
                    "qemu",
                    "efi_sha256",
                    "loader_sha256",
                )
            ),
            "different boot inputs",
        )
        require(
            run["kernel"]["sha256"] == build["kernel_sha256"]
            and run["kernel"]["undefined_symbols"] == 0,
            "wrong test kernel",
        )
        p = run["provider"]
        require(
            p["default_post_mode"]
            and p["post_sequence_complete"]
            and p["post_test_entries"] == len(POST_TESTS)
            and p["kpi_table_matched"]
            and p["prng_init_entries"] == 1
            and p["vm_context_init_entries"] > 0
            and all(
                p[key] == 0
                for key in ("post_status", "registration_status", "module_status")
            )
            and p["verified_through_first_vm_callback"],
            "incomplete registration evidence",
        )
        require(
            [n for n in run["path"] if n in POST_TESTS] == list(POST_TESTS)
            and all(p[k] == v for k, v in context_counts(run["path"]).items())
            and run["path"].count(REGISTER) == 1
            and run["path"].count(PRNG) == 1,
            "trace/summary mismatch",
        )
    require(
        trials[0]["provider"] == trials[1]["provider"], "inconsistent verification runs"
    )
    return {
        "runs": 2,
        "registration_verified": True,
        "same_stop": trials[0]["stop"] == trials[1]["stop"],
        "both_entered_matching": all(t["matching_entry"] for t in trials),
        "both_entered_bsd": all(t["bsd_entry"] for t in trials),
    }


if __name__ == "__main__":
    import argparse
    import json
    from pathlib import Path

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    print(json.dumps(compare(parser.parse_args().folder), indent=2))
