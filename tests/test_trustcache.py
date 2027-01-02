import contextlib
import copy
import inspect
import io
import json
import os
import re
import struct
import subprocess
import tempfile
import unittest
import urllib.parse
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import image4_boot
import image4_collection
import linked_boot as boot
import trustcache_boot as tc
import trustcache_layout as tl
from inventory import HERE

try:
    import test_boot_evidence as evidence_fixture
except ImportError:  # pragma: no cover - tests directory not on sys.path
    from tests import test_boot_evidence as evidence_fixture

BASE_SHA = "95790b12c75b636c093bbf3dd78de8401f680500"
INPUT_SHA = tl.ARCHIVED["cache_sha256"]
AMFI_SHA = "ab" * 32
SOURCE_SHA = "cd" * 32
VALUE = 0x1111111111111111
LOCK_SIZE = 16
EXTENSIONS = [
    "com.apple.kec.corecrypto",
    "com.apple.kext.CoreTrust",
    "com.apple.iokit.IOCryptoAcceleratorFamily",
    "com.apple.security.AppleImage4",
    "com.apple.iokit.CoreAnalyticsFamily",
    "com.apple.driver.AppleMobileFileIntegrity",
]
BUNDLES = [
    "com.apple.kpi.bsd",
    "com.apple.kpi.iokit",
    "com.apple.kpi.libkern",
    "com.apple.kpi.mach",
    "com.apple.kpi.unsupported",
    *EXTENSIONS,
]


def ldr_opcode(w, imm12, rt=0, rn=1):
    bits = {1: 0, 2: 1, 4: 2, 8: 3}[w]
    return (bits << 30) | (0x39 << 24) | (1 << 22) | (imm12 << 10) | (rn << 5) | rt


def abi_default(object_size=8, lock_size=LOCK_SIZE):
    return {
        "has_types": True,
        "headers": [{"root": "work", "path": "TrustCache/Types.h"}],
        "branch": "storage-declared",
        "compile_record_sha256": "compile-record",
        "types": {
            "TrustCacheMutableRuntime_t": {
                "sizeof": 8,
                "alignof": 8,
                "offsetof": {"loadableTCHead": 0},
            },
            "TrustCacheRuntime_t": {
                "sizeof": 40,
                "alignof": 8,
                "offsetof": {
                    "image4RT": 0,
                    "allowSecondStaticTC": 8,
                    "allowEngineeringTC": 9,
                    "allowLegacyTC": 10,
                    "staticTCHead": 16,
                    "engineeringTCHead": 24,
                    "mutableRT": 32,
                },
            },
            "TrustCache_t": {
                "sizeof": 40,
                "alignof": 8,
                "offsetof": {
                    "next": 0,
                    "prev": 8,
                    "type": 16,
                    "moduleSize": 24,
                    "module": 32,
                },
            },
        },
        "objects": {
            tl.STORAGE_SYMBOL: {
                "name": tl.STORAGE_SYMBOL,
                "size": object_size,
                "binding": "external",
                "section": "__DATA,__bss",
                "alignment": 8,
                "address": 0x1000,
            },
            tl.LOCK_SYMBOL: {
                "name": tl.LOCK_SYMBOL,
                "size": lock_size,
                "binding": "external",
                "section": "__DATA,__data",
                "alignment": 8,
                "address": 0x1008,
            },
        },
    }


def environment_default(group):
    return {
        "template": "v0.28-scaled-early-model",
        "qemu": {"version": "QEMU emulator version 10.0.13", "sha256": "0" * 64},
        "machine": "virt,virtualization=off,secure=off,gic-version=3",
        "cpu": "cortex-a710,cntfrq=19200000",
        "tcg": True,
        "efi_sha256": "e" * 64,
        "loader_sha256": "1" * 64,
        "args": "t970lab=970 -noprogress ml-timeout-global-scale=100",
        "cache_sha256": INPUT_SHA,
        "adt_canonical_sha256": "d" * 64,
        "observation_switch": "observe" if group in ("shift", "reserve") else "normal",
    }


def default_files(group):
    if group in ("shift", "reserve"):
        collection = b"collection-" + b"B" * 40
    else:
        collection = b"collection-" + b"A" * 40
    return {
        "member": ("member.macho", f"member-{group}".encode()),
        "collection": ("collection.macho", collection),
        "oskext_object": ("oskext_object.o", b"oskext-object-b0"),
        "kern_trustcache_object": (
            "kern_trustcache_object.o",
            f"kernel-{group}".encode(),
        ),
    }


def default_manifest(group, files):
    candidate = group != "baseline"
    patched = group in ("shift", "reserve")
    member_bytes = files["member"][1]
    collection_bytes = files["collection"][1]
    oskext_bytes = files["oskext_object"][1]
    kern_bytes = files["kern_trustcache_object"][1]
    if patched:
        symbols = {
            tl.STORAGE_SYMBOL: 0x1000,
            "_trust_cache_mut_rt": 0x1030,
            tl.LOCK_SYMBOL: 0x1040,
            "_other_data": 0x1058,
            tl.SEARCH_SYMBOL: 0x2000,
        }
    else:
        symbols = {
            tl.STORAGE_SYMBOL: 0x1000,
            "_trust_cache_mut_rt": 0x1030,
            tl.LOCK_SYMBOL: 0x1008,
            "_other_data": 0x1020,
            tl.SEARCH_SYMBOL: 0x2000,
        }
    segments = [
        {
            "name": "__TEXT_EXEC",
            "va_rel": 0x1000,
            "size": 0x100,
            "sha256": "c" * 64,
        }
    ]
    base_link = {
        "args": ["ld", "-o", "out"],
        "order": ["__TEXT", "__DATA"],
        "filelist": ["a.o", "bsd/DEVELOPMENT/kern_trustcache.o", "b.o"],
        "replaced": [],
    }
    link = (
        base_link
        if not candidate
        else {
            "args": base_link["args"],
            "order": base_link["order"],
            "filelist": ["a.o", "<private>/kern_trustcache.o", "b.o"],
            "replaced": [
                {
                    "base_entry": "bsd/DEVELOPMENT/kern_trustcache.o",
                    "replacement_entry": "<private>/kern_trustcache.o",
                    "role": "kern_trustcache_object",
                }
            ],
        }
    )
    layout_map = {
        "object_start_rel": 0x1000,
        "object_size": 64 if patched else 8,
        "lock_symbol": tl.LOCK_SYMBOL,
        "lock_offset_rel": 0x1040 if patched else 0x1008,
        "next_symbol": tl.LOCK_SYMBOL,
        "zero_regions": [],
        "zero_verified": True,
    }
    if group == "shift":
        layout_map["zero_regions"] = [{"start_rel": 0, "end_rel": 56, "all_zero": True}]
    elif group == "reserve":
        layout_map["zero_regions"] = [{"start_rel": 8, "end_rel": 64, "all_zero": True}]
        layout_map["max_access_end"] = 16
    patches = []
    if patched:
        patch_name = f"trustcache-{group}.patch"
        patches = [
            {
                "name": patch_name,
                "source_sha256": SOURCE_SHA,
                "patch_sha256": tl.file_sha256(HERE / "tools/xnu" / patch_name),
                "lines_before": 1350,
                "lines_after": 1350,
                "symbol": tl.STORAGE_SYMBOL,
                "binding": "external",
                "section": "__DATA,__bss",
                "size": 64,
                "alignment": 8,
                "payload_offset": 56 if group == "shift" else 0,
                "zero_range": [0, 56] if group == "shift" else [8, 64],
                "text_size": 0x40,
                "object_sha256": tl.sha256_hex(kern_bytes),
            }
        ]
    differences = []
    if patched:
        differences = [
            {"offset": 11, "length": 40, "reason": "mutableRT pointer value"}
        ]
    return {
        "schema_version": tl.SCHEMA,
        "kind": "trustcache_bundle",
        "group": group,
        "parent_sha256": None if not candidate else "PARENT",
        "base_sha": BASE_SHA,
        "target": {
            "xnu": tl.ARCHIVED["xnu_version"],
            "build": tl.ARCHIVED["build"],
            "arch": "arm64e",
            "config": "DEVELOPMENT_ARM64_BCM2837",
        },
        "tools": {"clang": "compile-record", "python": "3.13"},
        "inputs": {"input_sha256": INPUT_SHA},
        "amfi_range": {
            "source": "25F71 VMA2 original",
            "source_digest": INPUT_SHA,
            "assembled_sha256": AMFI_SHA,
            "bytes": 16,
        },
        "collection": {
            "bytes": len(collection_bytes),
            "sha256": tl.sha256_hex(collection_bytes),
            "bundles": BUNDLES,
            "extensions": EXTENSIONS,
            "early_amfi": True,
        },
        "members": {
            "member_sha256": tl.sha256_hex(member_bytes),
            "member_bytes": len(member_bytes),
        },
        "symbols": symbols,
        "symbol_table": [
            {
                "name": tl.STORAGE_SYMBOL,
                "offset_rel": 0x1000,
                "size": 64 if patched else 8,
            },
            {"name": tl.LOCK_SYMBOL, "offset_rel": symbols[tl.LOCK_SYMBOL], "size": 16},
            {
                "name": "_cpu_state_lock",
                "offset_rel": 0x1100,
                "size": 16,
            },
            {
                "name": tl.SEARCH_SYMBOL,
                "offset_rel": 0x2000,
                "size": 0x80,
            },
            {
                "name": "_other_data",
                "offset_rel": symbols["_other_data"],
                "size": 8,
            },
        ],
        "symbol_alignments": {tl.LOCK_SYMBOL: 8},
        "checkpoints": {
            "image4.return": 0x3000,
            "amfi.return": 0x3004,
            "__interface__": 0x3010,
            "__amfi_interface__": 0x3014,
        },
        "segments": segments,
        "loaded_segments": segments,
        "first_diff": None,
        "link": link,
        "oskext": {
            "sha256": tl.sha256_hex(oskext_bytes),
            "reused_from_b0": candidate,
            "compile_count": 0 if candidate else 1,
            "compile_record_sha256": "oskext-record",
            "source_sha256": "oskext-source",
            "arguments_sha256": "oskext-args",
            "record_sha256": "oskext-log",
        },
        "kern_trustcache": {
            "filelist_entry": "bsd/DEVELOPMENT/kern_trustcache.o",
            "source_sha256": SOURCE_SHA,
            "object_sha256": tl.sha256_hex(kern_bytes),
            "object_symbol": {
                "name": tl.STORAGE_SYMBOL,
                "binding": "external",
                "section": "__DATA,__bss",
                "size": 64 if patched else 8,
                "alignment": 8,
            },
            "reused_objects": True,
            "text_size": 0x40,
            "compile_record": {"record_sha256": "compile-record"},
        },
        "abi": abi_default(64 if patched else 8),
        "layout": layout_map,
        "patches": patches,
        "collection_differences": differences,
        "consistency": {
            "code_identical": True,
            "integrity_fields_identical": True,
            "fixups_roundtrip": True,
        },
        "archive_comparison": {
            "member_equal": False,
            "collection_equal": False,
            "difference_scope": "different from archived v0.27 digests",
        },
        "environment": environment_default(group),
        "tree_digest_before": "tree-digest",
        "tree_digest_after": "tree-digest",
    }


def make_bundle(root, group, mutate=None):
    path = Path(root) / f"bundle-{group}"
    path.mkdir(parents=True, exist_ok=True)
    files = default_files(group)
    manifest = default_manifest(group, files)
    if mutate is not None:
        mutate(manifest, files)
    entries = []
    for role, (name, data) in sorted(files.items()):
        (path / name).write_bytes(data)
        entries.append(
            {
                "role": role,
                "relative_name": name,
                "size": len(data),
                "sha256": tl.sha256_hex(data),
            }
        )
    manifest["files"] = entries
    manifest.pop("manifest_sha256", None)
    manifest["manifest_sha256"] = tl.manifest_sha256(manifest)
    (path / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
    )
    return path, manifest


def rewrite_manifest(path, mutate):
    manifest_path = Path(path) / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    mutate(manifest)
    manifest["manifest_sha256"] = tl.manifest_sha256(manifest)
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
    return manifest


def base_observation(manifest):
    value = VALUE
    e3 = {
        "pc_rel": 0x2100,
        "opcode": ldr_opcode(8, 1),
        "base": 0x1000,
        "index": 0,
        "displacement": 8,
        "A": 0x1008,
        "w": 8,
        "value": value,
        "seq": 5,
    }
    return {
        "read_only": True,
        "instrumentation": "gdbstub-breakpoint-watchpoint",
        "guest_writes": [],
        "window_complete": True,
        "window": {"start": "reset", "end": "panic"},
        "time_limit_seconds": 900,
        "elapsed_seconds": 1.0,
        "E2": {
            "storage_symbol": tl.STORAGE_SYMBOL,
            "S": 0x1000,
            "mutableRT": 0x1000,
            "sizeof": 8,
            "abi_ref": "bundle.abi",
        },
        "E3": e3,
        "E4": {
            "lock_symbol": tl.LOCK_SYMBOL,
            "L": 0x1008,
            "lock_size": LOCK_SIZE,
            "init_seq": 2,
            "init_slice": value.to_bytes(8, "little").hex(),
            "read_seq": 5,
            "read_slice": value.to_bytes(8, "little").hex(),
        },
        "E5": {
            "flow": [
                {
                    "seq": 5,
                    "pc_rel": 0x2100,
                    "src": "X0",
                    "dst": "X0",
                    "transform": "copy",
                    "before": value,
                    "after": value,
                },
                {
                    "seq": 6,
                    "pc_rel": 0x2104,
                    "src": "X0",
                    "dst": "X19",
                    "transform": "restore",
                    "before": value,
                    "after": value,
                },
            ],
            "fault_pc_rel": 0x2020,
            "fault_base": value,
            "FAR": value + 9,
            "ESR": "0x96000005",
            "fault_operand": {
                "base_reg": "X19",
                "index": None,
                "displacement": 9,
                "width": 4,
                "load": True,
            },
        },
        "coverage": {
            "start_seq": 1,
            "end_seq": 6,
            "branch_paths": [
                {
                    "path": ["_load_static_trust_cache", tl.SEARCH_SYMBOL],
                    "complete": True,
                }
            ],
            "accesses": [
                {"seq": 5, "pc_rel": 0x2100, "A": 0x1008, "w": 8},
            ],
            "gaps": [],
            "truncated": False,
        },
    }


def base_events(observed):
    events = [
        {
            "seq": index,
            "symbol": symbol,
            "offset": offset,
            "kind": kind,
            "caller_ok": True,
            "arg_ok": True,
            "return_value": return_value,
        }
        for index, (symbol, offset, kind, return_value) in enumerate(
            [
                ("com.apple.security.AppleImage4", None, "entry", None),
                ("_img4_interface_register", None, "entry", None),
                ("image4.return", 0x120, "return", 0),
                ("com.apple.driver.AppleMobileFileIntegrity", None, "entry", None),
                ("amfi.return", 0x140, "return", 0),
                ("_trust_cache_runtime_init", 0x150, "entry", None),
                ("_load_static_trust_cache", 0x160, "entry", None),
            ]
        )
    ]
    if observed:
        events.append(
            {
                "seq": len(events),
                "symbol": "observer.watch",
                "offset": None,
                "kind": "observation",
                "caller_ok": True,
                "arg_ok": True,
                "return_value": None,
                "observer_only": True,
            }
        )
    return events


def base_trace_manifest(manifest, mode, run_id, index):
    environment = manifest["environment"]
    return {
        "run_id": run_id,
        "group": manifest["group"],
        "bundle_sha256": manifest["manifest_sha256"],
        "collection_sha256": manifest["collection"]["sha256"],
        "member_sha256": manifest["members"]["member_sha256"],
        "amfi_sha256": manifest["amfi_range"]["assembled_sha256"],
        "input_sha256": manifest["inputs"]["input_sha256"],
        "qemu": environment["qemu"],
        "efi_sha256": environment["efi_sha256"],
        "loader_sha256": environment["loader_sha256"],
        "args": environment["args"],
        "cache_sha256": environment["cache_sha256"],
        "adt_canonical_sha256": environment["adt_canonical_sha256"],
        "trace_sha256": tl.sha256_hex(f"trace-{mode}-{index}".encode()),
        "observation_switch": "observe" if mode == "observed" else "normal",
        "window_complete": True,
    }


def make_run(manifest, mode, index):
    observed = mode == "observed"
    run_id = f"{manifest['group']}-{mode}-{index}"
    run = {
        "run_id": run_id,
        "process_launch_id": f"proc-{mode}-{index}-{manifest['manifest_sha256'][:8]}",
        "fresh_process": True,
        "fresh_nvram": True,
        "trace_ref": f"trace-ref-{mode}-{index}",
        "trace_manifest": base_trace_manifest(manifest, mode, run_id, index),
        "events": base_events(observed),
        "callbacks": [{"bundle": bundle, "return_value": 0} for bundle in EXTENSIONS],
        "last_success": {"symbol": "_load_static_trust_cache", "seq": 6},
        "first_stop": {
            "symbol": tl.SEARCH_SYMBOL,
            "offset": 0x20,
            "class": "fault",
            "esr": "0x96000005",
        },
        "next_stop": None,
        "stop_class": "same-fault",
        "query_reached": True,
        "passed_old_site": False,
        "old_fault": True,
        "static_entered": True,
        "static_returned": False,
        "modules": [],
        "cache": {
            "source": "placeholder",
            "length": 24,
            "module_count": 1,
            "sha256": "ef" * 32,
        },
    }
    if observed:
        run["observation"] = base_observation(manifest)
    return run


def make_record(manifest, mode, runs=None):
    if mode == "observed":
        runs = (
            runs
            if runs is not None
            else [
                make_run(manifest, mode, 1),
                make_run(manifest, mode, 2),
            ]
        )
    else:
        runs = (
            runs
            if runs is not None
            else [
                make_run(manifest, mode, 1),
                make_run(manifest, mode, 2),
            ]
        )
    return {
        "schema_version": tl.SCHEMA,
        "kind": "trustcache_runs",
        "mode": mode,
        "group": manifest["group"],
        "base_sha": BASE_SHA,
        "stage": "boot",
        "status": "ok",
        "exit_code": 0,
        "reason": None,
        "environment": tl.environment_record(),
        "inputs": {},
        "unverified": [],
        "bundle_sha256": manifest["manifest_sha256"],
        "runs": runs,
    }


def write_pair(directory, manifest, normal, observed, fix_ref=True):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    normal_bytes = (json.dumps(normal, ensure_ascii=False, indent=2) + "\n").encode()
    (directory / "baseline.json").write_bytes(normal_bytes)
    if fix_ref:
        observed = copy.deepcopy(observed)
        observed["normal_ref"] = {
            "file": "baseline.json",
            "sha256": tl.sha256_hex(normal_bytes),
            "bundle_sha256": manifest["manifest_sha256"],
            "run_ids": [run["run_id"] for run in normal["runs"]],
        }
    observed_bytes = (
        json.dumps(observed, ensure_ascii=False, indent=2) + "\n"
    ).encode()
    (directory / "baseline-observed.json").write_bytes(observed_bytes)
    return directory / "baseline-observed.json", observed


def audit_pair(
    root,
    manifest,
    bundle_path,
    mutate_obs=None,
    mutate_normal=None,
    fix_ref=True,
    evidence_dir=None,
):
    normal = make_record(manifest, "normal")
    observed = make_record(manifest, "observed")
    if mutate_normal is not None:
        mutate_normal(normal)
    if mutate_obs is not None:
        mutate_obs(observed)
    directory = Path(evidence_dir or (Path(root) / "evidence"))
    evidence_path, _ = write_pair(
        directory, manifest, normal, observed, fix_ref=fix_ref
    )
    return tl.audit(bundle_path, evidence_path)


def in_bounds_observation(manifest, width=4, imm12=1):
    """Access starting at S and ending at or inside S + sizeof."""
    obs = base_observation(manifest)
    disp = imm12 << ({1: 0, 2: 1, 4: 2, 8: 3}[width])
    obs["E3"] = {
        "pc_rel": 0x2100,
        "opcode": ldr_opcode(width, imm12),
        "base": 0x1000,
        "index": 0,
        "displacement": disp,
        "A": 0x1000 + disp,
        "w": width,
        "value": 0x11111111 if width == 4 else 0x11,
        "seq": 5,
    }
    obs["E4"] = {
        "lock_symbol": tl.LOCK_SYMBOL,
        "L": 0x1008,
        "lock_size": LOCK_SIZE,
        "init_seq": 2,
        "init_slice": "00" * width,
        "read_seq": 5,
        "read_slice": obs["E3"]["value"].to_bytes(width, "little").hex(),
    }
    obs["E5"] = {
        "flow": [
            {
                "seq": 5,
                "pc_rel": 0x2100,
                "src": "X0",
                "dst": "X0",
                "transform": "copy",
                "before": obs["E3"]["value"],
                "after": obs["E3"]["value"],
            }
        ],
        "fault_pc_rel": 0x2020,
        "fault_base": obs["E3"]["value"],
        "FAR": obs["E3"]["value"] + 9,
        "ESR": "0x96000005",
        "fault_operand": {
            "base_reg": "X19",
            "index": None,
            "displacement": 9,
            "width": 4,
            "load": True,
        },
    }
    obs["coverage"] = {
        "start_seq": 1,
        "end_seq": 6,
        "branch_paths": [{"path": ["_load_static_trust_cache"], "complete": True}],
        "accesses": [
            {
                "seq": 5,
                "pc_rel": 0x2100,
                "A": obs["E3"]["A"],
                "w": width,
            }
        ],
        "gaps": [],
        "truncated": False,
    }
    return obs


def make_check_tree(root):
    root = Path(root)
    work = root / "work"
    obj_dir = work / "ios-obj-kernel/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT"
    files = {
        "running/clock.adt": b"adt-template",
        "running/esp/EFI/UniXNU/Payloads/DarwinBoot.efi": b"loader-bytes",
        "running/esp/EFI/UniXNU/unixnu.toml": b"args = t970lab=970\n",
        "local/llvm/bin/clang": (
            b"\x7fELF\x02\x01\x01" + b"\0" * 11 + struct.pack("<H", 0x3E) + b"\0" * 2
        ),
        "local/CommandLineTools/usr/bin/ld": b"ld64",
        "xnu-kernel/bsd/kern/kern_trustcache.c": b"source\n",
        "xnu-kernel/EXTERNAL_HEADERS/TrustCache/Types.h": b"types\n",
        "xnu-kernel/EXTERNAL_HEADERS/TrustCache/API.h": b"api\n",
        "ios-obj-kernel/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/kern_trustcache.o": b"obj",
        "ios-obj-kernel/DEVELOPMENT_ARM64_BCM2837/libkern/DEVELOPMENT/OSKext.cpo": b"kext",
        "ios-obj-kernel/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837.unstripped": b"member",
    }
    for name, data in files.items():
        path = work / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    record = obj_dir / "kern_trustcache.o.json"
    record.write_text(
        json.dumps(
            {
                "directory": str(obj_dir),
                "file": str(work / "xnu-kernel/bsd/kern/kern_trustcache.c"),
                "arguments": ["clang", "-c", "-target", "arm64e"],
                "xnu": "12377.121.6",
            }
        )
    )
    (
        work
        / "ios-obj-kernel/DEVELOPMENT_ARM64_BCM2837/libkern/DEVELOPMENT/OSKext.cpo.json"
    ).write_text("{}")
    loader_sha = tl.sha256_hex(files["running/esp/EFI/UniXNU/Payloads/DarwinBoot.efi"])
    (work / "running/manifest.json").write_text(
        json.dumps({"EFI/UniXNU/Payloads/DarwinBoot.efi": loader_sha})
    )
    (work / "running/build-info.json").write_text(
        json.dumps(
            {
                "trees": {"clock": tl.sha256_hex(files["running/clock.adt"])},
                "xnu": "12377.121.6",
            }
        )
    )
    prelink = root / "prelink"
    prelink.mkdir()
    (prelink / "kc_image.py").write_text("kc\n")
    (prelink / "fileset_names.py").write_text("names\n")
    cache = root / "cache.bin"
    cache.write_bytes(b"25f71-cache-fixture")
    efi = root / "efi.fd"
    efi.write_bytes(b"efi-fixture")
    return {
        "work": work,
        "prelink": prelink,
        "cache": cache,
        "efi": efi,
        "archived": {
            "cache_sha256": tl.sha256_hex(b"25f71-cache-fixture"),
            "efi_sha256": tl.sha256_hex(b"efi-fixture"),
            "loader_sha256": loader_sha,
        },
        "qemu": {
            "present": True,
            "version": "QEMU emulator version 10.0.13 (Debian 1:10.0.13+ds-0+deb13u1)",
            "sha256": "0" * 64,
            "gdbstub": True,
            "tcg": True,
        },
    }


def check_patches(tree):
    stack = contextlib.ExitStack()
    stack.enter_context(mock.patch.dict(tl.ARCHIVED, tree["archived"]))
    stack.enter_context(
        mock.patch.object(
            tl,
            "_gnu_tools",
            return_value={
                "nproc": True,
                "sha256sum": True,
                "sed": True,
                "chmod": True,
            },
        )
    )
    stack.enter_context(
        mock.patch.object(tl, "_first_line", return_value=(0, "GNU fixture version"))
    )
    stack.enter_context(mock.patch.object(tl, "_qemu_info", return_value=tree["qemu"]))
    stack.enter_context(
        mock.patch.object(
            tl.shutil, "which", side_effect=lambda name: "/usr/bin/" + name
        )
    )
    stack.enter_context(
        mock.patch.object(
            tl.shutil,
            "disk_usage",
            return_value=SimpleNamespace(total=10**15, used=10**12, free=10**15),
        )
    )
    stack.enter_context(
        mock.patch.object(
            tl,
            "_read_pinned",
            return_value=({"kc_image.py": "a", "fileset_names.py": "b"}, None),
        )
    )
    return stack


class TrustcacheCheck(unittest.TestCase):
    def _platform_check(self, profile, system, machine, tree=None):
        with (
            mock.patch("platform.system", return_value=system),
            mock.patch("platform.machine", return_value=machine),
        ):
            if tree is None:
                record = tl.check(profile, None, None, None)
            else:
                with check_patches(tree):
                    record = tl.check(
                        profile,
                        tree["work"],
                        tree["prelink"],
                        tree["cache"],
                        tree["efi"],
                    )
        return record

    def test_build_profile_platform_matrix(self):
        darwin = self._platform_check("build", "Darwin", "arm64")
        self.assertEqual(darwin["status"], "not-run")
        self.assertEqual(darwin["exit_code"], tl.EXIT_NOT_RUN)
        items = {i["name"]: i for i in darwin["items"]}
        self.assertEqual(items["linux-host"]["status"], "missing")
        self.assertEqual(items["linux-elf-toolchain"]["status"], "missing")
        self.assertIn(
            "native Linux ELF toolchain unavailable on macOS",
            items["linux-elf-toolchain"]["reason"],
        )
        self.assertIn("without downgrade", items["linux-elf-toolchain"]["reason"])
        text = json.dumps(darwin, ensure_ascii=False)
        self.assertNotIn("translation", text)
        self.assertNotIn("Debian 13 arm64", text)
        for entry in darwin["items"]:
            self.assertIn(
                entry["status"], ("present", "missing", "mismatch", "unapproved")
            )
            self.assertEqual(
                set(entry),
                {"name", "required", "expected", "actual", "status", "reason"},
            )
        self.assertNotIn("/" + "Users/", text)
        self.assertNotIn(str(HERE), text)
        linux_arm = self._platform_check("build", "Linux", "aarch64")
        items = {i["name"]: i for i in linux_arm["items"]}
        self.assertEqual(items["linux-host"]["status"], "mismatch")
        self.assertEqual(items["linux-elf-toolchain"]["status"], "mismatch")
        self.assertIn("Linux x86_64", items["linux-host"]["expected"])
        self.assertEqual(linux_arm["exit_code"], 3)

    def test_ready_tree_on_linux_x86_64_and_macos_refusal(self):
        with tempfile.TemporaryDirectory() as td:
            tree = make_check_tree(Path(td))
            build = self._platform_check("build", "Linux", "x86_64", tree)
            self.assertEqual(build["status"], "ready", build["reason"])
            self.assertEqual(build["exit_code"], 0)
            boot = self._platform_check("boot", "Linux", "x86_64", tree)
            self.assertEqual(boot["status"], "ready", boot["reason"])
            self.assertEqual(boot["exit_code"], 0)
            darwin_build = self._platform_check("build", "Darwin", "arm64", tree)
            self.assertEqual(darwin_build["exit_code"], 3)
            items = {i["name"]: i for i in darwin_build["items"]}
            self.assertEqual(items["linux-elf-toolchain"]["status"], "missing")
            darwin_boot = self._platform_check("boot", "Darwin", "arm64", tree)
            self.assertEqual(darwin_boot["exit_code"], 3)
            self.assertIn("qemu", {i["name"] for i in darwin_boot["items"]})
            linux_arm = self._platform_check("build", "Linux", "aarch64", tree)
            self.assertEqual(linux_arm["status"], "not-run")
            self.assertEqual(
                {i["name"]: i for i in linux_arm["items"]}["linux-host"]["status"],
                "mismatch",
            )
            out = Path(td) / "check.json"
            with (
                mock.patch("platform.system", return_value="Linux"),
                mock.patch("platform.machine", return_value="x86_64"),
                check_patches(tree),
            ):
                code = tl.main(
                    [
                        "check",
                        "--profile",
                        "boot",
                        "--work",
                        str(tree["work"]),
                        "--prelink",
                        str(tree["prelink"]),
                        "--cache",
                        str(tree["cache"]),
                        "--json",
                        str(out),
                    ]
                )
            self.assertIn(code, (0, 3))
            saved = json.loads(out.read_text())
            self.assertEqual(saved["profile"], "boot")
            self.assertNotIn("runs", saved)

    def test_boot_missing_inputs_and_no_observation_record(self):
        with tempfile.TemporaryDirectory() as td:
            work = Path(td) / "missing-work"
            record = tl.check("boot", work, Path(td) / "prelink", Path(td) / "cache")
            self.assertEqual(record["status"], "not-run")
            self.assertEqual(record["exit_code"], 3)
            self.assertEqual(record["profile"], "boot")
            items = {i["name"]: i for i in record["items"]}
            self.assertEqual(items["work-tree"]["status"], "missing")
            self.assertEqual(items["cache-input"]["status"], "missing")
            self.assertEqual(items["prelink-reader"]["status"], "missing")
            self.assertIn("disk", record)
            self.assertIn("cache_source", record)
            self.assertEqual(record["cache_source"]["source"], "unknown")
            self.assertIsNone(record["cache_source"]["length"])
            self.assertIsNone(record["disk"]["required_increment_bytes"])
            self.assertTrue(record["disk"]["gaps"])
            out = Path(td) / "check.json"
            code = tl.main(
                [
                    "check",
                    "--profile",
                    "boot",
                    "--work",
                    str(work),
                    "--json",
                    str(out),
                ]
            )
            self.assertEqual(code, 3)
            saved = json.loads(out.read_text())
            self.assertEqual(saved["exit_code"], 3)
            self.assertEqual(saved["status"], "not-run")

    def test_qemu_info_reads_full_output(self):
        def fake_run(cmd, **_kwargs):
            if "--version" in cmd:
                return SimpleNamespace(
                    returncode=0,
                    stdout=(
                        "QEMU emulator version 10.0.13 "
                        "(Debian 1:10.0.13+ds-0+deb13u1)\n"
                    ),
                    stderr="",
                )
            if "-accel" in cmd:
                return SimpleNamespace(
                    returncode=0,
                    stdout="Accelerators supported in QEMU binary:\ntcg\nkvm\n",
                    stderr="",
                )
            return SimpleNamespace(
                returncode=0,
                stdout=(
                    "usage: qemu-system-aarch64 [options]\n"
                    "-gdb dev         wait for gdb connection on 'dev'\n"
                ),
                stderr="",
            )

        with (
            mock.patch.object(
                tl.shutil, "which", return_value="/usr/bin/qemu-system-aarch64"
            ),
            mock.patch.object(tl.subprocess, "run", side_effect=fake_run),
            mock.patch.object(tl, "file_sha256", return_value="0" * 64),
        ):
            info = tl._qemu_info()
        self.assertTrue(info["present"])
        self.assertEqual(
            info["version"],
            "QEMU emulator version 10.0.13 (Debian 1:10.0.13+ds-0+deb13u1)",
        )
        self.assertTrue(info["tcg"])
        self.assertTrue(info["gdbstub"])

    def test_qemu_info_requires_tcg_and_gdbstub_in_output(self):
        def fake_run(cmd, **_kwargs):
            if "--version" in cmd:
                return SimpleNamespace(
                    returncode=0,
                    stdout="QEMU emulator version 10.0.13\n",
                    stderr="",
                )
            if "-accel" in cmd:
                return SimpleNamespace(
                    returncode=0,
                    stdout="Accelerators supported in QEMU binary:\nkvm\n",
                    stderr="",
                )
            return SimpleNamespace(
                returncode=0, stdout="usage: qemu-system-aarch64 [options]\n", stderr=""
            )

        with (
            mock.patch.object(
                tl.shutil, "which", return_value="/usr/bin/qemu-system-aarch64"
            ),
            mock.patch.object(tl.subprocess, "run", side_effect=fake_run),
            mock.patch.object(tl, "file_sha256", return_value="0" * 64),
        ):
            info = tl._qemu_info()
        self.assertFalse(info["tcg"])
        self.assertFalse(info["gdbstub"])

    def test_xnu_version_from_archived_build_profiles(self):
        with tempfile.TemporaryDirectory() as td:
            work = Path(td) / "work"
            rec = (
                work / "ios-obj-kernel/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/"
                "kern_trustcache.o.json"
            )
            rec.parent.mkdir(parents=True)
            rec.write_text(
                json.dumps({"arguments": ["clang", "--target=arm64e-apple-ios27.0"]})
            )
            old = work / "core/profiles/os/ipados-17.7.11-21H461/profile.toml"
            old.parent.mkdir(parents=True)
            old.write_text('"xnu_version" = "10063.141.1"\n"version" = "17.7.11"\n')
            good = work / "core/profiles/os/macos-27.3-26C5035r/profile.toml"
            good.parent.mkdir(parents=True)
            good.write_text('"xnu_version" = "12377.121.6"\n"ios_version" = "27.0"\n')
            self.assertEqual(tl._detect_xnu_version(work), "12377.121.6")
            other = work / "core/profiles/os/ipados-27.0.1-24A446/profile.toml"
            other.parent.mkdir(parents=True)
            other.write_text('"xnu_version" = "12377.999.1"\n"ios_version" = "27.0"\n')
            self.assertIsNone(tl._detect_xnu_version(work))
            self.assertIsNone(tl._profile_xnu_version(work))

    def test_read_json_accepts_single_trailing_comma(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            good = root / "record.json"
            good.write_text('{"a": 1},\n')
            self.assertEqual(tl.read_json(good, "fixture"), {"a": 1})
            doubled = root / "doubled.json"
            doubled.write_text('{"a": 1},,')
            with self.assertRaises(tl.InputInvalid):
                tl.read_json(doubled, "fixture")
            broken = root / "broken.json"
            broken.write_text('{"a": ')
            with self.assertRaises(tl.InputInvalid):
                tl.read_json(broken, "fixture")
            with self.assertRaises(tl.InputInvalid):
                tl.read_json(root / "missing.json", "fixture")

    def test_object_symbol_measures_size_from_dwarf(self):
        class FakeOut:
            def __init__(self, rc, text):
                self.returncode = rc
                self.stdout = text
                self.stderr = ""

        dwarf = (
            "0x00000010: DW_TAG_variable\n"
            '              DW_AT_name\t("trust_cache_rt_lock")\n'
            '              DW_AT_type\t(0x00000020 "lck_rw_t")\n'
            "0x00000020: DW_TAG_typedef\n"
            '              DW_AT_type\t(0x00000030 "lck_rw_old_t")\n'
            '              DW_AT_name\t("lck_rw_t")\n'
            "0x00000030: DW_TAG_structure_type\n"
            "              DW_AT_byte_size\t(0x10)\n"
        )

        def fake_run(cmd, **_kwargs):
            if cmd[0] == "llvm-nm" and "-m" in cmd:
                return FakeOut(
                    0,
                    "0000000000011c38 (__DATA,__common) external "
                    "_trust_cache_rt_lock\n",
                )
            if cmd[0] == "llvm-nm":
                return FakeOut(
                    0, "0000000000011c38 0000000000000000 S _trust_cache_rt_lock\n"
                )
            if cmd[0] == "llvm-dwarfdump":
                return FakeOut(0, dwarf)
            raise AssertionError(cmd)

        tl._DWARF_CACHE.clear()
        with mock.patch.object(tl.subprocess, "run", side_effect=fake_run):
            info = tl.object_symbol("obj.o", "_trust_cache_rt_lock")
        self.assertEqual(info["size"], 0x10)
        self.assertEqual(info["binding"], "external")
        self.assertEqual(info["section"], "__DATA,__common")
        self.assertEqual(info["address"], 0x11C38)
        tl._DWARF_CACHE.clear()

    def test_fault_details_accepts_qemu_spsr_line(self):
        trace = (
            "Taking exception 4 [Data Abort] on CPU 0\n"
            "...from EL1 to EL1\n"
            "...with ESR 0x25/0x96000005\n"
            "...with FAR 0x33000009\n"
            "...with SPSR 0x200003c4\n"
            "...with ELR 0xfffffff00846b5fc\n"
            "...to EL1 PC 0xfffffff009307000 PSTATE 0x4013c5\n"
        )
        rows = [("a", {}, 0), ("b", {}, len(trace))]
        fault = image4_boot.fault_details(trace, rows)
        self.assertEqual(fault["esr"], 0x96000005)
        self.assertEqual(fault["far"], 0x33000009)
        self.assertEqual(fault["elr"], 0xFFFFFFF00846B5FC)

    def test_status_mapping_and_disk_measurement(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "work"
            (work / "running").mkdir(parents=True)
            for name, data in (
                ("running/manifest.json", b"{}"),
                ("running/build-info.json", b"{}"),
                ("running/clock.adt", b"adt"),
                (
                    (
                        "ios-obj-kernel/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/"
                        "kern_trustcache.o"
                    ),
                    b"k" * 10,
                ),
                (
                    (
                        "ios-obj-kernel/DEVELOPMENT_ARM64_BCM2837/"
                        "libkern/DEVELOPMENT/OSKext.cpo"
                    ),
                    b"o" * 20,
                ),
                (
                    (
                        "ios-obj-kernel/DEVELOPMENT_ARM64_BCM2837/"
                        "mach.development.bcm2837.unstripped"
                    ),
                    b"m" * 30,
                ),
            ):
                path = work / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            disk = tl.disk_report(work)
            measured = sum(p.stat().st_size for p in work.rglob("*") if p.is_file())
            self.assertEqual(disk["tree_bytes"], measured)
            self.assertFalse(disk["gaps"])
            expected_bundle = tl.COLLECTION_SAMPLE_BYTES + 30 + 10 + 20
            self.assertEqual(disk["bundle_estimates"]["baseline"], expected_bundle)
            expected_required = (
                measured * disk["added_full_copies"]
                + expected_bundle * 4
                + disk["trace_budget_bytes"]
                + expected_bundle
            )
            self.assertEqual(disk["required_increment_bytes"], expected_required)
            cache = root / "cache.bin"
            cache.write_bytes(b"wrong")
            prelink = root / "prelink"
            prelink.mkdir()
            (prelink / "kc_image.py").write_text("bad")
            (prelink / "fileset_names.py").write_text("bad")
            record = tl.check("boot", work, prelink, cache)
            items = {i["name"]: i for i in record["items"]}
            self.assertEqual(items["work-running"]["status"], "present")
            self.assertEqual(items["cache-input"]["status"], "mismatch")
            self.assertEqual(items["prelink-reader"]["status"], "mismatch")
            self.assertEqual(record["status"], "not-run")
            (work / "running" / "manifest.json").unlink()
            record = tl.check("boot", work, None, None)
            items = {i["name"]: i for i in record["items"]}
            self.assertEqual(items["work-running"]["status"], "mismatch")

    def test_cache_source_classification(self):
        self.assertEqual(tl.cache_source(None)["source"], "unknown")
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            side = work / "running/esp/EFI/UniXNU/Payloads/kernel.macho.trustcache"
            side.parent.mkdir(parents=True)
            header = b"\x01\x00\x00\x00" + b"u" * 16 + (1).to_bytes(4, "little")
            side.write_bytes(header + b"\0" * 22)
            info = tl.cache_source(work)
            self.assertEqual(info["source"], "placeholder")
            self.assertEqual(info["length"], len(header) + 22)
            self.assertEqual(info["module_count"], 1)
            side.write_bytes(header + b"\x01" * 22)
            info = tl.cache_source(work)
            self.assertEqual(info["source"], "unknown")
            self.assertIn("provenance", info["reason"])
            side.write_bytes(b"\x09\x00\x00\x00" + b"u" * 16)
            self.assertEqual(tl.cache_source(work)["source"], "unknown")


class TrustcacheAudit(unittest.TestCase):
    def test_supported_positive(self):
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(td, "baseline")
            record = audit_pair(td, manifest, bundle)
            self.assertEqual(record["exit_code"], 0)
            self.assertEqual(record["status"], "supported")
            self.assertEqual(record["origin_verdict"], "supported")
            for key in ("E1", "E2", "E3", "E4", "E5", "E6"):
                self.assertEqual(record[key]["status"], "pass", key)
            self.assertEqual(record["E3"]["actual"], ["out-of-bounds", "out-of-bounds"])
            self.assertIsInstance(record["max_end"], int)
            self.assertEqual(record["max_end"], 16)
            self.assertEqual(record["abi"]["branch"], "storage-declared")
            self.assertEqual(record["coverage"]["complete"], True)
            self.assertTrue(
                set(record["inputs"])
                >= {
                    "bundle_manifest_sha256",
                    "observed_sha256",
                    "normal_sha256",
                    "abi_source",
                }
            )

    def test_criteria_field_contract(self):
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(td, "baseline")
            record = audit_pair(td, manifest, bundle)
        required = {
            "id",
            "status",
            "reason",
            "run_refs",
            "evidence_refs",
            "expected",
            "actual",
        }
        observed_ids = {
            run["run_id"] for run in make_record(manifest, "observed")["runs"]
        }
        normal_ids = {run["run_id"] for run in make_record(manifest, "normal")["runs"]}
        for ident in ("E1", "E2", "E3", "E4", "E5", "E6"):
            item = record[ident]
            self.assertEqual(set(item), required, ident)
            self.assertEqual(item["id"], ident)
            self.assertEqual(item["status"], "pass", ident)
            self.assertIsNone(item["reason"], ident)
            self.assertIsInstance(item["run_refs"], list, ident)
            self.assertTrue(item["run_refs"], ident)
            self.assertTrue(observed_ids <= set(item["run_refs"]), ident)
            self.assertIsInstance(item["evidence_refs"], list, ident)
            self.assertTrue(item["evidence_refs"], ident)
            self.assertNotIn(ident, item["evidence_refs"], ident)
            self.assertTrue(item["expected"], ident)
            self.assertTrue(item["actual"], ident)
        self.assertTrue(normal_ids <= set(record["E6"]["run_refs"]))

    def test_missing_evidence_criteria_are_unknown(self):
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(td, "baseline")
            record = audit_pair(td, manifest, bundle, fix_ref=False)
            self.assertEqual(record["E6"]["status"], "unknown")
            self.assertEqual(record["E6"]["run_refs"], [])
            self.assertIsNone(record["E6"]["actual"])
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(td, "baseline")

            def drop_core(observed):
                for run in observed["runs"]:
                    run["observation"].pop("E4")

            record = audit_pair(td, manifest, bundle, mutate_obs=drop_core)
            self.assertEqual(record["origin_verdict"], "inconclusive")
            self.assertEqual(record["exit_code"], 4)
            self.assertEqual(record["E4"]["status"], "unknown")
            self.assertTrue(record["E4"]["reason"])
            self.assertTrue(record["E4"]["run_refs"])

    def test_refuted_positive_and_boundaries(self):
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(td, "baseline")

            def derived(observed):
                for run in observed["runs"]:
                    e3 = run["observation"]["E3"]
                    e3.update(
                        opcode=0xF8BFC000,
                        base=0x1008,
                        index=0,
                        displacement=0,
                        A=0x1008,
                    )

            record = audit_pair(td, manifest, bundle, mutate_obs=derived)
            self.assertEqual(record["exit_code"], 0, record)
            self.assertEqual(record["origin_verdict"], "supported")
            self.assertEqual(record["E3"]["status"], "pass")
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(td, "baseline")

            def drifted(observed):
                for run in observed["runs"]:
                    run["observation"]["E3"].update(base=0x1003)

            record = audit_pair(td, manifest, bundle, mutate_obs=drifted)
            self.assertEqual(record["exit_code"], 4)
            self.assertNotEqual(record["origin_verdict"], "supported")
            self.assertEqual(record["E3"]["status"], "fail")

        self._refuted_case()

    def _refuted_case(self):
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(td, "baseline")

            def mutate(observed):
                for run in observed["runs"]:
                    run["observation"] = in_bounds_observation(manifest)

            record = audit_pair(td, manifest, bundle, mutate_obs=mutate)
            self.assertEqual(record["exit_code"], 0)
            self.assertEqual(record["origin_verdict"], "refuted")
            self.assertEqual(record["E1"]["status"], "pass")
            self.assertEqual(record["E2"]["status"], "pass")
            self.assertEqual(record["E6"]["status"], "pass")
            self.assertEqual(record["E3"]["status"], "fail")
            self.assertEqual(record["max_end"], 8)
            # Boundary access ending exactly at S + sizeof is still in bounds.
            with tempfile.TemporaryDirectory() as td2:
                boundary = in_bounds_observation(manifest, width=4, imm12=1)
                boundary["E3"]["displacement"] = 4
                boundary["E3"]["A"] = 0x1004
                boundary["coverage"]["accesses"][0]["A"] = 0x1004
                boundary["E5"]["flow"][0]["before"] = boundary["E3"]["value"]
                boundary["E5"]["flow"][0]["after"] = boundary["E3"]["value"]

                def mutate2(observed):
                    for run in observed["runs"]:
                        run["observation"] = copy.deepcopy(boundary)

                record2 = audit_pair(td2, manifest, bundle, mutate_obs=mutate2)
                self.assertEqual(record2["origin_verdict"], "refuted")
                # One byte past the declared object is out of bounds and not a refutation.
                past = copy.deepcopy(boundary)
                past["E3"] = {
                    **past["E3"],
                    "opcode": ldr_opcode(1, 8),
                    "displacement": 8,
                    "A": 0x1008,
                    "w": 1,
                    "value": 0x11,
                }
                past["E4"]["read_slice"] = "11"
                past["E4"]["init_slice"] = "11"
                past["E5"]["flow"][0]["before"] = 0x11
                past["E5"]["flow"][0]["after"] = 0x11
                past["E5"]["fault_base"] = 0x11
                past["E5"]["FAR"] = 0x11 + 9
                past["coverage"]["accesses"][0]["w"] = 1
                past["coverage"]["accesses"][0]["A"] = 0x1008
                with tempfile.TemporaryDirectory() as td3:

                    def mutate3(observed):
                        for run in observed["runs"]:
                            run["observation"] = copy.deepcopy(past)

                    record3 = audit_pair(td3, manifest, bundle, mutate_obs=mutate3)
                    self.assertNotEqual(record3["origin_verdict"], "refuted")
                    self.assertEqual(record3["E3"]["status"], "pass")

    def test_digest_tamper_exit_3_without_verdict(self):
        keys = (
            "collection_sha256",
            "member_sha256",
            "amfi_sha256",
            "input_sha256",
            "bundle_sha256",
        )
        for key in keys:
            with tempfile.TemporaryDirectory() as td:
                bundle, manifest = make_bundle(td, "baseline")

                def mutate(observed, key=key):
                    observed["runs"][0]["trace_manifest"][key] = "ff" * 32

                record = audit_pair(td, manifest, bundle, mutate_obs=mutate)
                self.assertEqual(record["exit_code"], 3, key)
                self.assertEqual(record["status"], "not-run")
                self.assertIsNone(record["origin_verdict"])
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(td, "baseline")

            def bad_manifest(fields, files):
                files["collection"] = (
                    "collection.macho",
                    b"collection-" + b"Z" * 40,
                )

            bundle2, manifest2 = make_bundle(
                Path(td) / "other", "baseline", mutate=bad_manifest
            )
            normal = make_record(manifest, "normal")
            observed = make_record(manifest, "observed")
            evidence, _ = write_pair(Path(td) / "ev", manifest, normal, observed)
            record = tl.audit(bundle2, evidence)
            self.assertEqual(record["exit_code"], 3)
            self.assertIsNone(record["origin_verdict"])
            self.assertEqual(manifest2["group"], "baseline")

    def test_manifest_tamper_and_path_traversal(self):
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(td, "baseline")
            path = bundle / "manifest.json"
            data = json.loads(path.read_text())
            data["collection"]["sha256"] = "00" * 32
            path.write_text(json.dumps(data))
            normal = make_record(manifest, "normal")
            observed = make_record(manifest, "observed")
            evidence, _ = write_pair(Path(td) / "ev", manifest, normal, observed)
            record = tl.audit(bundle, evidence)
            self.assertEqual(record["exit_code"], 3)
            bundle3, _ = make_bundle(Path(td) / "bad", "baseline")

            def add_escape(m):
                m["files"].append(
                    {
                        "role": "escape",
                        "relative_name": "../escape.bin",
                        "size": 0,
                        "sha256": "00" * 32,
                    }
                )

            manifest3 = rewrite_manifest(bundle3, add_escape)
            evidence2, _ = write_pair(Path(td) / "ev2", manifest3, normal, observed)
            self.assertEqual(tl.audit(bundle3, evidence2)["exit_code"], 3)

    def test_normal_ref_rules(self):
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(td, "baseline")
            # Missing normal_ref -> E6 unknown, exit 4, not supported or refuted.
            record = audit_pair(td, manifest, bundle, fix_ref=False)
            self.assertEqual(record["exit_code"], 4)
            self.assertEqual(record["origin_verdict"], "inconclusive")
            self.assertEqual(record["E6"]["status"], "unknown")
            self.assertIn("normal", record["E6"]["reason"])
        for name in (
            "../baseline.json",
            "other.json",
            "/" + "tmp/baseline.json",
        ):
            with tempfile.TemporaryDirectory() as td:
                bundle, manifest = make_bundle(td, "baseline")
                digest = manifest["manifest_sha256"]

                def mutate(observed, name=name, digest=digest):
                    observed["normal_ref"] = {
                        "file": name,
                        "sha256": "00" * 32,
                        "bundle_sha256": digest,
                        "run_ids": [],
                    }

                record = audit_pair(
                    td, manifest, bundle, mutate_obs=mutate, fix_ref=False
                )
                self.assertEqual(record["exit_code"], 3, name)
                self.assertIsNone(record["origin_verdict"])
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(td, "baseline")
            normal = make_record(manifest, "normal")
            observed = make_record(manifest, "observed")
            evidence, _ = write_pair(Path(td) / "ev", manifest, normal, observed)
            baseline = evidence.parent / "baseline.json"
            baseline.write_bytes(baseline.read_bytes() + b"\n")
            record = tl.audit(bundle, evidence)
            self.assertEqual(record["exit_code"], 3)
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(td, "baseline")
            normal = make_record(manifest, "normal")
            observed = make_record(manifest, "observed")
            evidence, obs = write_pair(Path(td) / "ev", manifest, normal, observed)
            obs["normal_ref"]["run_ids"] = ["wrong"]
            evidence.write_text(json.dumps(obs))
            self.assertEqual(tl.audit(bundle, evidence)["exit_code"], 3)
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(td, "baseline")
            normal = make_record(manifest, "normal")
            observed = make_record(manifest, "observed")
            evidence, _ = write_pair(Path(td) / "ev", manifest, normal, observed)
            (evidence.parent / "baseline.json").unlink()
            self.assertEqual(tl.audit(bundle, evidence)["exit_code"], 3)

    def test_independence_and_repeat_defects(self):
        def duplicate_run(record):
            duplicate = record["runs"][0]["run_id"]
            record["runs"][1]["run_id"] = duplicate
            record["runs"][1]["trace_manifest"]["run_id"] = duplicate

        def duplicate_launch(record):
            record["runs"][1]["process_launch_id"] = record["runs"][0][
                "process_launch_id"
            ]

        def duplicate_trace(record):
            record["runs"][1]["trace_ref"] = record["runs"][0]["trace_ref"]

        def not_fresh(record):
            record["runs"][1]["fresh_process"] = False

        def not_fresh_nvram(record):
            record["runs"][1]["fresh_nvram"] = False

        for defect in (
            duplicate_run,
            duplicate_launch,
            duplicate_trace,
            not_fresh,
            not_fresh_nvram,
        ):
            with tempfile.TemporaryDirectory() as td:
                bundle, manifest = make_bundle(td, "baseline")
                name = defect.__name__

                def mutate_normal(record, defect=defect):
                    defect(record)

                record = audit_pair(td, manifest, bundle, mutate_normal=mutate_normal)
                self.assertEqual(record["exit_code"], 4, name)
                self.assertEqual(record["status"], "inconclusive", name)
                self.assertEqual(record["E6"]["status"], "fail", name)
                self.assertIn("repeat-invalid", record["reasons"], name)

    def test_cross_mode_order_and_missing_returns(self):
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(td, "baseline")

            def reorder(observed):
                run = observed["runs"][0]
                run["events"][1], run["events"][2] = (
                    run["events"][2],
                    run["events"][1],
                )

            record = audit_pair(td, manifest, bundle, mutate_obs=reorder)
            self.assertEqual(record["exit_code"], 4)
            self.assertEqual(record["origin_verdict"], "inconclusive")
            self.assertIn("repeat-invalid", record["reasons"])
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(td, "baseline")

            def drop_return(observed):
                for run in observed["runs"]:
                    run["callbacks"][0]["return_value"] = 1

            record = audit_pair(td, manifest, bundle, mutate_obs=drop_return)
            self.assertEqual(record["exit_code"], 4)
            self.assertNotEqual(record["origin_verdict"], "supported")
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(td, "baseline")

            def drop_event(observed):
                for run in observed["runs"]:
                    run["events"] = [
                        e for e in run["events"] if e["symbol"] != "amfi.return"
                    ]
                    for index, event in enumerate(run["events"]):
                        event["seq"] = index

            record = audit_pair(td, manifest, bundle, mutate_obs=drop_event)
            self.assertEqual(record["exit_code"], 4)
            self.assertEqual(record["E6"]["status"], "fail")
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(td, "baseline")

            def changed_event(observed):
                for run in observed["runs"]:
                    run["events"][2]["return_value"] = 7

            record = audit_pair(td, manifest, bundle, mutate_obs=changed_event)
            self.assertEqual(record["exit_code"], 4)
            self.assertIn("observer-drift", record["reasons"])
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(td, "baseline")

            def fault_missing(observed):
                for run in observed["runs"]:
                    run["stop_class"] = "other-fault"
                    run["first_stop"]["symbol"] = "_panic"

            record = audit_pair(td, manifest, bundle, mutate_obs=fault_missing)
            self.assertEqual(record["exit_code"], 4)
            self.assertIn("fault-not-reproduced", record["reasons"])
            self.assertNotEqual(record["origin_verdict"], "refuted")

    def test_observer_interference_and_cross_run_splice(self):
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(td, "baseline")

            def interference(observed):
                for run in observed["runs"]:
                    run["observation"]["read_only"] = False
                    run["observation"]["guest_writes"] = ["register"]

            record = audit_pair(td, manifest, bundle, mutate_obs=interference)
            self.assertEqual(record["exit_code"], 4)
            self.assertIn("observer-drift", record["reasons"])
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(td, "baseline")

            def splice(observed):
                observed["runs"][1]["observation"]["E3"]["pc_rel"] += 4

            record = audit_pair(td, manifest, bundle, mutate_obs=splice)
            self.assertEqual(record["exit_code"], 4)
            self.assertEqual(record["origin_verdict"], "inconclusive")
            self.assertIn("repeat-invalid", record["reasons"])

    def test_pointer_and_size_defects(self):
        cases = (
            ("pointer-mismatch", lambda obs: obs["E2"].update(mutableRT=0x2000)),
            ("pointer-mismatch", lambda obs: obs["E2"].update(S=0x2000)),
            ("pointer-mismatch", lambda obs: obs["E2"].update(storage_symbol="x")),
            ("size-unknown", lambda obs: obs["E2"].update(sizeof=0)),
            ("size-unknown", lambda obs: obs["E2"].update(sizeof=16)),
        )
        for reason, mutate in cases:
            with tempfile.TemporaryDirectory() as td:
                bundle, manifest = make_bundle(td, "baseline")

                def mutate_obs(observed, mutate=mutate):
                    for run in observed["runs"]:
                        mutate(run["observation"])

                record = audit_pair(td, manifest, bundle, mutate_obs=mutate_obs)
                self.assertEqual(record["exit_code"], 4, reason)
                self.assertIn(reason, record["reasons"])
                self.assertNotEqual(record["origin_verdict"], "supported")
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(
                td, "baseline", mutate=lambda m, files: m["abi"].update(types={})
            )
            record = audit_pair(td, manifest, bundle)
            self.assertEqual(record["exit_code"], 4)
            self.assertIn("size-unknown", record["reasons"])

    def test_load_defects(self):
        cases = (
            lambda e3: e3.update(opcode=0),
            lambda e3: e3.update(base=0x9999),
            lambda e3: e3.update(displacement=4),
            lambda e3: e3.update(A=0x1010),
            lambda e3: e3.update(w=4),
            lambda e3: e3.update(value=1 << 70),
            lambda e3: e3.update(seq=-1),
        )
        for mutate in cases:
            with tempfile.TemporaryDirectory() as td:
                bundle, manifest = make_bundle(td, "baseline")

                def mutate_obs(observed, mutate=mutate):
                    for run in observed["runs"]:
                        mutate(run["observation"]["E3"])

                record = audit_pair(td, manifest, bundle, mutate_obs=mutate_obs)
                self.assertEqual(record["exit_code"], 4)
                self.assertIn("load-unknown", record["reasons"])
                self.assertNotEqual(record["origin_verdict"], "supported")

    def test_lock_target_and_byte_defects(self):
        cases = (
            (
                "other-symbol",
                lambda obs: obs["E4"].update(lock_symbol="_cpu_state_lock"),
            ),
            ("other-symbol", lambda obs: obs["E4"].update(L=0x1100)),
            ("size-unknown", lambda obs: obs["E4"].update(lock_size=8)),
            ("bytes-mismatch", lambda obs: obs["E4"].update(read_slice="00" * 8)),
            (
                "bytes-mismatch",
                lambda obs: obs["E4"].update(init_slice="00" * 8),
            ),
            (
                "partial-lock",
                lambda obs: (
                    obs["E4"].update(lock_size=4),
                    obs["E3"].update(A=0x1008),
                ),
            ),
        )
        for reason, mutate in cases:
            with tempfile.TemporaryDirectory() as td:

                def manifest_mutate(fields, files, reason=reason):
                    if reason == "partial-lock":
                        fields["abi"]["objects"][tl.LOCK_SYMBOL]["size"] = 4

                bundle, manifest = make_bundle(
                    td,
                    "baseline",
                    mutate=manifest_mutate if reason == "partial-lock" else None,
                )

                def mutate_obs(observed, mutate=mutate):
                    for run in observed["runs"]:
                        mutate(run["observation"])

                record = audit_pair(td, manifest, bundle, mutate_obs=mutate_obs)
                self.assertEqual(record["exit_code"], 4, reason)
                self.assertIn(reason, record["reasons"], reason)
                self.assertNotEqual(record["origin_verdict"], "supported")

    def test_padding_access_and_wrong_lock_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(td, "baseline")

            def padding(observed):
                for run in observed["runs"]:
                    obs = run["observation"]
                    obs["E3"].update(displacement=128, A=0x1080)
                    obs["E4"].update(init_slice="00" * 8, read_slice="00" * 8)
                    obs["E5"]["flow"][0]["before"] = obs["E3"]["value"]
                    obs["E5"]["flow"][0]["after"] = obs["E3"]["value"]
                    obs["coverage"]["accesses"][0]["A"] = 0x1080

            record = audit_pair(td, manifest, bundle, mutate_obs=padding)
            self.assertEqual(record["exit_code"], 4)
            self.assertIn("padding", record["reasons"])

    def test_flow_and_far_defects(self):
        cases = (
            (
                "flow-gap",
                lambda obs: obs["E5"]["flow"][1].update(before=0x2222),
            ),
            (
                "flow-gap",
                lambda obs: obs["E5"]["flow"][0].update(before=0x2222),
            ),
            (
                "flow-gap",
                lambda obs: obs["E5"]["flow"][-1].update(after=0x2222),
            ),
            (
                "flow-gap",
                lambda obs: obs["E5"].update(fault_pc_rel=0x2024),
            ),
            (
                "far-unexplained",
                lambda obs: obs["E5"].update(FAR=obs["E5"]["fault_base"] + 10),
            ),
            (
                "far-unexplained",
                lambda obs: obs["E5"]["fault_operand"].update(displacement=8),
            ),
            (
                "far-unexplained",
                lambda obs: obs["E5"].update(ESR="0x96000004"),
            ),
            (
                "far-unexplained",
                lambda obs: obs["E5"].update(fault_operand={"load": False}),
            ),
        )
        for reason, mutate in cases:
            with tempfile.TemporaryDirectory() as td:
                bundle, manifest = make_bundle(td, "baseline")

                def mutate_obs(observed, mutate=mutate):
                    for run in observed["runs"]:
                        mutate(run["observation"])

                record = audit_pair(td, manifest, bundle, mutate_obs=mutate_obs)
                self.assertEqual(record["exit_code"], 4, reason)
                self.assertIn(reason, record["reasons"], reason)
                self.assertNotEqual(record["origin_verdict"], "supported")

    def test_coverage_gap_and_truncation(self):
        cases = (
            lambda obs: obs["coverage"].update(gaps=["seq-3"]),
            lambda obs: obs["coverage"].update(truncated=True),
            lambda obs: obs["coverage"].update(branch_paths=[]),
            lambda obs: obs["coverage"]["branch_paths"][0].update(complete=False),
            lambda obs: obs["coverage"].update(accesses=[]),
            lambda obs: obs["coverage"]["accesses"][0].update(seq=99),
        )
        for mutate in cases:
            with tempfile.TemporaryDirectory() as td:
                bundle, manifest = make_bundle(td, "baseline")

                def mutate_obs(observed, mutate=mutate, manifest=manifest):
                    for run in observed["runs"]:
                        obs = run["observation"]
                        obs.update(in_bounds_observation(manifest))
                        mutate(obs)

                record = audit_pair(td, manifest, bundle, mutate_obs=mutate_obs)
                self.assertEqual(record["exit_code"], 4)
                self.assertIn("coverage-gap", record["reasons"])
                self.assertNotEqual(record["origin_verdict"], "refuted")
                self.assertNotEqual(record["origin_verdict"], "supported")

    def test_audit_cli_missing_work_exit_3(self):
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(td, "baseline")
            normal = make_record(manifest, "normal")
            observed = make_record(manifest, "observed")
            evidence, _ = write_pair(Path(td) / "ev", manifest, normal, observed)
            out = Path(td) / "origin.json"
            code = tl.main(
                [
                    "audit",
                    "--bundle",
                    str(bundle),
                    "--evidence",
                    str(evidence),
                    "--work",
                    str(Path(td) / "missing-work"),
                    "--json",
                    str(out),
                ]
            )
            self.assertEqual(code, 3)
            saved = json.loads(out.read_text())
            self.assertEqual(saved["status"], "not-run")
            self.assertIsNone(saved["origin_verdict"])

    def test_audit_cli_supported_without_work(self):
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(td, "baseline")
            normal = make_record(manifest, "normal")
            observed = make_record(manifest, "observed")
            evidence, _ = write_pair(Path(td) / "ev", manifest, normal, observed)
            out = Path(td) / "origin.json"
            code = tl.main(
                [
                    "audit",
                    "--bundle",
                    str(bundle),
                    "--evidence",
                    str(evidence),
                    "--json",
                    str(out),
                ]
            )
            self.assertEqual(code, 0)
            saved = json.loads(out.read_text())
            self.assertEqual(saved["origin_verdict"], "supported")
            self.assertEqual(saved["inputs"]["abi_source"], "bundle-recorded")
            self.assertTrue(saved["unverified"])

    def test_audit_cache_and_prelink_bindings(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cache = root / "cache.bin"
            cache.write_bytes(b"cache-bytes")
            cache_sha = tl.sha256_hex(b"cache-bytes")
            pins = {
                "kc_image.py": "a" * 64,
                "fileset_names.py": "b" * 64,
            }

            def bind_inputs(manifest, files):
                manifest["inputs"].update({"cache_sha256": cache_sha, "prelink": pins})

            bundle, manifest = make_bundle(root, "baseline", mutate=bind_inputs)
            normal = make_record(manifest, "normal")
            observed = make_record(manifest, "observed")
            evidence, _ = write_pair(root / "ev", manifest, normal, observed)
            with (
                mock.patch.object(tl, "_read_pinned", return_value=(pins, None)),
                mock.patch.dict(tl.ARCHIVED, {"cache_sha256": cache_sha}),
            ):
                record = tl.audit(bundle, evidence, prelink=root, cache=cache)
            self.assertEqual(record["exit_code"], 0)
            self.assertEqual(record["origin_verdict"], "supported")
            bad_cache = root / "bad-cache.bin"
            bad_cache.write_bytes(b"other-cache")
            with (
                mock.patch.object(tl, "_read_pinned", return_value=(pins, None)),
                mock.patch.dict(tl.ARCHIVED, {"cache_sha256": cache_sha}),
            ):
                record = tl.audit(bundle, evidence, prelink=root, cache=bad_cache)
            self.assertEqual(record["exit_code"], 3)
            self.assertIsNone(record["origin_verdict"])
            with (
                mock.patch.object(
                    tl, "_read_pinned", return_value=({"kc_image.py": "c" * 64}, None)
                ),
                mock.patch.dict(tl.ARCHIVED, {"cache_sha256": cache_sha}),
            ):
                record = tl.audit(bundle, evidence, prelink=root, cache=cache)
            self.assertEqual(record["exit_code"], 3)
            self.assertIsNone(record["origin_verdict"])


class TrustcacheParity(unittest.TestCase):
    def test_positive_parity(self):
        with tempfile.TemporaryDirectory() as td:
            paths = {}
            for group in ("baseline", "rebuild", "shift", "reserve"):
                paths[group] = make_bundle(td, group)[0]
            result = tl.parity(
                paths["baseline"],
                paths["rebuild"],
                paths["shift"],
                paths["reserve"],
            )
            self.assertEqual(result["exit_code"], 0)
            self.assertTrue(result["ready"])
            for key in ("C1", "C2", "C3", "C4", "C5", "C6"):
                self.assertEqual(result[key]["status"], "pass", key)

    def _parity(self, td, mutate_group=None, mutate_fields=None):
        paths = {}
        for group in ("baseline", "rebuild", "shift", "reserve"):
            mutate = mutate_fields if group == (mutate_group or "baseline") else None
            paths[group] = make_bundle(td, group, mutate=mutate)[0]
        return tl.parity(
            paths["baseline"],
            paths["rebuild"],
            paths["shift"],
            paths["reserve"],
        )

    def test_negative_parity_matrix(self):
        cases = [
            (
                "C1",
                "rebuild",
                lambda m, files: m["oskext"].update(sha256="ff" * 32),
            ),
            (
                "C1",
                "rebuild",
                lambda m, files: m["oskext"].update(reused_from_b0=False),
            ),
            (
                "C1",
                "rebuild",
                lambda m, files: m["link"].update(args=["other"]),
            ),
            (
                "C1",
                "rebuild",
                lambda m, files: m["link"].update(
                    replaced=[{"base_entry": "wrong.o", "role": "x"}]
                ),
            ),
            (
                "C1",
                "rebuild",
                lambda m, files: m.update(tree_digest_after="changed"),
            ),
            (
                "C1",
                "shift",
                lambda m, files: m["link"].update(
                    filelist=[
                        "a.o.changed",
                        "<private>/kern_trustcache.o",
                        "b.o",
                    ]
                ),
            ),
            (
                "C1",
                "shift",
                lambda m, files: m["link"].update(
                    filelist=["a.o", "bsd/DEVELOPMENT/kern_trustcache.o", "b.o"]
                ),
            ),
            (
                "C1",
                "shift",
                lambda m, files: m["link"].update(
                    replaced=[
                        {
                            "base_entry": "bsd/DEVELOPMENT/kern_trustcache.o",
                            "role": "other",
                        }
                    ]
                ),
            ),
            (
                "C1",
                "shift",
                lambda m, files: m["oskext"].update(compile_count=1),
            ),
            (
                "C1",
                "rebuild",
                lambda m, files: m["oskext"].update(compile_record_sha256="other-log"),
            ),
            (
                "C2",
                "rebuild",
                lambda m, files: m["loaded_segments"][0].update(sha256="dd" * 32),
            ),
            (
                "C2",
                "rebuild",
                lambda m, files: m.update(first_diff={"offset": 0, "length": 1}),
            ),
            (
                "C3",
                "shift",
                lambda m, files: m["patches"][0].update(binding="static"),
            ),
            (
                "C3",
                "shift",
                lambda m, files: m["patches"][0].update(section="__DATA,__data"),
            ),
            (
                "C3",
                "shift",
                lambda m, files: m["patches"][0].update(lines_after=1358),
            ),
            (
                "C3",
                "shift",
                lambda m, files: m["patches"][0].update(alignment=4),
            ),
            (
                "C3",
                "shift",
                lambda m, files: m["patches"][0].update(size=8),
            ),
            (
                "C3",
                "shift",
                lambda m, files: m["patches"][0].update(zero_range=[8, 64]),
            ),
            (
                "C3",
                "shift",
                lambda m, files: m["patches"][0].update(text_size=0x41),
            ),
            (
                "C3",
                "shift",
                lambda m, files: m["patches"][0].update(section="__TEXT,__const"),
            ),
            (
                "C4",
                "shift",
                lambda m, files: m["symbols"].update({"_other_data": 0x1090}),
            ),
            (
                "C4",
                "shift",
                lambda m, files: m["symbols"].update({"_other_data": 0x1010}),
            ),
            (
                "C4",
                "shift",
                lambda m, files: m["segments"][0].update(size=0x101),
            ),
            (
                "C4",
                "shift",
                lambda m, files: m.update(
                    collection_differences=[
                        {"offset": 0, "length": 1, "reason": "mutableRT pointer"}
                    ]
                ),
            ),
            (
                "C4",
                "shift",
                lambda m, files: m.update(collection_differences=[]),
            ),
            (
                "C5",
                "shift",
                lambda m, files: m["layout"].update(lock_offset_rel=0x1008),
            ),
            (
                "C5",
                "shift",
                lambda m, files: m["layout"].update(zero_verified=False),
            ),
            (
                "C5",
                "shift",
                lambda m, files: m["layout"].update(next_symbol="_other_data"),
            ),
            (
                "C5",
                "reserve",
                lambda m, files: m["layout"].update(max_access_end=65),
            ),
            (
                "C5",
                "reserve",
                lambda m, files: m["layout"].update(
                    zero_regions=[{"start_rel": 0, "end_rel": 56, "all_zero": True}]
                ),
            ),
            (
                "C6",
                "shift",
                lambda m, files: m["environment"].update(adt_canonical_sha256="f" * 64),
            ),
            (
                "C6",
                "shift",
                lambda m, files: m["environment"].update(qemu={"version": "11.2.0"}),
            ),
        ]
        for criterion, group, mutate in cases:
            with tempfile.TemporaryDirectory() as td:
                result = self._parity(td, mutate_group=group, mutate_fields=mutate)
                self.assertEqual(result["exit_code"], 5, criterion)
                self.assertEqual(result[criterion]["status"], "fail", criterion)
                self.assertFalse(result["ready"])
                self.assertNotEqual(result["status"], "ready")

    def test_unknown_parity_evidence_is_distinct_from_fail(self):
        cases = [
            (
                "C1",
                "rebuild",
                lambda m, files: m["oskext"].pop("sha256"),
            ),
            (
                "C1",
                "shift",
                lambda m, files: m["link"].pop("replaced"),
            ),
            (
                "C2",
                "rebuild",
                lambda m, files: m.pop("first_diff"),
            ),
            (
                "C3",
                "shift",
                lambda m, files: m["patches"][0].pop("binding"),
            ),
            (
                "C4",
                "reserve",
                lambda m, files: m.pop("collection_differences"),
            ),
            (
                "C5",
                "reserve",
                lambda m, files: m["layout"].update(max_access_end=None),
            ),
            (
                "C6",
                "shift",
                lambda m, files: m["environment"].pop("loader_sha256"),
            ),
            (
                "C6",
                "shift",
                lambda m, files: m["environment"].pop("observation_switch"),
            ),
        ]
        for criterion, group, mutate in cases:
            with tempfile.TemporaryDirectory() as td:
                result = self._parity(td, mutate_group=group, mutate_fields=mutate)
                self.assertEqual(result["exit_code"], 5, criterion)
                self.assertEqual(result[criterion]["status"], "unknown", criterion)
                self.assertIsNone(result[criterion]["actual"], criterion)
                self.assertTrue(result[criterion]["reason"], criterion)
                self.assertFalse(result["ready"])
                self.assertNotEqual(result["status"], "ready")

    def test_parity_criteria_field_contract(self):
        with tempfile.TemporaryDirectory() as td:
            result = self._parity(td)
        self.assertEqual(result["exit_code"], 0)
        required = {
            "id",
            "status",
            "reason",
            "run_refs",
            "evidence_refs",
            "expected",
            "actual",
        }
        for ident in ("C1", "C2", "C3", "C4", "C5", "C6"):
            criterion = result[ident]
            self.assertEqual(set(criterion), required, ident)
            self.assertEqual(criterion["id"], ident)
            self.assertEqual(criterion["status"], "pass", ident)
            self.assertIsNone(criterion["reason"], ident)
            self.assertEqual(criterion["run_refs"], [], ident)
            refs = criterion["evidence_refs"]
            self.assertIsInstance(refs, list, ident)
            self.assertTrue(refs, ident)
            self.assertNotIn(ident, refs, ident)
            self.assertTrue(all(isinstance(ref, str) and ref for ref in refs), ident)
            self.assertTrue(criterion["expected"], ident)
            self.assertTrue(criterion["actual"], ident)

    def test_positive_shift_pre_zero_not_covering_later_read(self):
        with tempfile.TemporaryDirectory() as td:
            result = self._parity(td)
            self.assertEqual(result["exit_code"], 0)
            self.assertEqual(result["C5"]["status"], "pass")
            # reserve at exactly 64 bytes remains acceptable.
        with tempfile.TemporaryDirectory() as td:
            result = self._parity(
                td,
                mutate_group="reserve",
                mutate_fields=lambda m, files: m["layout"].update(max_access_end=64),
            )
            self.assertEqual(result["exit_code"], 0)
            self.assertEqual(result["C5"]["status"], "pass")

    def test_parity_missing_input_exit_3(self):
        with tempfile.TemporaryDirectory() as td:
            paths = {}
            for group in ("baseline", "rebuild", "shift", "reserve"):
                paths[group] = make_bundle(td, group)[0]
            result = tl.parity(
                paths["baseline"],
                pathlib_missing(td),
                paths["shift"],
                paths["reserve"],
            )
            self.assertEqual(result["exit_code"], 3)
            self.assertFalse(result["ready"])

    def test_observation_switch_is_separate_for_c6(self):
        with tempfile.TemporaryDirectory() as td:
            result = self._parity(td)
            self.assertTrue(result["ready"])
        with tempfile.TemporaryDirectory() as td:
            result = self._parity(
                td,
                mutate_group="baseline",
                mutate_fields=lambda m, files: m["environment"].update(
                    observation_switch="observe"
                ),
            )
            self.assertEqual(result["exit_code"], 0)


def pathlib_missing(td):
    return Path(td) / "absent"


class TrustcacheStopClassification(unittest.TestCase):
    def _run(self, events, **kwargs):
        base = {
            "events": [{"seq": index, **event} for index, event in enumerate(events)],
            "cache": {
                "source": "placeholder",
                "length": 24,
                "module_count": 1,
            },
            "timed_out": False,
            "conflicts": False,
        }
        base.update(kwargs)
        return base

    def test_same_fault_and_next_stop(self):
        run = self._run(
            [
                {"kind": "entry", "symbol": "_load_static_trust_cache"},
                {
                    "kind": "exception",
                    "symbol": tl.SEARCH_SYMBOL,
                    "offset": 0x20,
                    "esr": "0x96000005",
                    "old_access": True,
                    "far_minus_base": 9,
                    "in_bounds": False,
                },
                {"kind": "panic", "symbol": "_panic", "offset": None},
            ]
        )
        result = tc.classify_stop(run)
        self.assertEqual(result["stop_class"], "same-fault")
        self.assertEqual(result["next_stop"]["kind"], "panic")
        self.assertFalse(result["trust_verified"])

    def test_other_fault_is_first_decisive(self):
        run = self._run(
            [
                {"kind": "entry", "symbol": "_load_static_trust_cache"},
                {
                    "kind": "exception",
                    "symbol": tl.SEARCH_SYMBOL,
                    "offset": 0x24,
                    "esr": "0x96000005",
                    "old_access": True,
                    "far_minus_base": 9,
                    "in_bounds": True,
                },
                {
                    "kind": "exception",
                    "symbol": tl.SEARCH_SYMBOL,
                    "offset": 0x20,
                    "esr": "0x96000005",
                    "old_access": True,
                    "far_minus_base": 9,
                    "in_bounds": False,
                },
            ]
        )
        result = tc.classify_stop(run)
        self.assertEqual(result["stop_class"], "other-fault")
        self.assertEqual(result["next_stop"]["class"], "same-fault")
        run2 = self._run(
            [
                {"kind": "exception", "symbol": "_other", "offset": 4},
                {"kind": "panic", "symbol": "_panic", "old_fault": False},
            ]
        )
        result = tc.classify_stop(run2)
        self.assertEqual(result["stop_class"], "other-fault")
        self.assertEqual(result["next_stop"]["kind"], "panic")

    def test_rejected_before_panic(self):
        run = self._run(
            [
                {
                    "kind": "module_return",
                    "symbol": "loadModule",
                    "target": True,
                    "decoded": True,
                    "tcreturn": 0xDC00800E,
                },
                {"kind": "panic", "symbol": "_panic"},
            ]
        )
        result = tc.classify_stop(run)
        self.assertEqual(result["stop_class"], "rejected")
        self.assertEqual(result["target_tc_return"], 0xDC00800E)
        self.assertEqual(result["next_stop"]["kind"], "panic")

    def test_no_input_and_module_loaded(self):
        run = self._run(
            [{"kind": "outer_return", "symbol": "_load_static_trust_cache"}],
            cache={"source": "placeholder", "length": 0, "module_count": 0},
        )
        self.assertEqual(tc.classify_stop(run)["stop_class"], "no-input")
        run2 = self._run(
            [
                {
                    "kind": "module_return",
                    "symbol": "loadModule",
                    "target": True,
                    "decoded": True,
                    "tcreturn": 0,
                },
                {"kind": "outer_return", "symbol": "_load_static_trust_cache"},
            ],
            cache={"source": "synthetic", "length": 24, "module_count": 1},
        )
        result = tc.classify_stop(run2)
        self.assertEqual(result["stop_class"], "module-loaded")
        self.assertTrue(result["registered_only"])
        self.assertFalse(result["trust_verified"])
        self.assertEqual(result["wording"], "模块已解析登记")
        inner_only = self._run(
            [
                {
                    "kind": "module_return",
                    "symbol": "loadModule",
                    "target": True,
                    "decoded": True,
                    "tcreturn": 0,
                },
            ]
        )
        self.assertEqual(tc.classify_stop(inner_only)["stop_class"], "unclassified")
        inner_then_fault = self._run(
            [
                {
                    "kind": "module_return",
                    "symbol": "loadModule",
                    "target": True,
                    "decoded": True,
                    "tcreturn": 0,
                },
                {
                    "kind": "exception",
                    "symbol": "_other",
                    "offset": 8,
                },
            ]
        )
        self.assertEqual(
            tc.classify_stop(inner_then_fault)["stop_class"], "other-fault"
        )
        other_module = self._run(
            [
                {
                    "kind": "module_return",
                    "symbol": "loadModule",
                    "target": False,
                    "decoded": True,
                    "tcreturn": 0,
                },
                {"kind": "outer_return", "symbol": "_load_static_trust_cache"},
            ],
            cache={"source": "real", "length": 24, "module_count": 1},
        )
        self.assertEqual(tc.classify_stop(other_module)["stop_class"], "unclassified")

    def test_timeout_and_unclassified(self):
        run = self._run([{"kind": "entry", "symbol": "_panic"}], timed_out=True)
        self.assertEqual(tc.classify_stop(run)["stop_class"], "timeout")
        run2 = self._run([{"kind": "entry", "symbol": "_load_static_trust_cache"}])
        self.assertEqual(tc.classify_stop(run2)["stop_class"], "unclassified")
        undecodable = self._run(
            [
                {
                    "kind": "module_return",
                    "symbol": "loadModule",
                    "target": True,
                    "decoded": False,
                    "tcreturn": 1,
                }
            ]
        )
        self.assertEqual(tc.classify_stop(undecodable)["stop_class"], "unclassified")
        conflicted = self._run(
            [
                {
                    "kind": "exception",
                    "symbol": tl.SEARCH_SYMBOL,
                    "offset": 0x20,
                    "esr": "0x96000005",
                    "old_access": True,
                    "far_minus_base": 9,
                    "in_bounds": False,
                }
            ],
            conflicts=True,
        )
        self.assertEqual(tc.classify_stop(conflicted)["stop_class"], "unclassified")
        with self.assertRaises(ValueError):
            tc.classify_stop({"events": []})

    def test_event_order_invalid(self):
        run = self._run(
            [
                {"kind": "entry", "symbol": "a"},
                {"kind": "entry", "symbol": "b"},
            ]
        )
        run["events"][1]["seq"] = 5
        self.assertEqual(tc.classify_stop(run)["stop_class"], "unclassified")


CANDIDATE_GROUPS = ("rebuild", "shift", "reserve")
OBSERVATION_ITEMS = ("E2", "E3", "E4", "E5")
OBSERVATION_SUBFIELDS = {
    "E2": ("storage_symbol", "S", "mutableRT", "sizeof", "abi_ref"),
    "E3": (
        "pc_rel",
        "opcode",
        "base",
        "index",
        "displacement",
        "A",
        "w",
        "value",
        "seq",
    ),
    "E4": (
        "lock_symbol",
        "L",
        "lock_size",
        "init_seq",
        "init_slice",
        "read_seq",
        "read_slice",
    ),
    "E5": ("flow", "fault_pc_rel", "fault_base", "FAR", "ESR", "fault_operand"),
}
FLOW_STEP_KEYS = ("seq", "pc_rel", "src", "dst", "transform", "before", "after")
OPERAND_KEYS = ("base_reg", "index", "displacement", "width", "load")
# A reserve run never reaches the old fault and reads before the lock, so
# those E4/E5 subfields have no data; every other subfield is mandatory.
CONDITIONAL_SUBFIELDS = {
    ("reserve", "E4", "init_slice"),
    ("reserve", "E5", "fault_base"),
    ("reserve", "E5", "fault_operand"),
}


class TrustcacheCompare(unittest.TestCase):
    def _prepare(self, td):
        root = Path(td)
        paths = {}
        manifests = {}
        for group in ("baseline", "rebuild", "shift", "reserve"):
            paths[group], manifests[group] = make_bundle(td, group)
        origin = audit_pair(
            root / "ev",
            manifests["baseline"],
            paths["baseline"],
            evidence_dir=root / "ev",
        )
        self.assertEqual(origin["origin_verdict"], "supported")
        # Rebuild audit evidence for the same manifest if directories collided.
        parity = tl.parity(
            paths["baseline"],
            paths["rebuild"],
            paths["shift"],
            paths["reserve"],
        )
        self.assertTrue(parity["ready"])
        return root, paths, manifests, origin, parity

    def _write_records(self, root, manifests, origin, parity):
        ev = root / "ev"
        origin_path = root / "origin.json"
        origin_path.write_text(json.dumps(origin, indent=2) + "\n")
        parity_path = root / "parity.json"
        parity_path.write_text(json.dumps(parity, indent=2) + "\n")
        paths = {
            "origin": origin_path,
            "parity": parity_path,
            "baseline": ev / "baseline.json",
            "observed": ev / "baseline-observed.json",
        }
        for group in ("rebuild", "shift", "reserve"):
            record = make_record(manifests[group], "observed")
            if group == "reserve":
                for run in record["runs"]:
                    run["passed_old_site"] = True
                    run["old_fault"] = False
                    run["stop_class"] = "module-loaded"
                    run["first_stop"] = {
                        "symbol": "_trust_cache_rt_lock",
                        "offset": 0,
                        "class": "observation",
                    }
                    obs = run["observation"]
                    obs["E2"]["mutableRT"] = 0x1000
                    obs["E3"]["A"] = 0x1000
                    obs["E3"]["w"] = 8
                    obs["E3"]["displacement"] = 0
                    obs["E4"]["L"] = 0x1040
            path = root / f"{group}.json"
            path.write_text(json.dumps(record, indent=2) + "\n")
            paths[group] = path
        return paths

    def test_isolated_and_no_layout_effect(self):
        with tempfile.TemporaryDirectory() as td:
            root, _paths, manifests, origin, parity = self._prepare(td)
            rec_paths = self._write_records(root, manifests, origin, parity)
            result = tl.compare(
                rec_paths["origin"],
                rec_paths["parity"],
                rec_paths["baseline"],
                rec_paths["observed"],
                rec_paths["rebuild"],
                rec_paths["shift"],
                rec_paths["reserve"],
            )
            self.assertEqual(result["exit_code"], 0, result)
            self.assertEqual(result["layout_verdict"], "isolated-layout-effect")
            self.assertEqual(result["origin_verdict"], "supported")
            self.assertTrue(result["retained_observations"])
            self.assertIn("reserve", result["groups"])
            for label in ("rebuild", "shift", "reserve"):
                runs = result["groups"][label]["runs"]
                self.assertEqual(len(runs), 2, label)
                for entry in runs:
                    self.assertIsInstance(entry["observation"], dict, label)
                    self.assertIsNotNone(entry["read_landing"], label)
                    self.assertEqual(entry["read_width"], 8, label)
                    self.assertIsNotNone(entry["read_relative_offset"], label)
            for label in ("baseline-observed", "rebuild", "shift"):
                for entry in result["groups"][label]["runs"]:
                    self.assertIs(entry["read_landing"]["lands_on_lock"], True, label)
            self.assertEqual(
                result["groups"]["reserve"]["runs"][0]["read_landing"][
                    "within_declared_object"
                ],
                True,
            )
        with tempfile.TemporaryDirectory() as td:
            root, _paths, manifests, origin, parity = self._prepare(td)
            rec_paths = self._write_records(root, manifests, origin, parity)
            # Reserve still reproduces the old fault.
            reserve_record = make_record(manifests["reserve"], "observed")
            for run in reserve_record["runs"]:
                run["passed_old_site"] = False
                run["old_fault"] = True
                run["stop_class"] = "same-fault"
            reserve_path = root / "reserve-old.json"
            reserve_path.write_text(json.dumps(reserve_record, indent=2) + "\n")
            result = tl.compare(
                rec_paths["origin"],
                rec_paths["parity"],
                rec_paths["baseline"],
                rec_paths["observed"],
                rec_paths["rebuild"],
                rec_paths["shift"],
                reserve_path,
            )
            self.assertEqual(result["exit_code"], 0, result)
            self.assertEqual(result["layout_verdict"], "no-layout-effect")

    def _compare_with_mutation(self, td, mutate, target="reserve"):
        root, _paths, manifests, origin, parity = self._prepare(td)
        rec_paths = self._write_records(root, manifests, origin, parity)
        target_path = rec_paths[target]
        data = json.loads(target_path.read_text())
        mutate(data)
        payload = (json.dumps(data, indent=2) + "\n").encode()
        target_path.write_bytes(payload)
        if target in ("baseline", "observed"):
            updated = copy.deepcopy(origin)
            key = "normal" if target == "baseline" else "observed"
            updated[key]["sha256"] = tl.sha256_hex(payload)
            rec_paths["origin"].write_text(json.dumps(updated, indent=2) + "\n")
        return tl.compare(
            rec_paths["origin"],
            rec_paths["parity"],
            rec_paths["baseline"],
            rec_paths["observed"],
            rec_paths["rebuild"],
            rec_paths["shift"],
            rec_paths["reserve"],
        )

    def test_control_failures_and_not_isolated(self):
        cases = [
            (
                "reserve",
                lambda rec: rec["runs"][0].update(passed_old_site=False),
            ),
            (
                "reserve",
                lambda rec: rec["runs"][0].update(stop_class="timeout"),
            ),
            (
                "reserve",
                lambda rec: rec["runs"][0].update(stop_class="unclassified"),
            ),
            (
                "reserve",
                lambda rec: rec["runs"][0].update(query_reached=False),
            ),
            (
                "rebuild",
                lambda rec: rec["runs"][0].update(stop_class="other-fault"),
            ),
            (
                "shift",
                lambda rec: rec["runs"][0].update(stop_class="mode-loaded"),
            ),
            (
                "baseline",
                lambda rec: rec["runs"][0].update(stop_class="other-fault"),
            ),
            (
                "reserve",
                lambda rec: rec["runs"][0].update(
                    passed_old_site=False, old_fault=True, stop_class="same-fault"
                ),
            ),
        ]
        for target, mutate in cases:
            with tempfile.TemporaryDirectory() as td:
                result = self._compare_with_mutation(td, mutate, target=target)
                self.assertEqual(result["exit_code"], 5, target)
                self.assertEqual(result["layout_verdict"], "not-isolated")

    def test_candidates_require_observed_and_full_observation(self):
        for target in ("rebuild", "shift", "reserve"):
            with tempfile.TemporaryDirectory() as td:
                root, _paths, manifests, origin, parity = self._prepare(td)
                rec_paths = self._write_records(root, manifests, origin, parity)
                data = json.loads(rec_paths[target].read_text())
                data["mode"] = "normal"
                for run in data["runs"]:
                    run.pop("observation", None)
                    run["trace_manifest"]["observation_switch"] = "normal"
                rec_paths[target].write_text(json.dumps(data, indent=2) + "\n")
                result = tl.compare(
                    rec_paths["origin"],
                    rec_paths["parity"],
                    rec_paths["baseline"],
                    rec_paths["observed"],
                    rec_paths["rebuild"],
                    rec_paths["shift"],
                    rec_paths["reserve"],
                )
                self.assertEqual(result["exit_code"], 5, target)
                self.assertEqual(result["layout_verdict"], "not-isolated", target)
                self.assertIn(
                    f"{target} record is not observed mode",
                    result["control_problems"],
                )
                self.assertIsNone(
                    result["groups"][target]["runs"][0]["observation"], target
                )
                self.assertIsNone(
                    result["groups"][target]["runs"][0]["read_landing"], target
                )
            for mutation in ("drop", "core", "write", "window"):
                with tempfile.TemporaryDirectory() as td:
                    root, _paths, manifests, origin, parity = self._prepare(td)
                    rec_paths = self._write_records(root, manifests, origin, parity)
                    data = json.loads(rec_paths[target].read_text())
                    for run in data["runs"]:
                        if mutation == "drop":
                            run.pop("observation", None)
                        elif mutation == "core":
                            run["observation"].pop("E4")
                        elif mutation == "write":
                            run["observation"]["guest_writes"] = ["write"]
                        else:
                            run["observation"]["window_complete"] = False
                    rec_paths[target].write_text(json.dumps(data, indent=2) + "\n")
                    result = tl.compare(
                        rec_paths["origin"],
                        rec_paths["parity"],
                        rec_paths["baseline"],
                        rec_paths["observed"],
                        rec_paths["rebuild"],
                        rec_paths["shift"],
                        rec_paths["reserve"],
                    )
                    self.assertEqual(result["exit_code"], 5, (target, mutation))
                    self.assertEqual(
                        result["layout_verdict"], "not-isolated", (target, mutation)
                    )

    def _candidate_records(self, td):
        root, _paths, manifests, origin, parity = self._prepare(td)
        return self._write_records(root, manifests, origin, parity)

    def _mutated_compare(self, rec_paths, target, mutate):
        path = rec_paths[target]
        original = path.read_bytes()
        try:
            data = json.loads(original)
            mutate(data)
            path.write_bytes((json.dumps(data, indent=2) + "\n").encode())
            return tl.compare(
                rec_paths["origin"],
                rec_paths["parity"],
                rec_paths["baseline"],
                rec_paths["observed"],
                rec_paths["rebuild"],
                rec_paths["shift"],
                rec_paths["reserve"],
            )
        finally:
            path.write_bytes(original)

    def test_observation_e2_to_e5_items_are_required(self):
        for target in CANDIDATE_GROUPS:
            with tempfile.TemporaryDirectory() as td:
                rec_paths = self._candidate_records(td)
                for item in OBSERVATION_ITEMS:
                    for variant in ("empty", "null", "drop"):
                        for index in (0, 1):
                            label = (target, item, variant, index)

                            def mutate(data, item=item, variant=variant, index=index):
                                obs = data["runs"][index]["observation"]
                                if variant == "empty":
                                    obs[item] = {}
                                elif variant == "null":
                                    obs[item] = None
                                else:
                                    obs.pop(item)

                            result = self._mutated_compare(rec_paths, target, mutate)
                            self.assertEqual(result["exit_code"], 5, label)
                            self.assertEqual(
                                result["layout_verdict"], "not-isolated", label
                            )
                            self.assertTrue(
                                any(
                                    f"{target} observation {item}" in problem
                                    for problem in result["control_problems"]
                                ),
                                (label, result["control_problems"]),
                            )

    def test_single_incomplete_run_blocks_layout_verdict(self):
        for target in CANDIDATE_GROUPS:
            with tempfile.TemporaryDirectory() as td:
                rec_paths = self._candidate_records(td)
                for item in OBSERVATION_ITEMS:
                    label = (target, item)

                    def mutate(data, item=item):
                        data["runs"][0]["observation"][item] = {}

                    result = self._mutated_compare(rec_paths, target, mutate)
                    self.assertEqual(result["exit_code"], 5, label)
                    self.assertEqual(result["layout_verdict"], "not-isolated", label)
                    runs = result["groups"][target]["runs"]
                    self.assertEqual(len(runs), 2, label)
                    self.assertIsNotNone(runs[1]["read_landing"], label)

    def test_non_dict_observation_items_are_rejected(self):
        for target in CANDIDATE_GROUPS:
            with tempfile.TemporaryDirectory() as td:
                rec_paths = self._candidate_records(td)
                for item in ("E2", "E3", "E4"):
                    for label, value in (
                        ("list", ["non", "empty"]),
                        ("string", "not-a-dict"),
                    ):
                        case = (target, item, label)

                        def mutate(data, item=item, value=value):
                            data["runs"][0]["observation"][item] = value

                        result = self._mutated_compare(rec_paths, target, mutate)
                        self.assertEqual(result["exit_code"], 5, case)
                        self.assertEqual(result["layout_verdict"], "not-isolated", case)
                        self.assertEqual(result["status"], "not-isolated", case)
                        self.assertIn(
                            f"{target} observation {item} missing",
                            result["control_problems"],
                            case,
                        )
                        runs = result["groups"][target]["runs"]
                        self.assertEqual(len(runs), 2, case)
                        first, second = runs
                        self.assertIsNotNone(second["read_landing"], case)
                        self.assertEqual(second["read_width"], 8, case)
                        self.assertIsNotNone(second["read_relative_offset"], case)
                        if item == "E2":
                            self.assertIsNone(first["read_relative_offset"], case)
                            self.assertIsNone(
                                first["read_landing"]["within_declared_object"], case
                            )
                            self.assertIsNone(first["read_landing"]["A_minus_S"], case)
                        elif item == "E3":
                            self.assertIsNone(first["read_landing"], case)
                            self.assertIsNone(first["read_relative_offset"], case)
                            self.assertIsNone(first["read_width"], case)
                        else:
                            self.assertIsNone(
                                first["read_landing"]["lands_on_lock"], case
                            )
                            self.assertIsNone(first["read_landing"]["A_minus_L"], case)
                            self.assertEqual(first["read_width"], 8, case)

    def test_non_dict_observation_is_rejected(self):
        for target in CANDIDATE_GROUPS:
            with tempfile.TemporaryDirectory() as td:
                rec_paths = self._candidate_records(td)
                for label, value in (
                    ("list", ["non", "empty"]),
                    ("string", "not-a-dict"),
                ):
                    case = (target, label)

                    def mutate(data, value=value):
                        data["runs"][0]["observation"] = value

                    result = self._mutated_compare(rec_paths, target, mutate)
                    self.assertEqual(result["exit_code"], 5, case)
                    self.assertEqual(result["layout_verdict"], "not-isolated", case)
                    self.assertIn(
                        f"{target} observation missing",
                        result["control_problems"],
                        case,
                    )
                    first = result["groups"][target]["runs"][0]
                    self.assertIsNone(first["observation"], case)
                    self.assertIsNone(first["read_landing"], case)
                    self.assertIsNone(first["read_relative_offset"], case)
                    self.assertIsNone(first["read_width"], case)

    def test_compare_cli_non_dict_items_write_not_isolated_json(self):
        for target in CANDIDATE_GROUPS:
            with tempfile.TemporaryDirectory() as td:
                rec_paths = self._candidate_records(td)
                root = Path(rec_paths["origin"]).parent
                for item in ("E2", "E3", "E4"):
                    for label, value in (
                        ("list", ["non", "empty"]),
                        ("string", "not-a-dict"),
                    ):
                        case = (target, item, label)
                        out = root / f"layout-{target}-{item}-{label}.json"

                        def mutate(data, item=item, value=value):
                            data["runs"][0]["observation"][item] = value

                        code = self._mutated_cli_compare(rec_paths, target, mutate, out)
                        self.assertEqual(code, 5, case)
                        self.assertTrue(out.is_file(), case)
                        saved = json.loads(out.read_text())
                        self.assertEqual(saved["layout_verdict"], "not-isolated", case)
                        self.assertEqual(saved["status"], "not-isolated", case)
                        self.assertEqual(saved["exit_code"], 5, case)
                        self.assertTrue(saved["control_problems"], case)

    def _mutated_cli_compare(self, rec_paths, target, mutate, out):
        path = rec_paths[target]
        original = path.read_bytes()
        try:
            data = json.loads(original)
            mutate(data)
            path.write_bytes((json.dumps(data, indent=2) + "\n").encode())
            return tc.main(
                [
                    "compare",
                    "--origin",
                    str(rec_paths["origin"]),
                    "--parity",
                    str(rec_paths["parity"]),
                    "--baseline",
                    str(rec_paths["baseline"]),
                    "--observed",
                    str(rec_paths["observed"]),
                    "--rebuild",
                    str(rec_paths["rebuild"]),
                    "--shift",
                    str(rec_paths["shift"]),
                    "--reserve",
                    str(rec_paths["reserve"]),
                    "--json",
                    str(out),
                ]
            )
        finally:
            path.write_bytes(original)

    def test_observation_subfields_are_required(self):
        for target in CANDIDATE_GROUPS:
            with tempfile.TemporaryDirectory() as td:
                rec_paths = self._candidate_records(td)
                for item in OBSERVATION_ITEMS:
                    for key in OBSERVATION_SUBFIELDS[item]:
                        if (target, item, key) in CONDITIONAL_SUBFIELDS:
                            continue
                        label = (target, item, key)

                        def mutate(data, item=item, key=key):
                            data["runs"][0]["observation"][item].pop(key)

                        result = self._mutated_compare(rec_paths, target, mutate)
                        self.assertEqual(result["exit_code"], 5, label)
                        self.assertEqual(
                            result["layout_verdict"], "not-isolated", label
                        )
                        self.assertTrue(
                            any(
                                key in problem for problem in result["control_problems"]
                            ),
                            (label, result["control_problems"]),
                        )

    def test_observation_field_types_and_complete_slices(self):
        cases = [
            ("E2", "storage_symbol", "_other_storage"),
            ("E2", "S", "0x1000"),
            ("E2", "mutableRT", -1),
            ("E2", "sizeof", True),
            ("E2", "sizeof", 0),
            ("E2", "abi_ref", ""),
            ("E3", "pc_rel", "5"),
            ("E3", "opcode", 1 << 33),
            ("E3", "base", None),
            ("E3", "index", False),
            ("E3", "displacement", -1),
            ("E3", "A", None),
            ("E3", "w", 3),
            ("E3", "value", 1 << 64),
            ("E3", "seq", "5"),
            ("E4", "lock_symbol", "_other_lock"),
            ("E4", "L", -8),
            ("E4", "lock_size", 0),
            ("E4", "init_seq", "2"),
            ("E4", "init_slice", None),
            ("E4", "read_seq", True),
            ("E4", "read_slice", "0" * 8),
            ("E4", "read_slice", "AB" * 8),
            ("E4", "read_slice", "zz" * 8),
            ("E4", "read_slice", ""),
            ("E5", "flow", []),
            ("E5", "flow", ["step"]),
            ("E5", "flow", "steps"),
            ("E5", "fault_pc_rel", -1),
            ("E5", "fault_base", None),
            ("E5", "FAR", None),
            ("E5", "ESR", "not-hex"),
            ("E5", "ESR", "0x960000005"),
            ("E5", "fault_operand", None),
            ("E5", "fault_operand", {"base_reg": "X19"}),
        ]
        for target in ("rebuild", "shift"):
            with tempfile.TemporaryDirectory() as td:
                rec_paths = self._candidate_records(td)
                for item, key, value in cases:
                    label = (target, item, key, value)

                    def mutate(data, item=item, key=key, value=value):
                        data["runs"][0]["observation"][item][key] = value

                    result = self._mutated_compare(rec_paths, target, mutate)
                    self.assertEqual(result["exit_code"], 5, label)
                    self.assertEqual(result["layout_verdict"], "not-isolated", label)
                flow_cases = [(key, None) for key in FLOW_STEP_KEYS]
                flow_cases += [
                    ("seq", True),
                    ("pc_rel", -1),
                    ("src", ""),
                    ("dst", None),
                    ("transform", ""),
                    ("before", "value"),
                    ("after", None),
                ]
                for key, value in flow_cases:
                    label = (target, "flow", key, value)

                    def mutate(data, key=key, value=value):
                        data["runs"][0]["observation"]["E5"]["flow"][0][key] = value

                    result = self._mutated_compare(rec_paths, target, mutate)
                    self.assertEqual(result["exit_code"], 5, label)
                for key in FLOW_STEP_KEYS:
                    label = (target, "flow-drop", key)

                    def mutate(data, key=key):
                        data["runs"][0]["observation"]["E5"]["flow"][-1].pop(key)

                    result = self._mutated_compare(rec_paths, target, mutate)
                    self.assertEqual(result["exit_code"], 5, label)
                operand_cases = [
                    ("base_reg", None),
                    ("base_reg", ""),
                    ("index", "0"),
                    ("displacement", None),
                    ("displacement", -9),
                    ("width", 3),
                    ("width", True),
                    ("load", False),
                    ("load", None),
                ]
                for key, value in operand_cases:
                    label = (target, "operand", key, value)

                    def mutate(data, key=key, value=value):
                        data["runs"][0]["observation"]["E5"]["fault_operand"][key] = (
                            value
                        )

                    result = self._mutated_compare(rec_paths, target, mutate)
                    self.assertEqual(result["exit_code"], 5, label)
                for key in OPERAND_KEYS:
                    label = (target, "operand-drop", key)

                    def mutate(data, key=key):
                        data["runs"][0]["observation"]["E5"]["fault_operand"].pop(key)

                    result = self._mutated_compare(rec_paths, target, mutate)
                    self.assertEqual(result["exit_code"], 5, label)

    def test_complete_observations_pass_field_contract(self):
        with tempfile.TemporaryDirectory() as td:
            rec_paths = self._candidate_records(td)
            result = tl.compare(
                rec_paths["origin"],
                rec_paths["parity"],
                rec_paths["baseline"],
                rec_paths["observed"],
                rec_paths["rebuild"],
                rec_paths["shift"],
                rec_paths["reserve"],
            )
            self.assertEqual(result["exit_code"], 0, result)
            self.assertEqual(result["layout_verdict"], "isolated-layout-effect")
            for name, label in (
                ("observed", "baseline-observed"),
                ("rebuild", "rebuild"),
                ("shift", "shift"),
                ("reserve", "reserve"),
            ):
                record = json.loads(rec_paths[name].read_text())
                for run in record["runs"]:
                    self.assertEqual(
                        tl.observation_field_problems(
                            label, run["observation"], tl._is_old_fault(run)
                        ),
                        [],
                        (label, run["run_id"]),
                    )

    def test_non_old_fault_reserve_reduced_contract(self):
        def reserve_shape(data):
            for run in data["runs"]:
                obs = run["observation"]
                obs["E4"].pop("init_slice")
                obs["E5"].update(flow=[], fault_base=None, fault_operand=None)

        with tempfile.TemporaryDirectory() as td:
            rec_paths = self._candidate_records(td)
            result = self._mutated_compare(rec_paths, "reserve", reserve_shape)
            self.assertEqual(result["exit_code"], 0, result)
            self.assertEqual(result["layout_verdict"], "isolated-layout-effect")
            still_required = [("E2", key) for key in OBSERVATION_SUBFIELDS["E2"]] + [
                ("E3", key) for key in OBSERVATION_SUBFIELDS["E3"]
            ]
            still_required += [
                ("E4", key)
                for key in OBSERVATION_SUBFIELDS["E4"]
                if key != "init_slice"
            ]
            still_required += [
                ("E5", key)
                for key in OBSERVATION_SUBFIELDS["E5"]
                if key not in ("fault_base", "fault_operand")
            ]
            for item, key in still_required:
                label = ("reserve-shape", item, key)

                def mutate(data, item=item, key=key):
                    reserve_shape(data)
                    data["runs"][0]["observation"][item].pop(key)

                result = self._mutated_compare(rec_paths, "reserve", mutate)
                self.assertEqual(result["exit_code"], 5, label)
                self.assertEqual(result["layout_verdict"], "not-isolated", label)
            for item, key, value in (
                ("E4", "init_slice", "0000"),
                ("E4", "init_slice", 0),
                ("E5", "fault_base", "0x1111111111111111"),
                ("E5", "fault_operand", {"base_reg": "X19"}),
                ("E5", "flow", [{"seq": 5}]),
            ):
                label = ("reserve-shape-value", item, key, value)

                def mutate(data, item=item, key=key, value=value):
                    reserve_shape(data)
                    data["runs"][0]["observation"][item][key] = value

                result = self._mutated_compare(rec_paths, "reserve", mutate)
                self.assertEqual(result["exit_code"], 5, label)
                self.assertEqual(result["layout_verdict"], "not-isolated", label)

    def test_conflict_and_preservation(self):
        with tempfile.TemporaryDirectory() as td:
            root, _paths, manifests, origin, parity = self._prepare(td)
            rec_paths = self._write_records(root, manifests, origin, parity)
            data = json.loads(rec_paths["baseline"].read_text())
            for run in data["runs"]:
                run["stop_class"] = "other-fault"
                run["first_stop"] = {"symbol": "_panic", "offset": 0, "class": "panic"}
            baseline_bytes = (json.dumps(data, indent=2) + "\n").encode()
            rec_paths["baseline"].write_bytes(baseline_bytes)
            updated_origin = copy.deepcopy(origin)
            updated_origin["normal"]["sha256"] = tl.sha256_hex(baseline_bytes)
            rec_paths["origin"].write_text(json.dumps(updated_origin, indent=2) + "\n")
            result = tl.compare(
                rec_paths["origin"],
                rec_paths["parity"],
                rec_paths["baseline"],
                rec_paths["observed"],
                rec_paths["rebuild"],
                rec_paths["shift"],
                rec_paths["reserve"],
            )
            self.assertEqual(result["exit_code"], 5)
            self.assertEqual(result["origin_verdict"], "supported")
            self.assertIn(
                "origin supported but baseline lost old fault", result["conflicts"]
            )

    def test_input_digest_mismatch_exit_3(self):
        with tempfile.TemporaryDirectory() as td:
            root, _paths, manifests, origin, parity = self._prepare(td)
            rec_paths = self._write_records(root, manifests, origin, parity)
            data = json.loads(rec_paths["baseline"].read_text())
            rec_paths["baseline"].write_text(json.dumps(data, indent=4) + "\n")
            result = tl.compare(
                rec_paths["origin"],
                rec_paths["parity"],
                rec_paths["baseline"],
                rec_paths["observed"],
                rec_paths["rebuild"],
                rec_paths["shift"],
                rec_paths["reserve"],
            )
            self.assertEqual(result["exit_code"], 3)
        with tempfile.TemporaryDirectory() as td:
            root, _paths, manifests, origin, parity = self._prepare(td)
            rec_paths = self._write_records(root, manifests, origin, parity)
            broken = copy.deepcopy(parity)
            broken["ready"] = False
            broken["exit_code"] = 5
            broken["C2"]["status"] = "fail"
            parity_path = root / "parity.json"
            parity_path.write_text(json.dumps(broken, indent=2) + "\n")
            result = tl.compare(
                parity_path.with_name("origin.json"),
                parity_path,
                rec_paths["baseline"],
                rec_paths["observed"],
                rec_paths["rebuild"],
                rec_paths["shift"],
                rec_paths["reserve"],
            )
            self.assertEqual(result["exit_code"], 5)
            self.assertEqual(result["layout_verdict"], "not-isolated")
            self.assertIn("C2", result["failed_criteria"])

    def test_origin_not_supported_or_refuted(self):
        with tempfile.TemporaryDirectory() as td:
            root, _paths, manifests, origin, parity = self._prepare(td)
            rec_paths = self._write_records(root, manifests, origin, parity)
            missing = [
                root / "absent-parity.json",
                root / "absent-baseline.json",
                root / "absent-observed.json",
                root / "absent-rebuild.json",
                root / "absent-shift.json",
                root / "absent-reserve.json",
            ]
            for verdict, origin_exit, expected_code in (
                ("refuted", 0, 0),
                ("inconclusive", 4, 4),
            ):
                adjusted = copy.deepcopy(origin)
                adjusted["origin_verdict"] = verdict
                adjusted["exit_code"] = origin_exit
                origin_path = root / f"origin-{verdict}.json"
                origin_path.write_text(json.dumps(adjusted, indent=2) + "\n")
                result = tl.compare(origin_path, *missing)
                self.assertEqual(result["exit_code"], expected_code, verdict)
                self.assertEqual(result.get("skip_reason"), "skipped-by-origin")
                self.assertIsNone(result["layout_verdict"])
                self.assertEqual(result["origin_verdict"], verdict)
                self.assertEqual(
                    set(result["skipped_groups"]),
                    {"rebuild", "shift", "reserve"},
                )
        with tempfile.TemporaryDirectory() as td:
            root, _paths, manifests, origin, parity = self._prepare(td)
            rec_paths = self._write_records(root, manifests, origin, parity)
            bad = copy.deepcopy(origin)
            bad["origin_verdict"] = "inconclusive"
            bad["exit_code"] = 0
            rec_paths["origin"].write_text(json.dumps(bad, indent=2) + "\n")
            result = tl.compare(
                rec_paths["origin"],
                rec_paths["parity"],
                rec_paths["baseline"],
                rec_paths["observed"],
                rec_paths["rebuild"],
                rec_paths["shift"],
                rec_paths["reserve"],
            )
            self.assertEqual(result["exit_code"], 3)
            self.assertEqual(result["status"], "not-run")
            self.assertIsNone(result["layout_verdict"])
        with tempfile.TemporaryDirectory() as td:
            root, _paths, manifests, origin, parity = self._prepare(td)
            rec_paths = self._write_records(root, manifests, origin, parity)
            result = tl.compare(
                rec_paths["origin"],
                root / "missing-parity.json",
                rec_paths["baseline"],
                rec_paths["observed"],
                rec_paths["rebuild"],
                rec_paths["shift"],
                rec_paths["reserve"],
            )
            self.assertEqual(result["exit_code"], 3)
            self.assertEqual(result["status"], "not-run")
            self.assertIsNone(result["layout_verdict"])

    def test_compare_cli_missing_file_exit_3(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "layout.json"
            code = tc.main(
                [
                    "compare",
                    "--origin",
                    str(Path(td) / "missing.json"),
                    "--parity",
                    str(Path(td) / "missing2.json"),
                    "--baseline",
                    str(Path(td) / "missing3.json"),
                    "--observed",
                    str(Path(td) / "missing4.json"),
                    "--rebuild",
                    str(Path(td) / "missing5.json"),
                    "--shift",
                    str(Path(td) / "missing6.json"),
                    "--reserve",
                    str(Path(td) / "missing7.json"),
                    "--json",
                    str(out),
                ]
            )
            self.assertEqual(code, 3)
            saved = json.loads(out.read_text())
            self.assertEqual(saved["status"], "not-run")


class TrustcacheBootGuards(unittest.TestCase):
    def test_decode_load_supports_ldapr(self):
        self.assertEqual(
            tc._decode_load(0xF8BFC000),
            {"width": 8, "disp": 0, "index": 0, "rn": 0, "rt": 0},
        )
        self.assertEqual(tl._load_operand(0xF8BFC000), (8, 0))
        self.assertIsNone(tc._decode_load(0))
        self.assertIsNone(tl._load_operand(0))

    def test_macho_text_size_accepts_both_objdump_layouts(self):
        apple = (
            "Mach header\n"
            "      magic  cputype cpusubtype  caps    filetype ncmds sizeofcmds\n"
            " 0xfeedfacf 16777228          0  0x00           1     5       1600\n"
            "Section\n"
            "  sectname __text\n"
            "   segname __TEXT\n"
            "      addr 0x0000000000000000\n"
            "      size 0x000002986c\n"
            "    offset 1234\n"
        )
        llvm = (
            "Sections:\n"
            "Idx Name             Size     VMA              Type\n"
            "  0 __text           0002986c 0000000000000000 TEXT\n"
            "  1 __cstring        00000010 0000000000029870 DATA\n"
        )
        for text in (apple, llvm):
            done = SimpleNamespace(returncode=0, stdout=text, stderr="")
            with mock.patch.object(tc.subprocess, "run", return_value=done):
                self.assertEqual(tc._macho_text_size("obj"), 0x2986C)
        failed = SimpleNamespace(returncode=1, stdout="", stderr="boom")
        with (
            mock.patch.object(tc.subprocess, "run", return_value=failed),
            self.assertRaises(tl.InputInvalid),
        ):
            tc._macho_text_size("obj")
        missing = SimpleNamespace(returncode=0, stdout="Sections:\n", stderr="")
        with (
            mock.patch.object(tc.subprocess, "run", return_value=missing),
            self.assertRaises(tl.InputInvalid),
        ):
            tc._macho_text_size("obj")

    def test_build_missing_inputs_exit_3_and_no_bundle(self):
        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td) / "B0"
            code = tc.main(
                [
                    "build",
                    "--group",
                    "baseline",
                    "--work",
                    str(Path(td) / "missing-work"),
                    "--prelink",
                    str(Path(td) / "missing-prelink"),
                    "--cache",
                    str(Path(td) / "missing-cache"),
                    "--bundle",
                    str(bundle),
                ]
            )
            self.assertEqual(code, 3)
            self.assertFalse(bundle.exists())

    def test_build_gate_checks_both_profiles_before_compiling(self):
        cases = {
            "build": {
                "status": "ready",
                "exit_code": 0,
                "items": [],
                "environment": tl.environment_record(),
                "inputs": {},
            },
            "boot": {
                "status": "not-run",
                "exit_code": 3,
                "items": [
                    {
                        "name": "efi-firmware",
                        "required": True,
                        "status": "missing",
                    }
                ],
                "environment": tl.environment_record(),
                "inputs": {},
            },
        }
        with mock.patch.object(tl, "check", side_effect=lambda p, *a, **k: cases[p]):
            blocked = tc._gates("work", "prelink", "cache")
        self.assertIsNotNone(blocked)
        self.assertEqual(blocked["exit_code"], 3)
        self.assertEqual(blocked["status"], "not-run")
        self.assertIn("boot:efi-firmware", blocked["missing"])
        self.assertEqual(set(blocked["profiles"]), {"build", "boot"})
        cases["build"] = {
            **cases["boot"],
            "status": "ready",
            "exit_code": 0,
            "items": [],
        }
        cases["boot"] = {**cases["build"]}
        with mock.patch.object(tl, "check", side_effect=lambda p, *a, **k: cases[p]):
            self.assertIsNone(tc._gates("work", "prelink", "cache"))
        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td) / "B0"
            with mock.patch.object(tc, "_gates", return_value=blocked):
                code = tc.main(
                    [
                        "build",
                        "--group",
                        "baseline",
                        "--work",
                        str(Path(td) / "missing-work"),
                        "--prelink",
                        str(Path(td) / "missing-prelink"),
                        "--cache",
                        str(Path(td) / "missing-cache"),
                        "--bundle",
                        str(bundle),
                    ]
                )
            self.assertEqual(code, 3)
            self.assertFalse(bundle.exists())

    def test_build_candidate_requires_from_and_origin(self):
        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td) / "shift"
            code = tc.main(
                [
                    "build",
                    "--group",
                    "shift",
                    "--work",
                    str(Path(td) / "missing-work"),
                    "--prelink",
                    str(Path(td) / "missing-prelink"),
                    "--cache",
                    str(Path(td) / "missing-cache"),
                    "--bundle",
                    str(bundle),
                ]
            )
            self.assertEqual(code, 2)
            self.assertFalse(bundle.exists())

    def test_build_candidate_rejects_missing_origin(self):
        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td) / "shift"
            code = tc.main(
                [
                    "build",
                    "--group",
                    "shift",
                    "--from",
                    str(Path(td) / "B0"),
                    "--origin",
                    str(Path(td) / "origin.json"),
                    "--work",
                    str(Path(td) / "missing-work"),
                    "--prelink",
                    str(Path(td) / "missing-prelink"),
                    "--cache",
                    str(Path(td) / "missing-cache"),
                    "--bundle",
                    str(bundle),
                ]
            )
            self.assertEqual(code, 3)
            self.assertFalse(bundle.exists())

    def test_build_candidate_origin_verdicts_and_max_end(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bundle, manifest = make_bundle(root, "baseline")
            digest = manifest["manifest_sha256"]
            for verdict, expected in (
                ("refuted", "skipped"),
                ("inconclusive", "skipped"),
            ):
                origin = root / f"origin-{verdict}.json"
                origin.write_text(
                    json.dumps(
                        {
                            "origin_verdict": verdict,
                            "exit_code": 0 if verdict == "refuted" else 4,
                            "base_sha": BASE_SHA,
                        }
                    )
                )
                with mock.patch.object(tc, "_gates", return_value=None):
                    result = tc.build_candidate(
                        "shift",
                        root / "work",
                        root / "prelink",
                        root / "cache",
                        root / f"bundle-{verdict}",
                        bundle,
                        origin,
                    )
                self.assertEqual(result["status"], expected, verdict)
                self.assertEqual(result.get("skip_reason"), "skipped-by-origin")
                self.assertEqual(result["exit_code"], 3)
                self.assertFalse((root / f"bundle-{verdict}").exists())
            for max_end, message in ((65, "exceeds 64"), (None, "max access end")):
                origin = root / f"origin-{max_end}.json"
                origin.write_text(
                    json.dumps(
                        {
                            "origin_verdict": "supported",
                            "exit_code": 0,
                            "max_end": max_end,
                            "bundle": {"manifest_sha256": digest},
                        }
                    )
                )
                with (
                    mock.patch.object(tc, "_gates", return_value=None),
                    self.assertRaisesRegex(tl.InputInvalid, message),
                ):
                    tc.build_candidate(
                        "reserve",
                        root / "work",
                        root / "prelink",
                        root / "cache",
                        root / "bundle-reserve",
                        bundle,
                        origin,
                    )
            bad = root / "origin-bad.json"
            bad.write_text(json.dumps({"origin_verdict": "unsupported"}))
            with (
                mock.patch.object(tc, "_gates", return_value=None),
                self.assertRaisesRegex(tl.InputInvalid, "valid verdict"),
            ):
                tc.build_candidate(
                    "rebuild",
                    root / "work",
                    root / "prelink",
                    root / "cache",
                    root / "bundle-rebuild",
                    bundle,
                    bad,
                )

    def test_boot_requires_prelink_and_cache(self):
        with tempfile.TemporaryDirectory() as td:
            bundle, _manifest = make_bundle(td, "baseline")
            for missing in ("prelink", "cache"):
                out = Path(td) / f"boot-{missing}.json"
                argv = [
                    "boot",
                    "--bundle",
                    str(bundle),
                    "--work",
                    str(Path(td) / "missing-work"),
                    "--repeat",
                    "2",
                    "--json",
                    str(out),
                ]
                if missing != "prelink":
                    argv += ["--prelink", str(Path(td) / "p")]
                if missing != "cache":
                    argv += ["--cache", str(Path(td) / "c")]
                with mock.patch.object(
                    tc.boot,
                    "launch",
                    side_effect=AssertionError("must not launch"),
                ):
                    code = tc.main(argv)
                self.assertEqual(code, 3)
                saved = json.loads(out.read_text())
                self.assertEqual(saved["status"], "not-run")
                self.assertEqual(saved["runs"], [])
                self.assertIn("--prelink", saved["reason"])
                self.assertIn("--cache", saved["reason"])

    def test_boot_gate_failure_never_launches(self):
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(td, "baseline")
            gate = {
                "schema_version": tl.SCHEMA,
                "stage": "boot",
                "status": "not-run",
                "exit_code": 3,
                "reason": "required inputs or environment unavailable: qemu",
                "missing": ["qemu"],
                "environment": tl.environment_record(),
                "inputs": {},
                "unverified": [],
            }
            with (
                mock.patch.object(tc, "_gate", return_value=gate),
                mock.patch.object(
                    tc.boot,
                    "launch",
                    side_effect=AssertionError("must not launch"),
                ),
            ):
                record = tc.boot_runs(
                    bundle,
                    Path(td) / "missing-work",
                    Path(td) / "missing-prelink",
                    Path(td) / "missing-cache",
                    True,
                    2,
                )
            self.assertEqual(record["status"], "not-run")
            self.assertEqual(record["exit_code"], 3)
            self.assertEqual(record["runs"], [])
            self.assertEqual(record["bundle_sha256"], manifest["manifest_sha256"])

    def test_boot_missing_bundle_exit_3(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "boot.json"
            code = tc.main(
                [
                    "boot",
                    "--bundle",
                    str(Path(td) / "missing-bundle"),
                    "--work",
                    str(Path(td) / "missing-work"),
                    "--prelink",
                    str(Path(td) / "missing-prelink"),
                    "--cache",
                    str(Path(td) / "missing-cache"),
                    "--repeat",
                    "2",
                    "--json",
                    str(out),
                ]
            )
            self.assertEqual(code, 3)
            saved = json.loads(out.read_text())
            self.assertEqual(saved["status"], "not-run")
            self.assertEqual(saved["runs"], [])

    def test_boot_repeat_below_two_is_usage_error(self):
        with tempfile.TemporaryDirectory() as td:
            bundle, _ = make_bundle(td, "baseline")
            with self.assertRaises(ValueError):
                tc.boot_runs(
                    bundle,
                    Path(td) / "missing-work",
                    Path(td) / "missing-prelink",
                    Path(td) / "missing-cache",
                    False,
                    1,
                )

    def test_default_off_parameters(self):
        sig = inspect.signature(boot.launch)
        self.assertIsNone(sig.parameters["observe"].default)
        self.assertIs(sig.parameters["tolerant"].default, False)
        self.assertIsNone(sig.parameters["status"].default)
        self.assertEqual(
            inspect.signature(boot.attach_observer).parameters["observer"].default, None
        )
        sig = inspect.signature(image4_boot.run)
        self.assertIsNone(sig.parameters["observer"].default)
        self.assertEqual(sig.parameters["extra_points"].default, ())
        self.assertEqual(sig.parameters["extra_events"].default, ())
        self.assertEqual(
            inspect.signature(image4_boot.checkpoints).parameters["extra"].default, ()
        )
        self.assertEqual(
            inspect.signature(image4_boot.summarize).parameters["extra_events"].default,
            (),
        )
        self.assertIsNone(
            inspect.signature(image4_collection.link).parameters["reuse"].default
        )
        self.assertIsNone(
            inspect.signature(image4_collection.prepare).parameters["reuse"].default
        )
        self.assertEqual(
            boot.attach_observer(["qemu"], None),
            ["qemu"],
        )
        record = image4_collection.reuse_filelist(["a.o", "b.o"], Path("."), None)
        self.assertEqual(record, ["a.o", "b.o"])
        self.assertEqual(boot.post_entry_deadline(10.0, True), 85.0)
        self.assertEqual(boot.post_entry_deadline(10.0, False), 18.0)
        self.assertEqual(tc.NORMAL_TIMEOUT, 180)
        self.assertEqual(tc.NORMAL_AFTER_ENTRY, 75)
        self.assertEqual(tc.OBSERVE_TIMEOUT, 900)


LOADED_VALUE = 0x1111111111111111


def ldr_unscaled(base_reg, disp, rt=0):
    return (
        (2 << 30)
        | (0b111 << 27)
        | (1 << 22)
        | ((disp & 0x1FF) << 12)
        | (base_reg << 5)
        | rt
    )


def gdb_packet(body):
    raw = body.encode()
    return b"$" + raw + b"#" + f"{sum(raw) & 0xFF:02x}".encode()


class FakeSocket:
    def __init__(self, chunks):
        self.chunks = list(chunks)
        self.sent = []
        self.timeout = None

    def recv(self, _size):
        return self.chunks.pop(0) if self.chunks else b""

    def sendall(self, data):
        self.sent.append(data)

    def settimeout(self, timeout):
        self.timeout = timeout

    def close(self):
        pass


class FakeProc:
    def __init__(self):
        read_out, write_out = os.pipe()
        os.close(write_out)
        read_err, write_err = os.pipe()
        os.close(write_err)
        self.stdout = os.fdopen(read_out, "rb", buffering=0)
        self.stderr = os.fdopen(read_err, "rb", buffering=0)
        self.killed = False

    def poll(self):
        return None

    def kill(self):
        self.killed = True

    def wait(self, timeout=None):
        return 0


class TrustcacheBootFlow(unittest.TestCase):
    def test_timing_limits_and_observe_wiring(self):
        for observe, expected_seconds, expected_after in (
            (False, 180, 75),
            (True, 900, 900),
        ):
            with tempfile.TemporaryDirectory() as td:
                bundle, manifest = make_bundle(td, "baseline")
                sy = {"__start": tc.VA, tl.SEARCH_SYMBOL: tc.VA + 0x2000}
                launched = []

                def fake_launch(
                    work, case, binary, watch, seconds, _launched=launched, **kwargs
                ):
                    kwargs["status"].update(
                        {
                            "started": True,
                            "elapsed_seconds": 1.5,
                            "timed_out": False,
                            "trace_limit": False,
                        }
                    )
                    _launched.append({"seconds": seconds, **kwargs})
                    return "serial", "trace", {}

                rules = {"rules": [], "by_name": {}, "abi": {}}
                built_rules = []

                def fake_build(*args, built_rules=built_rules, **kwargs):
                    built_rules.append(
                        kwargs.get("fault_rules", args[14] if len(args) > 14 else None)
                    )
                    return {"timing": {"launch_error": None}}

                with (
                    mock.patch.object(
                        tc,
                        "_gate",
                        return_value={"status": "ready", "exit_code": 0},
                    ),
                    mock.patch.object(
                        tc,
                        "_load_run_meta",
                        return_value=(Path("member"), b"binary"),
                    ),
                    mock.patch.object(
                        tc.boot,
                        "identify",
                        return_value=(
                            sy,
                            {"sha256": manifest["members"]["member_sha256"]},
                        ),
                    ),
                    mock.patch.object(tc, "fault_rules_for", return_value=rules),
                    mock.patch.object(tc.image4_boot, "checkpoints", return_value={}),
                    mock.patch.object(tc.image4_boot, "bank", return_value=None),
                    mock.patch.object(tc, "branch_return_sites", return_value=[]),
                    mock.patch.object(tc.boot, "launch", side_effect=fake_launch),
                    mock.patch.object(tc, "_build_run", side_effect=fake_build),
                ):
                    record = tc.boot_runs(
                        bundle,
                        Path(td) / "work",
                        Path(td) / "prelink",
                        Path(td) / "cache",
                        observe,
                        2,
                    )
                self.assertEqual(record["status"], "ok")
                self.assertEqual(len(launched), 2)
                self.assertEqual(built_rules, [rules, rules])
                self.assertEqual(
                    record["time_limits"]["mode"], "observed" if observe else "normal"
                )
                self.assertEqual(
                    record["time_limits"]["per_run_seconds"], expected_seconds
                )
                for call in launched:
                    self.assertEqual(call["seconds"], expected_seconds)
                    self.assertTrue(call["through_faults"])
                    self.assertTrue(call["tolerant"])
                    if observe:
                        self.assertIsInstance(call["observe"], tc.GdbStubObserver)
                    else:
                        self.assertIsNone(call["observe"])
                self.assertEqual(
                    launched[0]["status"]["after_entry_limit_seconds"],
                    expected_after,
                )

    def test_build_run_timeout_and_interrupted_observation(self):
        with tempfile.TemporaryDirectory() as td:
            manifest = make_bundle(td, "baseline")[1]
            watch = {tc.VA: "__start"}
            meta = {"extensions": EXTENSIONS, "early_amfi": True}
            run = tc._build_run(
                "baseline-normal-1",
                manifest,
                b"binary",
                watch,
                {"__start": tc.VA},
                meta,
                "",
                "",
                {
                    "started": False,
                    "timed_out": True,
                    "entry_timed_out": True,
                    "trace_limit": False,
                    "elapsed_seconds": 5.0,
                    "total_limit_seconds": 180,
                    "after_entry_limit_seconds": 75,
                },
                False,
                None,
                None,
                tc.VA + 0x3010,
                Path(td),
            )
            self.assertEqual(run["stop_class"], "timeout")
            self.assertTrue(run["timed_out"])
            self.assertEqual(run["events"], [])
            self.assertFalse(run["trace_manifest"]["window_complete"])
            self.assertEqual(run["timing"]["total_limit_seconds"], 180)
            self.assertEqual(run["timing"]["after_entry_limit_seconds"], 75)
            raw = {
                "read_only": True,
                "guest_writes": [],
                "instrumentation": "gdbstub-breakpoint-watchpoint",
                "window": {
                    "start": None,
                    "end": "interrupted",
                    "complete": False,
                    "gaps": ["observation window incomplete"],
                },
                "samples": [],
                "timed_out": False,
                "interrupted": "gdbstub connection failed",
                "trace_limit": False,
                "time_limit_seconds": 900,
                "elapsed_seconds": 0.1,
                "packets": [],
            }
            observer = SimpleNamespace(raw=raw)
            run2 = tc._build_run(
                "baseline-observed-1",
                manifest,
                b"binary",
                watch,
                {"__start": tc.VA},
                meta,
                "",
                "",
                {
                    "started": False,
                    "timed_out": False,
                    "trace_limit": False,
                    "elapsed_seconds": 0.1,
                    "total_limit_seconds": 900,
                    "after_entry_limit_seconds": 900,
                },
                True,
                observer,
                None,
                tc.VA + 0x3010,
                Path(td),
            )
            self.assertFalse(run2["observation"]["window_complete"])
            self.assertEqual(run2["stop_class"], "unclassified")
            self.assertFalse(run2["trace_manifest"]["window_complete"])
            self.assertEqual(run2["timing"]["total_limit_seconds"], 900)

    def test_normal_ref_binds_sibling_baseline(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            result = {"bundle_sha256": "ab" * 32, "status": "ok"}
            observed = root / "baseline-observed.json"
            self.assertIsNone(tc.normal_ref(observed, result))
            raw = json.dumps(
                {
                    "kind": "trustcache_runs",
                    "mode": "normal",
                    "bundle_sha256": "ab" * 32,
                    "runs": [
                        {"run_id": "baseline-normal-1"},
                        {"run_id": "baseline-normal-2"},
                    ],
                }
            ).encode()
            (root / "baseline.json").write_bytes(raw)
            ref = tc.normal_ref(observed, result)
            self.assertEqual(ref["file"], "baseline.json")
            self.assertEqual(ref["sha256"], tl.sha256_hex(raw))
            self.assertEqual(ref["bundle_sha256"], "ab" * 32)
            self.assertEqual(ref["run_ids"], ["baseline-normal-1", "baseline-normal-2"])
            self.assertIsNone(tc.normal_ref(observed, {"bundle_sha256": "cd" * 32}))

    def test_observer_events_are_observation_only(self):
        raw = {
            "samples": [
                {"kind": "breakpoint", "pc": tc.VA + 8},
                {"kind": "watch", "pc": tc.VA + 0x10},
                {"kind": "load-static", "pc": tc.VA + 0x18},
            ]
        }
        events = tc.observer_events(raw)
        self.assertEqual([e["kind"] for e in events], ["observation"] * 3)
        self.assertEqual(events[1]["symbol"], "observer.watch")
        self.assertTrue(all(e["observer_only"] is True for e in events))
        self.assertEqual(events[0]["offset"], 8)

    def test_build_run_stops_evidence_at_first_panic(self):
        with tempfile.TemporaryDirectory() as td:
            manifest = make_bundle(td, "baseline")[1]
            watch = {tc.VA: "__start"}
            meta = {"extensions": EXTENSIONS, "early_amfi": True}
            binary = bytearray(0x2100)
            struct.pack_into("<I", binary, 0x2020, 0x39402668)
            value = 0x33000000
            first = (
                "Taking exception 4 [Data Abort] on CPU 0\n"
                "...with ESR 0x25/0x96000005\n"
                f"...with FAR 0x{value + 9:x}\n"
                "...with SPSR 0x200003c4\n"
                f"...with ELR 0x{tc.VA + 0x2020:x}\n"
            )
            panic_pos = len(first) + 5
            trace = (
                first
                + "x" * 5
                + "Taking exception 1 [Undefined Instruction] on CPU 0\n"
                "...with ESR 0x0/0x2000000\n"
                "...with SPSR 0x604013c4\n"
                "...with ELR 0xfffffff0090ddea0\n"
            )
            rows = [
                ("__start", {"X00": 0x4B30C488}, 0),
                ("vector-0", {"X19": value, "X30": 0}, 1),
                ("_sleh_synchronous", {"X19": 0}, 2),
                ("_panic", {"X00": 0}, panic_pos),
                ("vector-0", {"X19": 0}, panic_pos + 10),
                ("_sleh_synchronous", {"X19": 0}, panic_pos + 20),
            ]
            status = {
                "started": True,
                "timed_out": False,
                "trace_limit": False,
                "elapsed_seconds": 1.0,
                "total_limit_seconds": 180,
                "after_entry_limit_seconds": 75,
            }
            with mock.patch.object(tc.boot, "read_frames", return_value=(rows, tc.VA)):
                run = tc._build_run(
                    "baseline-normal-1",
                    manifest,
                    bytes(binary),
                    watch,
                    {"__start": tc.VA},
                    meta,
                    "serial",
                    trace,
                    status,
                    False,
                    None,
                    None,
                    tc.VA + 0x3010,
                    Path(td),
                )
            self.assertEqual(run["stop_class"], "same-fault")
            exception = next(e for e in run["events"] if e["kind"] == "exception")
            self.assertTrue(exception["old_access"])
            self.assertEqual(exception["fault_base"], value)
            self.assertEqual(exception["far_minus_base"], 9)
            sleh = [
                e
                for e in run["events"]
                if e["kind"] == "entry" and e["symbol"] == "_sleh_synchronous"
            ]
            self.assertEqual(len(sleh), 1)
            self.assertEqual(run["events"][-1]["kind"], "panic")

    def _real_shape(self, manifest, *, module_value=LOADED_VALUE, bad_caller=False):
        binary = bytearray(0x2100)
        struct.pack_into("<I", binary, 0x2020, ldr_unscaled(19, 9))
        watch = {
            tc.VA + 0x3000: "image4.return",
            tc.VA + 0x3004: "amfi.return",
            tc.VA + 0x3020: "module.return",
            tc.VA + 0x150: "_trust_cache_runtime_init",
            tc.VA + 0x160: "_load_static_trust_cache",
            tc.VA + 0x2000: tl.SEARCH_SYMBOL,
            tc.VA + 0x900: "outer.return",
            tc.VA + 0x999: "_panic",
        }
        module_return = tc.VA + 0x3020
        rows = [
            (
                "com.apple.driver.AppleMobileFileIntegrity",
                {"X30": module_return, "X01": 0},
                0,
            ),
            (
                "module.return",
                {"X30": 0 if bad_caller else module_return, "X00": 0},
                1,
            ),
            (
                "_img4_interface_register",
                {"X00": tc.VA + 0x3010, "X30": tc.VA + 0x3000},
                2,
            ),
            ("image4.return", {"X00": 0}, 3),
            (
                "_amfi_interface_register",
                {"X00": tc.VA + 0x3014, "X30": tc.VA + 0x3004},
                4,
            ),
            ("amfi.return", {"X00": 0}, 5),
            ("_trust_cache_runtime_init", {"X30": tc.VA + 0x900}, 6),
            ("_load_static_trust_cache", {"X30": tc.VA + 0x950}, 7),
            (tl.SEARCH_SYMBOL, {"X30": tc.VA + 0x960}, 8),
            ("vector-0", {"X19": module_value}, 9),
            ("_panic", {"X00": 0}, 10),
        ]
        meta = {"extensions": EXTENSIONS, "early_amfi": True}
        trace_info = tc.trace_events(
            rows, watch, bytes(binary), {}, meta, manifest, manifest["symbols"]
        )
        fault = {
            "esr": 0x96000005,
            "far": LOADED_VALUE + 9,
            "elr": tc.VA + 0x2020,
        }
        stop = tc.stop_events(
            "static-cache-search-fault",
            fault,
            rows,
            bytes(binary),
            manifest["symbols"],
        )
        events = trace_info["events"] + stop
        for index, event in enumerate(events):
            event["seq"] = index
        return events, trace_info, watch, bytes(binary), rows

    def test_real_shape_events_to_first_stop(self):
        with tempfile.TemporaryDirectory() as td:
            manifest = make_bundle(td, "baseline")[1]
            events, info, _watch, _binary, _rows = self._real_shape(manifest)
            kinds = {event["kind"] for event in events}
            self.assertTrue(
                {
                    "module_entry",
                    "module_return",
                    "entry",
                    "return",
                    "exception",
                    "panic",
                }
                <= kinds
            )
            module_entry = next(
                event for event in events if event["kind"] == "module_entry"
            )
            self.assertTrue(module_entry["caller_ok"])
            self.assertTrue(module_entry["arg_ok"])
            module_return = next(
                event for event in events if event["kind"] == "module_return"
            )
            self.assertTrue(module_return["target"])
            self.assertEqual(module_return["tcreturn"], 0)
            self.assertTrue(module_return["decoded"])
            self.assertTrue(module_return["caller_ok"])
            image4 = next(
                event
                for event in events
                if event["symbol"] == "_img4_interface_register"
            )
            self.assertTrue(image4["caller_ok"] and image4["arg_ok"])
            exception = next(event for event in events if event["kind"] == "exception")
            self.assertTrue(exception["old_access"])
            self.assertEqual(exception["far_minus_base"], 9)
            self.assertEqual(exception["esr"], "0x96000005")
            self.assertEqual(exception["offset"], tl.FAULT_OFFSET)
            run = {
                "events": events,
                "cache": {"source": "placeholder", "length": 24, "module_count": 1},
                "timed_out": False,
                "conflicts": False,
            }
            result = tc.classify_stop(run)
            self.assertEqual(result["stop_class"], "same-fault")
            self.assertEqual(result["next_stop"]["kind"], "panic")
            self.assertEqual(result["target_tc_return"], 0)
            self.assertFalse(result["outer_returned"])
            self.assertFalse(result["registered_only"])
            self.assertEqual(
                info["results"]["com.apple.driver.AppleMobileFileIntegrity"], 0
            )
            bad_events, _info, *_ = self._real_shape(
                manifest, module_value=LOADED_VALUE + 1
            )
            bad = tc.classify_stop(
                {
                    "events": bad_events,
                    "cache": {"source": "placeholder", "length": 24, "module_count": 1},
                    "timed_out": False,
                    "conflicts": False,
                }
            )
            self.assertEqual(bad["stop_class"], "other-fault")
            bad_caller_events, *_ = self._real_shape(manifest, bad_caller=True)
            self.assertFalse(
                next(
                    event
                    for event in bad_caller_events
                    if event["kind"] == "module_return"
                )["caller_ok"]
            )

    def test_outer_return_and_module_loaded_events(self):
        with tempfile.TemporaryDirectory() as td:
            manifest = make_bundle(td, "baseline")[1]
            binary = bytes(0x1000)
            watch = {
                tc.VA + 0x160: "_load_static_trust_cache",
                tc.VA + 0x3020: "module.return",
                tc.VA + 0x900: "outer.return",
                tc.VA + 0x3010: "com.apple.driver.AppleMobileFileIntegrity",
            }
            meta = {"extensions": EXTENSIONS, "early_amfi": True}
            rows = [
                (
                    "com.apple.driver.AppleMobileFileIntegrity",
                    {"X30": tc.VA + 0x3020, "X01": 0},
                    0,
                ),
                ("module.return", {"X30": tc.VA + 0x3020, "X00": 0}, 1),
                ("_load_static_trust_cache", {"X30": tc.VA + 0x900}, 2),
                ("outer.return", {"X30": tc.VA + 0x920}, 3),
            ]
            info = tc.trace_events(
                rows, watch, binary, {}, meta, manifest, manifest["symbols"]
            )
            events = info["events"]
            for index, event in enumerate(events):
                event["seq"] = index
            self.assertIn("outer_return", {event["kind"] for event in events})
            result = tc.classify_stop(
                {
                    "events": events,
                    "cache": {"source": "placeholder", "length": 24, "module_count": 1},
                    "timed_out": False,
                    "conflicts": False,
                }
            )
            self.assertEqual(result["stop_class"], "module-loaded")
            self.assertTrue(result["outer_returned"])
            self.assertTrue(result["registered_only"])
            self.assertEqual(result["wording"], "模块已解析登记")

    def test_observation_evidence_unknown_and_audit_inconclusive(self):
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(td, "baseline")
            raw = {
                "read_only": True,
                "guest_writes": [],
                "instrumentation": "gdbstub-breakpoint-watchpoint",
                "window": {
                    "start": None,
                    "end": "incomplete",
                    "complete": False,
                    "gaps": ["observation window incomplete"],
                },
                "samples": [],
                "timed_out": False,
                "interrupted": "gdbstub closed",
                "trace_limit": False,
                "time_limit_seconds": 900,
                "elapsed_seconds": 1.0,
                "packets": [],
            }
            evidence, in_bounds = tc.observation_evidence(
                manifest, raw, {}, None, [], b"", None, 2, False
            )
            self.assertFalse(evidence["window_complete"])
            self.assertIsNone(in_bounds)
            self.assertIsNone(evidence["E2"]["mutableRT"])
            self.assertNotIn("init_slice", evidence["E4"])
            self.assertEqual(evidence["E5"], {})
            self.assertTrue(evidence["coverage"]["truncated"])

            def mutate(observed):
                for run in observed["runs"]:
                    run["observation"] = copy.deepcopy(evidence)

            record = audit_pair(td, manifest, bundle, mutate_obs=mutate)
            self.assertEqual(record["exit_code"], 4)
            self.assertEqual(record["origin_verdict"], "inconclusive")
            for reason in ("pointer-mismatch", "load-unknown", "coverage-gap"):
                self.assertIn(reason, record["reasons"])
            self.assertNotEqual(record["origin_verdict"], "supported")
            self.assertNotEqual(record["origin_verdict"], "refuted")
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(td, "baseline")

            def timeout_mutate(observed):
                for run in observed["runs"]:
                    run.pop("observation", None)
                    run["timed_out"] = True
                    run["stop_class"] = "timeout"

            record = audit_pair(td, manifest, bundle, mutate_obs=timeout_mutate)
            self.assertEqual(record["exit_code"], 4)
            self.assertNotIn(record["origin_verdict"], ("supported", "refuted"))

    def test_observation_evidence_builds_e2_to_e5(self):
        with tempfile.TemporaryDirectory() as td:
            bundle, manifest = make_bundle(td, "baseline")
            value = 0x11223344
            binary = bytearray(0x2100)
            struct.pack_into("<I", binary, 0x2020, ldr_unscaled(19, 9, rt=0))
            init = {
                "kind": "load-static",
                "pc": tc.VA + 0x160,
                "mutableRT": tc.VA + 0x1000,
                "lock_bytes": (value.to_bytes(4, "little") + b"\0" * 12).hex(),
            }
            watch = {
                "kind": "watch",
                "pc": tc.VA + 0x2100,
                "opcode": ldr_unscaled(1, 8, rt=2),
                "base_abs": tc.VA + 0x1000,
                "disp": 8,
                "width": 4,
                "A_rel": 0x1008,
                "w": 4,
                "index": 0,
                "read_bytes": value.to_bytes(4, "little").hex(),
                "value": value,
            }
            raw = {
                "read_only": True,
                "guest_writes": [],
                "instrumentation": "gdbstub-breakpoint-watchpoint",
                "window": {
                    "start": "reset",
                    "end": "panic",
                    "complete": True,
                    "gaps": [],
                },
                "samples": [init, watch],
                "timed_out": False,
                "interrupted": None,
                "trace_limit": False,
                "time_limit_seconds": 900,
                "elapsed_seconds": 1.2,
                "packets": ["?", "g", "m", "Z0", "Z3", "c"],
            }
            rows = [("vector-0", {"X19": value}, 0)]
            fault = {"esr": 0x96000005, "far": value + 9, "elr": tc.VA + 0x2020}
            evidence, in_bounds = tc.observation_evidence(
                manifest,
                raw,
                {id(init): 5, id(watch): 6},
                fault,
                rows,
                bytes(binary),
                7,
                8,
                True,
            )
            self.assertTrue(evidence["window_complete"])
            self.assertFalse(in_bounds)
            self.assertEqual(evidence["E2"]["S"], 0x1000)
            self.assertEqual(evidence["E2"]["mutableRT"], 0x1000)
            self.assertEqual(evidence["E3"]["A"], 0x1008)
            self.assertEqual(evidence["E3"]["w"], 4)
            self.assertEqual(evidence["E3"]["value"], value)
            self.assertEqual(evidence["E3"]["seq"], 6)
            self.assertEqual(evidence["E4"]["L"], 0x1008)
            self.assertEqual(evidence["E4"]["lock_size"], 16)
            self.assertEqual(evidence["E4"]["init_seq"], 5)
            self.assertEqual(evidence["E4"]["read_seq"], 6)
            self.assertEqual(
                evidence["E4"]["read_slice"], value.to_bytes(4, "little").hex()
            )
            self.assertEqual(
                evidence["E4"]["init_slice"], value.to_bytes(4, "little").hex()
            )
            self.assertEqual(len(evidence["E5"]["flow"]), 2)
            self.assertEqual(evidence["E5"]["FAR"], value + 9)
            self.assertEqual(evidence["coverage"]["accesses"][0]["A"], 0x1008)

            def mutate(observed):
                for run in observed["runs"]:
                    run["observation"] = copy.deepcopy(evidence)

            record = audit_pair(td, manifest, bundle, mutate_obs=mutate)
            self.assertEqual(record["exit_code"], 0, record)
            self.assertEqual(record["origin_verdict"], "supported")
            for key in ("E1", "E2", "E3", "E4", "E5", "E6"):
                self.assertEqual(record[key]["status"], "pass", key)

    def test_observer_protocol_guards_and_interruption(self):
        with tempfile.TemporaryDirectory() as td:
            manifest = make_bundle(td, "baseline")[1]
            observer = tc.GdbStubObserver(manifest)
            cmd = observer.attach(["qemu-system-aarch64"])
            self.assertEqual(cmd[0], "qemu-system-aarch64")
            self.assertIn("-gdb", cmd)
            self.assertIn("-S", cmd)
            self.assertTrue(cmd[cmd.index("-gdb") + 1].startswith("tcp:127.0.0.1:"))
            sock = FakeSocket([b"+" + gdb_packet("OK")])
            observer.sock = sock
            self.assertEqual(observer._send("?"), "OK")
            self.assertIn(b"$?#3f", sock.sent)
            self.assertIn("s", tc.GdbStubObserver.READ_ONLY_PACKETS)
            self.assertNotIn("s", tc.GdbStubObserver.WRITE_PACKETS)
            stepping = FakeSocket([gdb_packet("OK")])
            observer.sock = stepping
            self.assertEqual(observer._send("s"), "OK")
            self.assertIn(b"$s#73", stepping.sent)
            for bad in ("M0,4:00000000", "X0,4:", "P0=1", "G00", "vFlashDone"):
                fresh = FakeSocket([gdb_packet("OK")])
                observer.sock = fresh
                with self.assertRaises(tc.ObservationIncomplete):
                    observer._send(bad)
                self.assertEqual(fresh.sent, [])
            observer.sock = FakeSocket([gdb_packet("00112233")])
            self.assertEqual(observer.read_memory(0x1000, 4), b"\x00\x11\x22\x33")
            observer.sock = FakeSocket([gdb_packet("E01")])
            with self.assertRaises(tc.ObservationIncomplete):
                observer.read_memory(0x1000, 4)
            observer.sock = FakeSocket([b"$OK#00"])
            with self.assertRaises(tc.ObservationIncomplete):
                observer._send("?")
            observer.sock = FakeSocket([])
            with self.assertRaises(tc.ObservationIncomplete):
                observer._send("?")
            observer.sock = FakeSocket([b"$OK#9"])
            with self.assertRaises(tc.ObservationIncomplete):
                observer._send("?")
            interrupted = tc.GdbStubObserver(manifest)

            def no_process(cmd, filt):
                return FakeProc()

            def no_socket(deadline):
                raise tc.ObservationIncomplete("gdbstub connection failed")

            interrupted._open_process = no_process
            interrupted._open_socket = no_socket
            status = {}
            _boot, _trace, raw = interrupted.capture(
                ["qemu"],
                {tc.VA: "__start"},
                5,
                tolerant=True,
                status=status,
            )
            self.assertFalse(raw["window"]["complete"])
            self.assertEqual(raw["interrupted"], "gdbstub connection failed")
            self.assertEqual(
                status["observer_interrupted"], "gdbstub connection failed"
            )
            self.assertFalse(status["timed_out"])
            strict = tc.GdbStubObserver(manifest)
            strict._open_process = no_process
            strict._open_socket = no_socket
            with self.assertRaisesRegex(
                tc.ObservationIncomplete, "gdbstub connection failed"
            ):
                strict.capture(["qemu"], {tc.VA: "__start"}, 5, tolerant=False)

    def test_observer_steps_over_breakpoint_and_watchpoint(self):
        with tempfile.TemporaryDirectory() as td:
            manifest = make_bundle(td, "baseline")[1]
            lock = tc.VA + 0x1008
            regs = bytearray(264)
            struct.pack_into("<Q", regs, 32 * 8, tc.VA + 0x104)
            regs_reply = gdb_packet(regs.hex())
            observer = tc.GdbStubObserver(manifest)
            observer.no_ack = True
            observer.breakpoint_names = {tc.VA + 0x104: "__start"}
            observer.read_watchpoints = [(lock, 8)]
            observer.deadline = None
            observer.sock = FakeSocket([regs_reply])
            action, pc, watch_address = observer._handle_stop("T05thread:1;", None)
            self.assertEqual(action, "step")
            self.assertEqual(pc, tc.VA + 0x104)
            self.assertIsNone(watch_address)
            self.assertEqual(observer.samples[-1]["kind"], "breakpoint")

            sock = FakeSocket(
                [gdb_packet("OK"), gdb_packet("T05"), regs_reply, gdb_packet("OK")]
            )
            observer.sock = sock
            self.assertFalse(observer._step_over(tc.VA + 0x104))
            sent = b"".join(sock.sent).decode()
            self.assertIn(f"z0,{tc.VA + 0x104:x},4", sent)
            self.assertIn("$s#73", sent)
            self.assertIn(f"Z0,{tc.VA + 0x104:x},4", sent)

            observer.sock = FakeSocket([regs_reply])
            with mock.patch.object(observer, "_record_watch") as record:
                action, pc, watch_address = observer._handle_stop(
                    f"T05watch:{lock:x};thread:1;", None
                )
            record.assert_called_once()
            self.assertEqual(action, "step")
            self.assertEqual(watch_address, lock)

            sock = FakeSocket(
                [
                    gdb_packet("OK"),
                    gdb_packet("OK"),
                    gdb_packet("T05"),
                    regs_reply,
                    gdb_packet("OK"),
                    gdb_packet("OK"),
                ]
            )
            observer.sock = sock
            self.assertFalse(observer._step_over(tc.VA + 0x104, lock))
            sent = b"".join(sock.sent).decode()
            self.assertIn(f"z3,{lock:x},8", sent)
            self.assertIn(f"Z3,{lock:x},8", sent)

    def test_observer_step_over_stops_on_panic(self):
        with tempfile.TemporaryDirectory() as td:
            manifest = make_bundle(td, "baseline")[1]
            regs = bytearray(264)
            struct.pack_into("<Q", regs, 32 * 8, tc.VA + 0x2000)
            reply = gdb_packet(regs.hex())
            observer = tc.GdbStubObserver(manifest)
            observer.no_ack = True
            observer.breakpoint_names = {
                tc.VA + 0x104: "__start",
                tc.VA + 0x2000: "_panic",
            }
            observer.deadline = None
            observer.sock = FakeSocket(
                [gdb_packet("OK"), gdb_packet("T05"), reply, gdb_packet("OK")]
            )
            self.assertTrue(observer._step_over(tc.VA + 0x104))
            self.assertTrue(observer.stopped_cleanly)
            self.assertEqual(observer.samples[-1]["kind"], "panic")


IMAGE4 = "com.apple.security.AppleImage4"
AMFI = "com.apple.driver.AppleMobileFileIntegrity"
LEGACY_OUTER = 0x1500
LEGACY_SEARCH = 0x2000
LEGACY_SEARCH_SITE = 0x2020
LEGACY_IOKIT = 0x1100
LEGACY_IOKIT_SITE = 0x1120
LEGACY_PANIC_TEXT = 0x1400
LEGACY_INTERFACE = 0x3010
LEGACY_AMFI_INTERFACE = 0x3014
LEGACY_IMAGE_RETURN = 0x3000
LEGACY_AMFI_RETURN = 0x3004
LEGACY_MODULE_RETURN = 0x1014
LEGACY_PANIC_ROW = 0x999


def legacy_image(panic_text=None, drop=(), duplicate=False):
    sections = [("__TEXT_EXEC", "__text", 0x1000, 0x2000)]
    symbols = [
        ("_load_static_trust_cache", LEGACY_OUTER, 1),
        ("_searchChainForUUID", LEGACY_SEARCH, 1),
        ("_PE_init_iokit", LEGACY_IOKIT, 1),
    ]
    for name in drop:
        symbols = [item for item in symbols if item[0] != name]
    if duplicate:
        symbols.append(("_searchChainForUUID", LEGACY_SEARCH + 0x40, 1))
    words = [
        (LEGACY_SEARCH_SITE, evidence_fixture.SEARCH_OPCODE),
        (LEGACY_IOKIT_SITE, evidence_fixture.IOKIT_OPCODE),
    ]
    starts = [LEGACY_IOKIT, LEGACY_OUTER, LEGACY_SEARCH]
    image = bytearray(evidence_fixture.build_macho(sections, symbols, starts, words))
    if panic_text is not None:
        image[LEGACY_PANIC_TEXT : LEGACY_PANIC_TEXT + len(panic_text)] = panic_text
    return bytes(image)


def legacy_probe(esr="0x96000005", instruction=None):
    return {
        "schema": "trustcache-return-abi-1",
        "layout": evidence_fixture.PROBE["layout"],
        "error_table": dict(tl.SHARED_TABLE)
        if hasattr(tl, "SHARED_TABLE")
        else {
            "00": "Success",
            "01": "Error",
            "20": "Overflow",
            "21": "Unsupported",
            "22": "InvalidModule",
        },
        "cache_types": ["0", "1", "2"],
        "fault_sites": [
            {
                "name": "null-iokit-node",
                "symbol": None,
                "site_rel": LEGACY_IOKIT_SITE,
                "instruction": f"{evidence_fixture.IOKIT_OPCODE:08x}",
                "esr": "0x96000005",
                "access": "read",
                "far_rule": "null",
                "requires_events": [],
            },
            {
                "name": "static-cache-search-fault",
                "symbol": None,
                "site_rel": LEGACY_SEARCH_SITE,
                "instruction": instruction or f"{evidence_fixture.SEARCH_OPCODE:08x}",
                "esr": esr,
                "access": "read",
                "far_rule": "effective",
                "requires_events": ["amfi.return", "_load_static_trust_cache"],
            },
        ],
    }


LEGACY_SYMBOLS = {
    "_load_static_trust_cache": tc.VA + LEGACY_OUTER,
    "_searchChainForUUID": tc.VA + LEGACY_SEARCH,
    "_PE_init_iokit": tc.VA + LEGACY_IOKIT,
}


def legacy_anchors(binary=None, symbols=None, probe=None):
    """Fault anchors a fixed-cache build would record in the metadata (BR-14)."""
    binary = legacy_image() if binary is None else binary
    symbols = LEGACY_SYMBOLS if symbols is None else symbols
    probe = legacy_probe() if probe is None else probe
    rules = tc.boot_evidence.resolve_fault_rules(binary, symbols, probe)
    anchors = {}
    for rule in rules["rules"]:
        anchors[rule["name"]] = {
            "owner": "kernel",
            "component": "com.apple.kernel",
            "function": rule["function"],
            "start_rel": rule["start_rel"],
            "end_rel": rule["end_rel"],
            "bound_source": rule["bound_source"],
            "offset_rel": rule["offset_rel"],
            "site_rel": rule["site_rel"],
            "section": "__text",
        }
    return anchors


def legacy_rows(tail, panic_row=True):
    names = [
        *boot.POINTS[:5],
        "_PE_set_kc_header",
        "_OSRuntimeSignStructorsInFileset",
    ]
    rows = []
    for index, name in enumerate(names):
        regs = {"X00": 0, "X01": 0, "X02": 0, "X30": 0}
        if index == 5:
            regs.update({"X01": tc.VA, "X02": 0})
        rows.append((name, regs, 0))
    rows.extend(tail)
    return rows


def legacy_registration_rows(interface, amfi_interface, positions):
    callback = tc.VA + LEGACY_MODULE_RETURN
    registration = tc.VA + LEGACY_IMAGE_RETURN
    amfi_return = tc.VA + LEGACY_AMFI_RETURN
    return [
        (IMAGE4, {"X30": callback, "X00": 1, "X01": 0, "X02": 0}, positions),
        (
            "_img4_interface_register",
            {"X30": registration, "X00": interface, "X01": 0, "X02": 0},
            positions,
        ),
        ("image4.return", {"X00": 0, "X30": 0}, positions),
        ("module.return", {"X30": callback, "X00": 0}, positions),
        (AMFI, {"X30": callback, "X00": 0, "X01": 0, "X02": 0}, positions),
        ("module.return", {"X30": callback, "X00": 0}, positions),
        ("amfi_policy", {"X30": 0, "X00": 0}, positions),
        (
            "_amfi_interface_register",
            {"X30": amfi_return, "X00": amfi_interface, "X01": 0, "X02": 0},
            positions,
        ),
        ("amfi.return", {"X00": 0, "X30": 0}, positions),
        ("_load_static_trust_cache", {"X00": 0, "X30": 0}, positions),
    ]


def legacy_watch():
    return {
        tc.VA + LEGACY_IMAGE_RETURN: "image4.return",
        tc.VA + LEGACY_AMFI_RETURN: "amfi.return",
        tc.VA + LEGACY_MODULE_RETURN: "module.return",
        tc.VA + LEGACY_PANIC_ROW: "_panic",
        tc.VA + 0x1A00: "initWithInfo.return",
    }


def legacy_fault_trace(elr, far, esr=0x96000005):
    return (
        "Taking exception 4 [Data Abort] on CPU 0\n"
        f"...with ESR 0x25/{esr:#x}\n"
        f"...with FAR {far:#x}\n"
        "...with SPSR 0x200003c4\n"
        f"...with ELR {elr:#x}\n"
    )


class LegacyEntry(unittest.TestCase):
    """AC-R3-08 to AC-R3-12: legacy entries share the resolved fault rules."""

    def setUp(self):
        self.image = legacy_image()
        self.probe = legacy_probe()

    def _prepare(self, meta, binary, points, member_path, interface):
        return (member_path, (binary, points, interface, meta))

    def _run_image4_cli(
        self, td, *, meta, binary, trace, rows, watch, patched_launch=None
    ):
        launches = []
        report = Path(td) / "report.json"

        def fake_launch(work, case, binary_bytes, watch_map, seconds, **kwargs):
            launches.append(case)
            if patched_launch is not None:
                patched_launch(launches, kwargs)
            return "serial-ok", trace, {}

        member = Path(td) / "member.macho"
        member.write_bytes(binary)
        with (
            mock.patch.object(
                image4_boot.image4_collection,
                "prepare",
                return_value=self._prepare(meta, binary, watch, member, tc.VA + 0x1500),
            ),
            mock.patch.object(
                image4_boot.boot,
                "identify",
                return_value=(LEGACY_SYMBOLS, {"sha256": meta["member_sha256"]}),
            ),
            mock.patch.object(image4_boot.boot, "launch", side_effect=fake_launch),
            mock.patch.object(
                image4_boot.boot, "read_frames", return_value=(rows, tc.VA)
            ),
            mock.patch.object(image4_boot, "bank", return_value=None),
            mock.patch.object(image4_boot, "checkpoints", return_value=watch),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            code = image4_boot.main(
                [
                    "--work",
                    str(Path(td) / "work"),
                    "--prelink",
                    str(Path(td) / "prelink"),
                    "--cache",
                    str(Path(td) / "cache"),
                    "--stage",
                    "model",
                    "--json",
                    str(report),
                ]
            )
        return code, report, launches

    def _meta(self, binary, **overrides):
        meta = {
            "extensions": [IMAGE4, AMFI],
            "early_amfi": True,
            "amfi_interface_rel": LEGACY_AMFI_INTERFACE - 0x2900,
            "member_sha256": tl.sha256_hex(binary),
            "return_abi": self.probe,
            "fault_anchors": legacy_anchors(),
        }
        meta.update(overrides)
        return meta

    def test_image4_cli_static_cache_search_fault(self):
        with tempfile.TemporaryDirectory() as td:
            trace = legacy_fault_trace(tc.VA + LEGACY_SEARCH_SITE, 0x4009)
            rows = legacy_rows(
                [
                    *legacy_registration_rows(
                        tc.VA + 0x1500, tc.VA + LEGACY_AMFI_INTERFACE, 1
                    ),
                    ("vector-0", {"X19": 0x4000}, len(trace)),
                    ("_panic", {"X00": 0}, len(trace)),
                ]
            )
            binary = legacy_image()
            meta = self._meta(binary)
            meta["amfi_interface_rel"] = LEGACY_AMFI_INTERFACE
            code, report, launches = self._run_image4_cli(
                td,
                meta=meta,
                binary=binary,
                trace=trace,
                rows=rows,
                watch=legacy_watch(),
            )
            self.assertEqual(code, 0)
            self.assertEqual(len(launches), 1)
            data = json.loads(report.read_text())
            self.assertEqual(
                data["observations"][0]["stop"], "static-cache-search-fault"
            )

    def test_image4_cli_guard_panics_and_early_model(self):
        formats = {
            b'"AMFI: no /model device tree node!" @%s:%d': "missing-model",
            b'"AMFI: no protected-data-access device tree node!" @%s:%d': "missing-protected-data-access",
            b"panic: failed to get product node": "missing-product",
            b"panic: failed to get manifest properties": "missing-manifest-properties",
            b"IONVRAMCHRPHandler creation failed\n @%s:%d": "missing-chrp",
            b"panic: non-sensical crypto hash method: %s": "missing-hash-method",
            b"amfi interface not available @%s:%d": "missing-amfi",
            b"image4 interface not available @%s:%d": "missing-image4",
        }
        for text, expected in formats.items():
            with tempfile.TemporaryDirectory() as td:
                binary = legacy_image(panic_text=text)
                row = ("_panic", {"X00": tc.VA + LEGACY_PANIC_TEXT}, len(""))
                rows = legacy_rows([row])
                meta = self._meta(binary)
                meta["amfi_interface_rel"] = LEGACY_AMFI_INTERFACE
                code, report, _ = self._run_image4_cli(
                    td,
                    meta=meta,
                    binary=binary,
                    trace="",
                    rows=rows,
                    watch=legacy_watch(),
                )
                self.assertEqual(code, 0, expected)
                data = json.loads(report.read_text())
                self.assertEqual(data["observations"][0]["stop"], expected)

    def test_watch_tail_positions_allow_panic_text(self):
        # panic rows must not be cut by the fault trace window
        binary = legacy_image(panic_text=b"panic: failed to get product node")
        rows = legacy_rows([("_panic", {"X00": tc.VA + LEGACY_PANIC_TEXT}, 10)])
        result = image4_boot.summarize(
            rows,
            legacy_watch(),
            binary,
            tc.VA + 0x1500,
            {
                "extensions": [IMAGE4, AMFI],
                "early_amfi": True,
                "amfi_interface_rel": LEGACY_AMFI_INTERFACE,
            },
            "",
        )
        self.assertEqual(result["stop"], "missing-product")

    def test_direct_summarize_without_rules_is_unclassified(self):
        binary = legacy_image()
        questions = [
            (tc.VA + LEGACY_SEARCH_SITE, 0x4009, 0x4000),
            (tc.VA + LEGACY_IOKIT_SITE, 0, 0),
        ]
        for elr, far, base in questions:
            trace = legacy_fault_trace(elr, far)
            regs = {"X19": base} if base else {"X00": 0}
            rows = legacy_rows(
                [
                    *legacy_registration_rows(
                        tc.VA + 0x1500, tc.VA + LEGACY_AMFI_INTERFACE, 1
                    ),
                    ("vector-0", regs, len(trace)),
                    ("_panic", {"X00": 0}, len(trace)),
                ]
            )
            with self.assertRaisesRegex(ValueError, "unclassified stop"):
                image4_boot.summarize(
                    rows,
                    legacy_watch(),
                    binary,
                    tc.VA + 0x1500,
                    {
                        "extensions": [IMAGE4, AMFI],
                        "early_amfi": True,
                        "amfi_interface_rel": LEGACY_AMFI_INTERFACE,
                    },
                    trace,
                )

    def test_summarize_with_rules_classifies_both_faults(self):
        binary = legacy_image()
        meta = {
            "extensions": [IMAGE4, AMFI],
            "early_amfi": True,
            "amfi_interface_rel": LEGACY_AMFI_INTERFACE,
        }
        rules = tc.boot_evidence.resolve_fault_rules(binary, LEGACY_SYMBOLS, self.probe)
        cases = [
            (
                tc.VA + LEGACY_SEARCH_SITE,
                0x4009,
                {"X19": 0x4000},
                "static-cache-search-fault",
            ),
            (tc.VA + LEGACY_IOKIT_SITE, 0, {"X00": 0}, "null-iokit-node"),
        ]
        for elr, far, regs, expected in cases:
            trace = legacy_fault_trace(elr, far)
            rows = legacy_rows(
                [
                    *legacy_registration_rows(
                        tc.VA + 0x1500, tc.VA + LEGACY_AMFI_INTERFACE, 1
                    ),
                    ("vector-0", regs, len(trace)),
                    ("_panic", {"X00": 0}, len(trace)),
                ]
            )
            result = image4_boot.summarize(
                rows,
                legacy_watch(),
                binary,
                tc.VA + 0x1500,
                meta,
                trace,
                fault_rules=rules,
            )
            self.assertEqual(result["stop"], expected)

    def test_five_checks_failure_is_unclassified(self):
        binary = legacy_image()
        meta = self._meta(binary)
        meta["amfi_interface_rel"] = LEGACY_AMFI_INTERFACE
        bad_cases = [
            legacy_fault_trace(tc.VA + LEGACY_SEARCH_SITE, 0x4009, esr=0x92000005),
            legacy_fault_trace(tc.VA + LEGACY_SEARCH_SITE, 0x400A),
        ]
        for trace in bad_cases:
            rows = legacy_rows(
                [
                    *legacy_registration_rows(
                        tc.VA + 0x1500, tc.VA + LEGACY_AMFI_INTERFACE, 1
                    ),
                    ("vector-0", {"X19": 0x4000}, len(trace)),
                    ("_panic", {"X00": 0}, len(trace)),
                ]
            )
            with self.assertRaisesRegex(ValueError, "unclassified stop"):
                image4_boot.summarize(
                    rows,
                    legacy_watch(),
                    binary,
                    tc.VA + 0x1500,
                    meta,
                    trace,
                    fault_rules=tc.boot_evidence.resolve_fault_rules(
                        binary, LEGACY_SYMBOLS, self.probe
                    ),
                )
        # missing ordered events also breaks attribution
        trace = legacy_fault_trace(tc.VA + LEGACY_SEARCH_SITE, 0x4009)
        rows = legacy_rows(
            [
                ("vector-0", {"X19": 0x4000}, len(trace)),
                ("_panic", {"X00": 0}, len(trace)),
            ]
        )
        with self.assertRaisesRegex(ValueError, "unclassified stop"):
            image4_boot.summarize(
                rows,
                legacy_watch(),
                binary,
                tc.VA + 0x1500,
                meta,
                trace,
                fault_rules=tc.boot_evidence.resolve_fault_rules(
                    binary, LEGACY_SYMBOLS, self.probe
                ),
            )

    def test_image4_cli_missing_rules_zero_launch(self):
        cases = [
            ("range-invalid", {"fault_anchors": None}),
            (
                "range-invalid",
                {
                    "fault_anchors": {
                        "null-iokit-node": {
                            "owner": "extension",
                            "function": "_PE_init_iokit",
                            "start_rel": LEGACY_IOKIT,
                            "end_rel": LEGACY_IOKIT,
                            "bound_source": "next-symbol",
                        },
                        "static-cache-search-fault": {
                            "owner": "extension",
                            "function": "_searchChainForUUID",
                            "start_rel": LEGACY_SEARCH,
                            "end_rel": LEGACY_SEARCH_SITE,
                            "bound_source": "next-symbol",
                        },
                    }
                },
            ),
        ]
        for reason, overrides in cases:
            with tempfile.TemporaryDirectory() as td:
                binary = legacy_image()
                meta = self._meta(binary, **overrides)
                meta["amfi_interface_rel"] = LEGACY_AMFI_INTERFACE
                rows = legacy_rows([("_panic", {"X00": 0}, 0)])
                with self.assertRaisesRegex(ValueError, reason):
                    self._run_image4_cli(
                        td,
                        meta=meta,
                        binary=binary,
                        trace="",
                        rows=rows,
                        watch=legacy_watch(),
                    )
                self.assertFalse((Path(td) / "report.json").exists())
        with tempfile.TemporaryDirectory() as td:
            binary = legacy_image()
            meta = self._meta(binary)
            meta.pop("amfi_interface_rel")
            meta.pop("return_abi")
            rows = legacy_rows([("_panic", {"X00": 0}, 0)])
            with self.assertRaisesRegex(ValueError, "missing-interface-source"):
                self._run_image4_cli(
                    td,
                    meta=meta,
                    binary=binary,
                    trace="",
                    rows=rows,
                    watch=legacy_watch(),
                )
        with tempfile.TemporaryDirectory() as td:
            binary = legacy_image()
            meta = self._meta(binary)
            meta["amfi_interface_rel"] = LEGACY_AMFI_INTERFACE
            meta["return_abi"] = {"fault_sites": []}
            rows = legacy_rows([("_panic", {"X00": 0}, 0)])
            with self.assertRaisesRegex(ValueError, "abi-invalid"):
                self._run_image4_cli(
                    td,
                    meta=meta,
                    binary=binary,
                    trace="",
                    rows=rows,
                    watch=legacy_watch(),
                )

    def _boot_bundle(self, td, *, binary, return_abi, manifest_update=None):
        def mutate(manifest, files):
            files["member"] = ("member.macho", binary)
            files["collection"] = ("collection.macho", binary)
            manifest["members"]["member_sha256"] = tl.sha256_hex(binary)
            manifest["collection"]["sha256"] = tl.sha256_hex(binary)
            manifest["collection"]["bytes"] = len(binary)
            manifest["collection_differences"] = []
            if return_abi is not None:
                manifest["return_abi"] = return_abi
                manifest["fault_anchors"] = legacy_anchors(binary)
            if manifest_update is not None:
                manifest_update(manifest)

        return make_bundle(td, "baseline", mutate=mutate)

    def _run_boot_cli(self, td, bundle, *, trace, rows, watch, status_update=None):
        launches = []
        bundle_path = Path(bundle)

        def fake_launch(work, case, binary, watch_map, seconds, **kwargs):
            launches.append(seconds)
            kwargs["status"].update(
                {
                    "started": True,
                    "elapsed_seconds": 1.0,
                    "timed_out": False,
                    "trace_limit": False,
                }
            )
            if status_update is not None:
                status_update(kwargs["status"])
            return "serial-ok", trace, {}

        out = Path(td) / "boot.json"
        with (
            mock.patch.object(
                tc, "_gate", return_value={"status": "ready", "exit_code": 0}
            ),
            mock.patch.object(
                tc.boot,
                "identify",
                return_value=(
                    LEGACY_SYMBOLS,
                    {"sha256": tl.sha256_hex(legacy_image())},
                ),
            ),
            mock.patch.object(tc.boot, "launch", side_effect=fake_launch),
            mock.patch.object(tc.boot, "read_frames", return_value=(rows, tc.VA)),
            mock.patch.object(tc.image4_boot, "checkpoints", return_value=watch),
            mock.patch.object(tc.image4_boot, "bank", return_value=None),
            mock.patch.object(tc, "branch_return_sites", return_value=[]),
        ):
            code = tc.main(
                [
                    "boot",
                    "--bundle",
                    str(bundle_path),
                    "--work",
                    str(Path(td) / "work"),
                    "--prelink",
                    str(Path(td) / "prelink"),
                    "--cache",
                    str(Path(td) / "cache"),
                    "--repeat",
                    "2",
                    "--json",
                    str(out),
                ]
            )
        return code, out, launches

    def test_boot_chain_passes_rules_and_scope(self):
        with tempfile.TemporaryDirectory() as td:
            binary = legacy_image()
            bundle, _manifest = self._boot_bundle(
                td, binary=binary, return_abi=self.probe
            )
            trace = legacy_fault_trace(tc.VA + LEGACY_SEARCH_SITE, 0x4009)
            rows = legacy_rows(
                [
                    *legacy_registration_rows(
                        tc.VA + LEGACY_INTERFACE, tc.VA + LEGACY_AMFI_INTERFACE, 1
                    ),
                    ("vector-0", {"X19": 0x4000}, len(trace)),
                    ("_panic", {"X00": 0}, len(trace)),
                ]
            )
            code, out, launches = self._run_boot_cli(
                td, bundle, trace=trace, rows=rows, watch=legacy_watch()
            )
            self.assertEqual(code, 0)
            self.assertEqual(len(launches), 2)
            saved = json.loads(out.read_text())
            self.assertEqual(saved["status"], "ok")
            self.assertEqual(len(saved["runs"]), 2)
            for run in saved["runs"]:
                self.assertEqual(run["stop_class"], "same-fault")
                self.assertEqual(run["target_tc_return_scope"], "amfi-extension-start")
                self.assertEqual(run["target_tc_return"], 0)

    def test_boot_chain_fault_only_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            binary = legacy_image()
            bundle, _manifest = self._boot_bundle(
                td, binary=binary, return_abi=self.probe
            )
            trace = legacy_fault_trace(tc.VA + LEGACY_SEARCH_SITE, 0x4009)
            rows = legacy_rows(
                [
                    *legacy_registration_rows(
                        tc.VA + LEGACY_INTERFACE, tc.VA + LEGACY_AMFI_INTERFACE, 1
                    ),
                    ("vector-0", {"X19": 0x4000}, len(trace)),
                ]
            )
            code, out, launches = self._run_boot_cli(
                td, bundle, trace=trace, rows=rows, watch=legacy_watch()
            )
            self.assertEqual(code, 0)
            self.assertEqual(len(launches), 2)
            saved = json.loads(out.read_text())
            for run in saved["runs"]:
                self.assertEqual(run["stop_class"], "same-fault")
                self.assertEqual(run["target_tc_return_scope"], "amfi-extension-start")

    def test_boot_chain_old_bundle_without_rules_writes_not_run(self):
        with tempfile.TemporaryDirectory() as td:
            binary = legacy_image()
            bundle, _manifest = self._boot_bundle(td, binary=binary, return_abi=None)
            out = Path(td) / "boot.json"
            with (
                mock.patch.object(
                    tc, "_gate", return_value={"status": "ready", "exit_code": 0}
                ),
                mock.patch.object(
                    tc.boot,
                    "identify",
                    return_value=(LEGACY_SYMBOLS, {"sha256": tl.sha256_hex(binary)}),
                ),
                mock.patch.object(
                    tc.boot, "launch", side_effect=AssertionError("must not launch")
                ),
            ):
                code = tc.main(
                    [
                        "boot",
                        "--bundle",
                        str(bundle),
                        "--work",
                        str(Path(td) / "work"),
                        "--prelink",
                        str(Path(td) / "prelink"),
                        "--cache",
                        str(Path(td) / "cache"),
                        "--repeat",
                        "2",
                        "--json",
                        str(out),
                    ]
                )
            self.assertEqual(code, 3)
            saved = json.loads(out.read_text())
            self.assertEqual(saved["status"], "not-run")
            self.assertEqual(saved["exit_code"], 3)
            self.assertEqual(saved["runs"], [])
            self.assertIn("abi-invalid", saved["reason"])

    def test_boot_cli_missing_rules_and_symbols_zero_launch(self):
        cases = [
            ("abi-invalid", {"return_abi": None}),
            (
                "range-invalid",
                {
                    "manifest_update": lambda manifest: manifest[
                        "fault_anchors"
                    ].update({"null-iokit-node": {"owner": "extension"}})
                },
            ),
            (
                "range-invalid",
                {"manifest_update": lambda manifest: manifest.pop("fault_anchors")},
            ),
        ]
        for reason, options in cases:
            with tempfile.TemporaryDirectory() as td:
                binary = options.get("binary") or legacy_image()
                bundle, _manifest = self._boot_bundle(
                    td,
                    binary=binary,
                    return_abi=options.get("return_abi", self.probe),
                    manifest_update=options.get("manifest_update"),
                )
                out = Path(td) / "boot.json"
                with (
                    mock.patch.object(
                        tc, "_gate", return_value={"status": "ready", "exit_code": 0}
                    ),
                    mock.patch.object(
                        tc.boot,
                        "identify",
                        return_value=(
                            LEGACY_SYMBOLS,
                            {"sha256": tl.sha256_hex(binary)},
                        ),
                    ),
                    mock.patch.object(
                        tc.boot,
                        "launch",
                        side_effect=AssertionError("must not launch"),
                    ),
                ):
                    code = tc.main(
                        [
                            "boot",
                            "--bundle",
                            str(bundle),
                            "--work",
                            str(Path(td) / "work"),
                            "--prelink",
                            str(Path(td) / "prelink"),
                            "--cache",
                            str(Path(td) / "cache"),
                            "--repeat",
                            "2",
                            "--json",
                            str(out),
                        ]
                    )
                self.assertEqual(code, 3, reason)
                saved = json.loads(out.read_text())
                self.assertEqual(saved["status"], "not-run")
                self.assertEqual(saved["runs"], [])
                self.assertIn(reason.split(":")[0], saved["reason"])
        with tempfile.TemporaryDirectory() as td:
            binary = legacy_image()
            bundle, _manifest = self._boot_bundle(
                td,
                binary=binary,
                return_abi=self.probe,
                manifest_update=lambda manifest: manifest["checkpoints"].pop(
                    "__amfi_interface__"
                ),
            )
            out = Path(td) / "boot.json"
            with (
                mock.patch.object(
                    tc, "_gate", return_value={"status": "ready", "exit_code": 0}
                ),
                mock.patch.object(
                    tc.boot,
                    "identify",
                    return_value=(LEGACY_SYMBOLS, {"sha256": tl.sha256_hex(binary)}),
                ),
                mock.patch.object(
                    tc.boot, "launch", side_effect=AssertionError("must not launch")
                ),
            ):
                code = tc.main(
                    [
                        "boot",
                        "--bundle",
                        str(bundle),
                        "--work",
                        str(Path(td) / "work"),
                        "--prelink",
                        str(Path(td) / "prelink"),
                        "--cache",
                        str(Path(td) / "cache"),
                        "--repeat",
                        "2",
                        "--json",
                        str(out),
                    ]
                )
            self.assertEqual(code, 3)
            self.assertIn(
                "missing-interface-source", json.loads(out.read_text())["reason"]
            )

    def test_compare_ignores_scope_key(self):
        with tempfile.TemporaryDirectory() as td:
            manifest = make_bundle(td, "baseline")[1]
            base = make_run(manifest, "normal", 1)
            view = tl._stable_view(base)
            scoped = copy.deepcopy(base)
            scoped["target_tc_return_scope"] = "amfi-extension-start"
            self.assertEqual(tl._stable_view(scoped), view)

    def test_new_parameters_are_default_off(self):
        for func in (image4_boot.run, image4_boot.summarize):
            parameters = inspect.signature(func).parameters
            if "fault_rules" in parameters:
                self.assertIsNone(parameters["fault_rules"].default)
            if "on_stage" in parameters:
                self.assertIsNone(parameters["on_stage"].default)
        self.assertIsNone(
            inspect.signature(image4_boot.run).parameters["on_stage"].default
        )
        self.assertIsNone(
            inspect.signature(image4_boot.summarize).parameters["fault_rules"].default
        )
        parameters = inspect.signature(boot.launch).parameters
        self.assertIsNone(parameters["after_entry_seconds"].default)
        self.assertIsNone(parameters["on_launch"].default)
        parameters = inspect.signature(boot.capture).parameters
        self.assertIsNone(parameters["after_entry_seconds"].default)
        self.assertIsNone(parameters["on_launch"].default)
        self.assertIsNone(
            inspect.signature(tc._build_run).parameters["fault_rules"].default
        )


class TrustcacheCommitBinding(unittest.TestCase):
    COMMIT = "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d"

    def test_experiment_sha_uses_commit_format(self):
        with mock.patch.dict(
            os.environ, {"T970_EXPERIMENT_SHA": self.COMMIT}, clear=False
        ):
            self.assertEqual(tl.experiment_sha(), self.COMMIT)
        for bad in (
            "a" * 64,
            "A" * 40,
            "a" * 39,
            "a" * 41,
            "g" * 40,
            "",
            " " + "a" * 40,
            "a" * 40 + " ",
            "a" * 40 + "\n",
            "a" * 40 + "\r\n",
            "a" * 40 + "\n\n",
            "\n" + "a" * 40,
            "a" * 20 + "\n" + "a" * 20,
            "a" * 20 + " " + "a" * 20,
            "a" * 39 + "\t",
        ):
            with (
                self.subTest(value=bad),
                mock.patch.dict(os.environ, {"T970_EXPERIMENT_SHA": bad}, clear=False),
            ):
                self.assertIsNone(tl.experiment_sha())
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("T970_EXPERIMENT_SHA", None)
            self.assertIsNone(tl.experiment_sha())

    def test_records_carry_experiment_sha(self):
        with (
            tempfile.TemporaryDirectory() as td,
            mock.patch.dict(
                os.environ, {"T970_EXPERIMENT_SHA": self.COMMIT}, clear=False
            ),
        ):
            paths = {}
            manifests = {}
            for group in ("baseline", "rebuild", "shift", "reserve"):
                paths[group], manifests[group] = make_bundle(td, group)
            parity = tl.parity(
                paths["baseline"],
                paths["rebuild"],
                paths["shift"],
                paths["reserve"],
            )
            self.assertEqual(parity["experiment_sha"], self.COMMIT)
            self.assertEqual(parity["base_sha"], BASE_SHA)
            record = audit_pair(td, manifests["baseline"], paths["baseline"])
            self.assertEqual(record["experiment_sha"], self.COMMIT)


class TrustcacheArtifacts(unittest.TestCase):
    def test_patch_files_and_probe_source(self):
        shift = (HERE / "tools/xnu/trustcache-shift.patch").read_text()
        reserve = (HERE / "tools/xnu/trustcache-reserve.patch").read_text()
        for name, text in (("shift", shift), ("reserve", reserve)):
            lines = text.splitlines()
            added = [
                l[1:] for l in lines if l.startswith("+") and not l.startswith("+++")
            ]
            removed = [
                l[1:] for l in lines if l.startswith("-") and not l.startswith("---")
            ]
            self.assertEqual(len(added), len(removed), name)
            self.assertTrue(
                any("trust_cache_mut_rt_storage" in line for line in added), name
            )
            self.assertTrue(any("[56]" in line for line in added), name)
            self.assertFalse(any("static" in line for line in added), name)
            self.assertIn("a/bsd/kern/kern_trustcache.c", text)
            self.assertTrue(self._patch_applies(text), name)
        self.assertIn("reserved_before", shift)
        self.assertIn("reserved_after", reserve)
        self.assertNotIn("reserved_after", shift)
        self.assertNotIn("reserved_before", reserve)
        probe = (HERE / "tools/xnu/trustcache_abi.c").read_text()
        for token in (
            "TrustCacheMutableRuntime_t",
            "TrustCacheRuntime_t",
            "TrustCache_t",
            "__builtin_offsetof",
            "__alignof__",
            "t970_trustcache_probe",
        ):
            self.assertIn(token, probe)

    def _patch_applies(self, text):
        lines = text.splitlines()
        start = None
        hunk = []
        for line in lines:
            if line.startswith("@@"):
                match = re.match(r"@@ -(\d+),(\d+) \+(\d+),(\d+) @@", line)
                if match:
                    start = int(match.group(1))
                continue
            if start is None:
                continue
            if line.startswith(("---", "+++")):
                continue
            if line == "":
                hunk.append("")
            elif line[:1] in (" ", "-"):
                hunk.append(line[1:])
            elif line.startswith("diff --git"):
                break
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "bsd/kern/kern_trustcache.c"
            target.parent.mkdir(parents=True)
            content = ["/* filler */"] * (start - 1) + hunk + ["/* after */"]
            target.write_text("\n".join(content) + "\n")
            patch = root / "p.patch"
            patch.write_text(text)
            result = subprocess.run(
                ["git", "apply", "--check", str(patch)],
                cwd=root,
                capture_output=True,
                text=True,
                check=False,
            )
            return result.returncode == 0

    def test_canonical_adt_digest_ignores_seed(self):
        other = b"model".ljust(32, b"\0") + (4).to_bytes(4, "little") + b"abc\0"
        seed_a = (
            b"random-seed".ljust(32, b"\0") + (8).to_bytes(4, "little") + b"12345678"
        )
        seed_b = (
            b"random-seed".ljust(32, b"\0") + (8).to_bytes(4, "little") + b"87654321"
        )
        head = bytearray(b"\0" * 120)
        head[100:104] = (3).to_bytes(4, "little")
        data_a = bytes(head) + other + b"\0" * 20 + seed_a
        data_b = bytes(head) + other + b"\0" * 20 + seed_b
        self.assertNotEqual(tl.sha256_hex(data_a), tl.sha256_hex(data_b))
        digest_a = tc.canonical_adt_digest(data_a)
        digest_b = tc.canonical_adt_digest(data_b)
        self.assertEqual(digest_a, digest_b)

    def test_docs_and_reports(self):
        doc = (HERE / "docs/trustcache-0.28.md").read_text()
        for token in (
            "missing-product",
            "missing-manifest-properties",
            "null-iokit-node",
            "missing-chrp",
            "missing-hash-method",
            "missing-amfi",
            "missing-model",
            "static-cache-search-fault",
            "not-run",
            "BLOCKED",
            "v0.28",
        ):
            self.assertIn(token, doc)
        rows = [
            line
            for line in doc.splitlines()
            if re.match(r"^\| (controls|early) \d ", line)
        ]
        self.assertEqual(len(rows), 9, rows)
        self.assertEqual(
            [line.split("|")[1].strip() for line in rows],
            [
                "controls 1 base",
                "controls 2 product",
                "controls 3 manifest",
                "controls 4 options",
                "controls 5 nvram",
                "controls 6 sha384",
                "controls 7 sha384",
                "early 1 sha384",
                "early 2 model",
            ],
        )
        self.assertEqual(
            [line.split("|")[2].strip() for line in rows],
            [
                "missing-product",
                "missing-manifest-properties",
                "null-iokit-node",
                "missing-chrp",
                "missing-hash-method",
                "missing-amfi",
                "missing-amfi",
                "missing-model",
                "static-cache-search-fault",
            ],
        )
        self.assertIn("未完成", doc)
        self.assertIn("项目基线", doc)
        self.assertIn("实验提交", doc)
        self.assertIn("40 位", doc)
        self.assertNotIn("64 位十六进制", doc)
        readme = (HERE / "README.md").read_text()
        v28 = readme.index("## v0.28")
        v27 = readme.index("## v0.27")
        self.assertLess(v28, v27)
        top = readme[v28:v27]
        self.assertIn("docs/trustcache-0.28.md", top)
        self.assertIn("里程碑已完成", top)
        self.assertIn("isolated-layout-effect", top)
        reports = HERE / "reports/trustcache-0.28"
        self.assertTrue(reports.is_dir())
        status = json.loads((reports / "status.json").read_text())
        self.assertEqual(status["milestone_status"], "complete")
        self.assertIs(status["milestone_complete"], True)
        self.assertEqual(status["origin_verdict"], "supported")
        self.assertEqual(status["layout_verdict"], "isolated-layout-effect")
        self.assertTrue(status["missing_inputs"])
        commit = status["experiment_commit"]
        self.assertRegex(commit, r"^[0-9a-f]{40}$")
        self.assertEqual(status["base_sha"], BASE_SHA)
        self.assertEqual(status["implementation_revision"], 7)
        self.assertIn(commit, doc)
        self.assertIn(BASE_SHA, doc)
        for name in (
            "baseline.json",
            "baseline-observed.json",
            "rebuild.json",
            "shift.json",
            "reserve.json",
            "origin.json",
            "parity.json",
            "layout.json",
        ):
            data = json.loads((reports / name).read_text())
            self.assertEqual(data["base_sha"], commit, name)
            self.assertEqual(data["experiment_sha"], commit, name)
        for name in ("check-build.json", "check-boot.json"):
            data = json.loads((reports / name).read_text())
            self.assertIsNone(data["base_sha"], name)
            self.assertEqual(data["experiment_sha"], commit, name)
        parity = json.loads((reports / "parity.json").read_text())
        self.assertIs(parity["ready"], True)
        required = {
            "id",
            "status",
            "reason",
            "run_refs",
            "evidence_refs",
            "expected",
            "actual",
        }
        for ident in ("C1", "C2", "C3", "C4", "C5", "C6"):
            item = parity[ident]
            self.assertEqual(set(item), required, ident)
            self.assertEqual(item["status"], "pass", ident)
            self.assertEqual(item["run_refs"], [], ident)
            self.assertTrue(item["evidence_refs"], ident)
            self.assertNotIn(ident, item["evidence_refs"], ident)
        layout = json.loads((reports / "layout.json").read_text())
        for entry in layout["groups"]["baseline"]["runs"]:
            self.assertIsNone(entry["observation"])
        for label in ("baseline-observed", "rebuild", "shift", "reserve"):
            runs = layout["groups"][label]["runs"]
            self.assertEqual(len(runs), 2, label)
            for entry in runs:
                self.assertIsInstance(entry["observation"], dict, label)
                self.assertIsInstance(entry["read_landing"], dict, label)
                self.assertIsNotNone(entry["read_width"], label)
                self.assertIsNotNone(entry["read_relative_offset"], label)
        self.assertIs(
            layout["groups"]["shift"]["runs"][0]["read_landing"]["lands_on_lock"],
            True,
        )
        self.assertIs(
            layout["groups"]["reserve"]["runs"][0]["read_landing"][
                "within_declared_object"
            ],
            True,
        )
        linked = status["test_summary"]["linked_boot_private_sample"]
        for key in (
            "discovered",
            "ran",
            "passed",
            "failed",
            "errors",
            "skipped",
            "exit_code",
        ):
            self.assertIn(key, linked)
        for path in reports.glob("*.json"):
            text = path.read_text()
            for forbidden in (
                "/" + "Users/",
                "/" + "home/",
                "/" + "opt/homebrew",
                "/" + "private/tmp",
            ):
                self.assertNotIn(forbidden, text, path.name)
        tests_log = (HERE / "reports/tests-0.28.txt").read_text()
        for token in (
            "python3.13",
            "unittest",
            "test_image4.py",
            "test_trustcache.py",
            "ruff",
            "git diff --check",
            "exit",
            "discovered",
            "ran",
            "passed",
            "failed",
            "errors",
            "skipped",
            "exit code",
            "basis",
            "unknown",
            "not-run",
            "test_linked_boot.py",
            "test_fileset.py",
            "test_provider.py",
            "test_catalogue.py",
        ):
            self.assertIn(token, tests_log)
        for name in (
            "check-boot.json",
            "check-build.json",
            "origin.json",
            "parity.json",
            "layout.json",
            "baseline.json",
            "baseline-observed.json",
            "rebuild.json",
            "shift.json",
            "reserve.json",
            "build-summary.json",
        ):
            self.assertTrue((reports / name).is_file(), name)


class MarkdownLinks(unittest.TestCase):
    PATTERN = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
    SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")

    def failures(self, root, files):
        root = Path(root).resolve()
        problems = []
        for rel in files:
            doc = root / rel
            if not doc.is_file():
                continue
            for match in self.PATTERN.finditer(doc.read_text()):
                target = match.group(1).strip("<>")
                if (
                    not target
                    or target.startswith(("#", "//"))
                    or self.SCHEME.match(target)
                ):
                    continue
                clean = urllib.parse.unquote(target.split("#", 1)[0].split("?", 1)[0])
                if not clean:
                    continue
                resolved = (doc.parent / clean).resolve()
                try:
                    resolved.relative_to(root)
                except ValueError:
                    problems.append((rel, target, "escapes repository"))
                    continue
                if not resolved.exists():
                    problems.append((rel, target, "missing"))
        return problems

    def test_tracked_markdown_links(self):
        result = subprocess.run(
            [
                "git",
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-standard",
                "--",
                "*.md",
            ],
            cwd=HERE,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0)
        files = [name for name in result.stdout.split("\0") if name]
        self.assertIn("README.md", files)
        self.assertIn("docs/trustcache-0.28.md", files)
        self.assertEqual(self.failures(HERE, files), [])

    def test_broken_links_fail(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "docs").mkdir()
            (root / "docs/good.md").write_text("[ok](../README.md)\n")
            (root / "README.md").write_text("[doc](docs/good.md?x=1#top)\n")
            self.assertEqual(self.failures(root, ["README.md", "docs/good.md"]), [])
            (root / "docs/bad.md").write_text(
                "[x](missing.md)\n[y](../../escape.md)\n[z](https://example.com)\n[w](#anchor)\n"
            )
            problems = self.failures(root, ["docs/bad.md"])
            self.assertEqual(len(problems), 2)
            self.assertIn("missing", [p[2] for p in problems])
            self.assertIn("escapes repository", [p[2] for p in problems])


def private_root():
    if "T970_TEST_TRUSTCACHE" not in os.environ:
        raise unittest.SkipTest("requires private trust cache results directory")
    root = os.environ["T970_TEST_TRUSTCACHE"]
    if not root:
        raise AssertionError("T970_TEST_TRUSTCACHE is set but empty")
    return Path(root)


def validate_private_results(root):
    root = Path(root)
    if not root.is_dir():
        raise AssertionError("private results directory missing")
    required = (
        "B0/manifest.json",
        "baseline.json",
        "baseline-observed.json",
        "origin.json",
    )
    missing = [name for name in required if not (root / name).is_file()]
    if missing:
        raise AssertionError("missing private artifacts: " + ", ".join(missing))
    manifest, _files = tl.verify_bundle(root / "B0")
    digest = manifest["manifest_sha256"]
    origin = json.loads((root / "origin.json").read_text())
    verdict = origin.get("origin_verdict")
    if verdict not in ("supported", "refuted"):
        raise AssertionError("origin verdict is not final")
    if origin.get("exit_code") != 0:
        raise AssertionError("origin record did not complete")
    if (origin.get("bundle") or {}).get("manifest_sha256") != digest:
        raise AssertionError("origin bundle digest mismatch")
    baseline_path = root / "baseline.json"
    observed_path = root / "baseline-observed.json"
    baseline_sha = tl.sha256_hex(baseline_path.read_bytes())
    observed_sha = tl.sha256_hex(observed_path.read_bytes())
    if (origin.get("normal") or {}).get("sha256") != baseline_sha:
        raise AssertionError("baseline digest mismatch")
    if (origin.get("observed") or {}).get("sha256") != observed_sha:
        raise AssertionError("observed digest mismatch")
    for name, role, mode in (
        ("baseline.json", "normal", "normal"),
        ("baseline-observed.json", "observed", "observed"),
    ):
        data = json.loads((root / name).read_text())
        if data.get("kind") != "trustcache_runs" or data.get("mode") != mode:
            raise AssertionError(name + " kind or mode invalid")
        if data.get("bundle_sha256") != digest:
            raise AssertionError(name + " bundle digest mismatch")
        runs = data.get("runs")
        if not isinstance(runs, list) or len(runs) < 2:
            raise AssertionError(name + " repeats missing")
        for run in runs:
            tl._require_trace_binding(run, manifest, digest)
        if role == "observed":
            ref = data.get("normal_ref") or {}
            if (
                ref.get("file") != "baseline.json"
                or ref.get("sha256") != baseline_sha
                or ref.get("bundle_sha256") != digest
            ):
                raise AssertionError("normal_ref binding mismatch")
    if verdict == "refuted":
        return {"verdict": verdict, "layout": None}
    for name in ("parity.json", "layout.json"):
        if not (root / name).is_file():
            raise AssertionError("missing private artifact: " + name)
    parity = json.loads((root / "parity.json").read_text())
    layout_record = json.loads((root / "layout.json").read_text())
    if parity.get("exit_code") != 0 or parity.get("ready") is not True:
        raise AssertionError("parity is not ready")
    if layout_record.get("origin_verdict") != verdict:
        raise AssertionError("layout origin verdict mismatch")
    layout_verdict = layout_record.get("layout_verdict")
    if layout_verdict not in (
        "isolated-layout-effect",
        "no-layout-effect",
        "not-isolated",
    ):
        raise AssertionError("layout verdict invalid")
    if (
        layout_verdict
        in (
            "isolated-layout-effect",
            "no-layout-effect",
        )
        and layout_record.get("exit_code") != 0
    ):
        raise AssertionError("layout verdict disagrees with exit code")
    return {"verdict": verdict, "layout": layout_verdict}


class PrivateTrustcache(unittest.TestCase):
    @unittest.skipUnless(
        "T970_TEST_TRUSTCACHE" in os.environ,
        "requires private trust cache results directory",
    )
    def test_private_artifacts(self):
        result = validate_private_results(private_root())
        self.assertIn(result["verdict"], ("supported", "refuted"))

    def _supported_root(self, td):
        root = Path(td)
        bundle, manifest = make_bundle(root / "src", "baseline")
        shutil_copytree(bundle, root / "B0")
        normal = make_record(manifest, "normal")
        observed = make_record(manifest, "observed")
        write_pair(root, manifest, normal, observed)
        origin = tl.audit(root / "B0", root / "baseline-observed.json")
        self.assertEqual(origin["origin_verdict"], "supported")
        (root / "origin.json").write_text(json.dumps(origin, indent=2) + "\n")
        paths = {}
        for group in ("baseline", "rebuild", "shift", "reserve"):
            paths[group] = make_bundle(root / "parity-bundles", group)[0]
        parity = tl.parity(
            paths["baseline"],
            paths["rebuild"],
            paths["shift"],
            paths["reserve"],
        )
        (root / "parity.json").write_text(json.dumps(parity, indent=2) + "\n")
        layout_record = {
            "origin_verdict": "supported",
            "layout_verdict": "no-layout-effect",
            "exit_code": 0,
        }
        (root / "layout.json").write_text(json.dumps(layout_record, indent=2) + "\n")
        return root, origin

    def test_private_supported_branch_requires_parity_and_layout(self):
        with tempfile.TemporaryDirectory() as td:
            root, _origin = self._supported_root(td)
            self.assertEqual(validate_private_results(root)["verdict"], "supported")
            for name in ("parity.json", "layout.json"):
                with tempfile.TemporaryDirectory() as td2:
                    root2, _origin2 = self._supported_root(td2)
                    (root2 / name).unlink()
                    with self.assertRaises(AssertionError):
                        validate_private_results(root2)
            with tempfile.TemporaryDirectory() as td2:
                root2, _origin2 = self._supported_root(td2)
                layout_path = root2 / "layout.json"
                data = json.loads(layout_path.read_text())
                data["origin_verdict"] = "refuted"
                layout_path.write_text(json.dumps(data) + "\n")
                with self.assertRaisesRegex(AssertionError, "origin verdict"):
                    validate_private_results(root2)

    def test_private_refuted_branch_skips_parity_and_layout(self):
        with tempfile.TemporaryDirectory() as td:
            root, origin = self._supported_root(td)
            (root / "parity.json").unlink()
            (root / "layout.json").unlink()
            refuted = copy.deepcopy(origin)
            refuted["origin_verdict"] = "refuted"
            refuted["exit_code"] = 0
            (root / "origin.json").write_text(json.dumps(refuted, indent=2) + "\n")
            result = validate_private_results(root)
            self.assertEqual(result["verdict"], "refuted")
            self.assertIsNone(result["layout"])
            (root / "origin.json").write_text(json.dumps(origin, indent=2) + "\n")
            with self.assertRaisesRegex(AssertionError, "parity.json"):
                validate_private_results(root)

    def test_private_missing_inputs_and_environment_semantics(self):
        with tempfile.TemporaryDirectory() as td:
            root, _origin = self._supported_root(td)
            (root / "B0/manifest.json").unlink()
            with self.assertRaisesRegex(AssertionError, "B0/manifest.json"):
                validate_private_results(root)
            with self.assertRaisesRegex(AssertionError, "directory missing"):
                validate_private_results(root / "absent")
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("T970_TEST_TRUSTCACHE", None)
            with self.assertRaises(unittest.SkipTest):
                private_root()
        with (
            mock.patch.dict(os.environ, {"T970_TEST_TRUSTCACHE": ""}),
            self.assertRaisesRegex(AssertionError, "set but empty"),
        ):
            private_root()


def shutil_copytree(source, target):
    import shutil

    shutil.copytree(source, target)


if __name__ == "__main__":
    unittest.main()
