import copy
import inspect
import json
import os
import re
import subprocess
import tempfile
import unittest
import urllib.parse
from pathlib import Path

import image4_boot
import image4_collection
import linked_boot as boot
import trustcache_boot as tc
import trustcache_layout as tl
from inventory import HERE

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
            tl.LOCK_SYMBOL: 0x1040,
            "_other_data": 0x1058,
            tl.SEARCH_SYMBOL: 0x2000,
        }
    else:
        symbols = {
            tl.STORAGE_SYMBOL: 0x1000,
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
            "filelist": base_link["filelist"],
            "replaced": [
                {
                    "base_entry": "bsd/DEVELOPMENT/kern_trustcache.o",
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
        },
        "segments": segments,
        "loaded_segments": segments,
        "first_diff": None,
        "link": link,
        "oskext": {
            "sha256": tl.sha256_hex(oskext_bytes),
            "reused_from_b0": candidate,
            "compile_record_sha256": "oskext-record",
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


class TrustcacheCheck(unittest.TestCase):
    def test_host_and_macos_build_refusal(self):
        record = tl.check("build", None, None, None)
        self.assertEqual(record["os"], tl.environment_record()["os"])
        self.assertEqual(record["arch"], tl.environment_record()["arch"])
        self.assertEqual(record["status"], "not-run")
        self.assertEqual(record["exit_code"], tl.EXIT_NOT_RUN)
        items = {i["name"]: i for i in record["items"]}
        if record["os"] == "Darwin":
            self.assertEqual(items["linux-host"]["status"], "missing")
            self.assertIn("linux-elf-toolchain", items)
            self.assertEqual(items["linux-elf-toolchain"]["status"], "missing")
            self.assertIn("Linux ELF", items["linux-elf-toolchain"]["reason"])
            self.assertIn("macOS", items["linux-elf-toolchain"]["reason"])
        for entry in record["items"]:
            self.assertIn(
                entry["status"], ("present", "missing", "mismatch", "unapproved")
            )
            self.assertEqual(
                set(entry),
                {"name", "required", "expected", "actual", "status", "reason"},
            )
        text = json.dumps(record, ensure_ascii=False)
        self.assertNotIn("/" + "Users/", text)
        self.assertNotIn(str(HERE), text)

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

    def test_refuted_positive_and_boundaries(self):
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
            # Missing normal_ref -> E6 fails, exit 4, not supported or refuted.
            record = audit_pair(td, manifest, bundle, fix_ref=False)
            self.assertEqual(record["exit_code"], 4)
            self.assertEqual(record["origin_verdict"], "inconclusive")
            self.assertEqual(record["E6"]["status"], "fail")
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
                "C2",
                "rebuild",
                lambda m, files: m["loaded_segments"][0].update(sha256="dd" * 32),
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
                lambda m, files: m["layout"].update(max_access_end=None),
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
            (
                "C6",
                "shift",
                lambda m, files: m["environment"].pop("loader_sha256"),
            ),
        ]
        for criterion, group, mutate in cases:
            with tempfile.TemporaryDirectory() as td:
                result = self._parity(td, mutate_group=group, mutate_fields=mutate)
                self.assertEqual(result["exit_code"], 5, criterion)
                self.assertEqual(result[criterion]["status"], "fail", criterion)
                self.assertFalse(result["ready"])
                self.assertNotEqual(result["status"], "ready")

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
                    "offset": 0x20,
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
            mode = "normal" if group == "rebuild" else "observed"
            record = make_record(manifests[group], mode)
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
            bad = copy.deepcopy(origin)
            bad["origin_verdict"] = "inconclusive"
            bad["exit_code"] = 4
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
            self.assertIsNone(result["layout_verdict"])
        with tempfile.TemporaryDirectory() as td:
            root, _paths, manifests, origin, parity = self._prepare(td)
            rec_paths = self._write_records(root, manifests, origin, parity)
            refuted = copy.deepcopy(origin)
            refuted["origin_verdict"] = "refuted"
            refuted["exit_code"] = 0
            rec_paths["origin"].write_text(json.dumps(refuted, indent=2) + "\n")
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
            self.assertEqual(result.get("skip_reason"), "skipped-by-origin")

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
        readme = (HERE / "README.md").read_text()
        v28 = readme.index("## v0.28")
        v27 = readme.index("## v0.27")
        self.assertLess(v28, v27)
        top = readme[v28:v27]
        self.assertIn("docs/trustcache-0.28.md", top)
        self.assertIn("未完成", top)
        self.assertNotIn("里程碑完成", top)
        reports = HERE / "reports/trustcache-0.28"
        self.assertTrue(reports.is_dir())
        status = json.loads((reports / "status.json").read_text())
        self.assertEqual(status["milestone_status"], "not-complete")
        self.assertIs(status["milestone_complete"], False)
        self.assertTrue(status["missing_inputs"])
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
        ):
            self.assertIn(token, tests_log)
        self.assertTrue((reports / "check-boot.json").is_file())
        self.assertTrue((reports / "check-build.json").is_file())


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


class PrivateTrustcache(unittest.TestCase):
    @unittest.skipUnless(
        "T970_TEST_TRUSTCACHE" in os.environ,
        "requires private trust cache results directory",
    )
    def test_private_artifacts(self):
        root = os.environ["T970_TEST_TRUSTCACHE"]
        self.assertTrue(root, "T970_TEST_TRUSTCACHE is set but empty")
        path = Path(root)
        required = (
            "B0/manifest.json",
            "baseline.json",
            "baseline-observed.json",
            "origin.json",
            "parity.json",
            "layout.json",
        )
        missing = [name for name in required if not (path / name).is_file()]
        self.assertEqual(missing, [], f"missing private artifacts under {path.name}")
        origin = json.loads((path / "origin.json").read_text())
        self.assertIn(origin.get("origin_verdict"), ("supported", "refuted"))
        layout = json.loads((path / "layout.json").read_text())
        self.assertEqual(layout.get("origin_verdict"), origin["origin_verdict"])
        # Re-run audit against the frozen bundle without a work tree.
        data = layout.verify_bundle(path / "B0")[0]
        self.assertEqual(data["manifest_sha256"], data["manifest_sha256"])


if __name__ == "__main__":
    unittest.main()
