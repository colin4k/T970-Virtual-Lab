"""Offline session, admission, repeat and publish tests (AC-R3-23..31, 42..45)."""

import hashlib
import json
import os
import stat
import tempfile
import unittest
import uuid
from pathlib import Path

import test_boot_evidence as tbe

import boot_evidence as be
import boot_runs as br
from boot_evidence import BASE
from native import PA

INPUTS = (
    ("member", "work", "inputs/kernel.bin", "placeholder"),
    ("reader", "prelink", "kc_image.py", "placeholder"),
    ("cache", "cache", "vma2", "placeholder"),
)

PROJECT_BASE = "d" * 40
EXPERIMENT = "e" * 40


def sha(data):
    return hashlib.sha256(data).hexdigest()


def make_roots(root):
    work = Path(root) / "work"
    prelink = Path(root) / "prelink"
    cache = Path(root) / "cache"
    for path in (work / "inputs", prelink, cache):
        path.mkdir(parents=True, exist_ok=True)
    (work / "inputs/kernel.bin").write_bytes(b"member-bytes")
    (prelink / "kc_image.py").write_text("# reader\n")
    (cache / "vma2").write_bytes(b"cache-bytes")
    return {"work": work, "prelink": prelink, "cache": cache}


def _file_sha(roots, root_name, relative):
    return sha((Path(roots[root_name]) / relative).read_bytes())


def make_checklist(roots, transform=None):
    inputs = []
    for name, root_name, relative, origin in INPUTS:
        digest = _file_sha(roots, root_name, relative)
        inputs.append(
            {
                "input": name,
                "root": root_name,
                "path": relative,
                "required": True,
                "expected": digest,
                "anchors": {"published": digest},
                "content_origin": origin,
            }
        )
    checklist = {
        "inputs": inputs,
        "versions": {
            "expected": {
                "xnu": "12377.121.6",
                "qemu": "10.0.13",
                "toolchain": "LLVM 19.1.7",
                "loader": "25F71",
            },
            "actual": {
                "xnu": "12377.121.6",
                "qemu": "10.0.13",
                "toolchain": "LLVM 19.1.7",
                "loader": "25F71",
            },
        },
        "commit": {"expected": "a" * 40, "actual": "a" * 40},
        "bundle": {
            "manifest_verified": True,
            "manifest_inputs": ["member", "reader", "cache"],
        },
        "attachment": {
            "expected_length": 56,
            "actual_length": 56,
            "expected_sha256": "f" * 64,
            "actual_sha256": "f" * 64,
            "loader_matches": True,
        },
        "controlled": {"changed": False},
        "tool_available": True,
    }
    if transform is not None:
        transform(checklist, roots)
    return checklist


def make_receipt(transform=None):
    receipt = {
        "layers": ["base", "prep", "lab-restore", "lab-dev"],
        "layer_digests": {
            "base": "1" * 64,
            "prep": "2" * 64,
            "lab-restore": "3" * 64,
            "lab-dev": "4" * 64,
        },
        "chain": ["lab-dev", "lab-restore", "prep", "base"],
        "isolation": {"restrict": True, "loopback-only": True, "dns-closed": True},
        "inputs": [],
        "terms_count": 30,
        "selftest": "OK 30",
        "history_samples": [],
        "status": "ready",
        "checked_at": "2027-01-02T00:00:00Z",
    }
    if transform is not None:
        transform(receipt)
    return receipt


def cache_container_bytes():
    import struct

    module = struct.pack("<II", 0, 2) + bytes(16 + 2 * be.CACHE_ENTRY_SIZES[0])
    return struct.pack("<II", 1, 8) + module


def make_bundles():
    return {
        "controls": {
            "member_sha256": "1" * 64,
            "collection_sha256": "2" * 64,
            "manifest_sha256": "3" * 64,
        },
        "B0": {
            "member_sha256": "4" * 64,
            "collection_sha256": "5" * 64,
            "manifest_sha256": "6" * 64,
        },
        "reserve": {
            "member_sha256": "7" * 64,
            "collection_sha256": "8" * 64,
            "manifest_sha256": "9" * 64,
        },
    }


def make_build(content_origin="placeholder"):
    return {
        "member": tbe.IMAGE,
        "collection": tbe.COLLECTION,
        "symbols": tbe.SYMBOLS,
        "probe": tbe.PROBE,
        "ranges": tbe.default_ranges(),
        "cache_container": cache_container_bytes(),
        "content_origin": content_origin,
    }


def _outer(offset_rel=tbe.OUTER_START):
    return {
        "name": "_load_static_trust_cache",
        "regs": {"X30": BASE + tbe.OUTER_RETURN},
        "offset_rel": offset_rel,
    }


def _amfi_return():
    return {"name": "amfi.return", "regs": {}, "offset_rel": 0x2010}


def _entry(offset_rel=tbe.MODULE_ENTRY):
    return {
        "name": be.MODULE_ENTRY_NAME,
        "regs": {"X30": BASE + tbe.MODULE_RETURN, "SP": tbe.ENTRY_SP},
        "offset_rel": offset_rel,
    }


def _return(raw, offset_rel=tbe.MODULE_RETURN):
    regs = {"X30": BASE + tbe.MODULE_RETURN, "SP": tbe.ENTRY_SP}
    if raw is not None:
        regs["X00"] = raw
    return {"name": be.MODULE_RETURN_NAME, "regs": regs, "offset_rel": offset_rel}


def _status(**overrides):
    status = {
        "entered_kernel": True,
        "finished": True,
        "trace_complete": True,
        "terminal_record": True,
        "observed_points": [tbe.MODULE_RETURN],
    }
    status.update(overrides)
    return status


def _private(identity=None):
    return {
        "process_launch_id": str(uuid.uuid4()),
        "seed_sha256": sha(os.urandom(16)),
        "trace_sha256": sha(os.urandom(16)),
        "trace_ref": "trace-evidence",
    }


def row_evidence(row_id, variant="healthy", private=None):
    """Synthetic evidence for one matrix row (and named negative variants)."""
    identity = private or _private()

    def guard(name):
        return {
            "frames": [],
            "fault": None,
            "panic": {"category": name, "format_ok": True, "entry_ok": True},
            "status": _status(),
            "private": identity,
        }

    if row_id == "ctl-base":
        return guard("missing-product")
    if row_id == "ctl-product":
        return guard("missing-manifest-properties")
    if row_id == "ctl-manifest":
        return {
            "frames": [],
            "fault": tbe.fault_iokit(),
            "panic": None,
            "status": _status(),
            "private": identity,
        }
    if row_id == "ctl-options":
        return guard("missing-chrp")
    if row_id == "ctl-nvram":
        return guard("missing-hash-method")
    if row_id == "ctl-sha384":
        return guard("missing-amfi")
    if row_id == "b0-sha384":
        return guard("missing-model")
    if row_id == "b0-model":
        if variant == "guarded-return":
            return {
                "frames": [
                    _outer(),
                    _amfi_return(),
                    _entry(),
                    _return(tbe.raw_return(0)),
                ],
                "fault": None,
                "panic": {
                    "category": "missing-model",
                    "format_ok": True,
                    "entry_ok": True,
                },
                "status": _status(),
                "private": identity,
            }
        if variant == "evidence-missing":
            return {
                "frames": [
                    _amfi_return(),
                    _outer(),
                    _entry(),
                    {"name": "caller.resume", "regs": {}, "offset_rel": 0x2200},
                ],
                "fault": tbe.fault_search(),
                "panic": None,
                "status": _status(),
                "private": identity,
            }
        if variant == "truncated":
            return {
                "frames": [_amfi_return(), _outer(), _entry()],
                "fault": tbe.fault_search(),
                "panic": None,
                "status": _status(trace_complete=False),
                "private": identity,
            }
        if variant == "conflict":
            bad = _entry()
            bad["regs"] = dict(bad["regs"], X30=BASE + 0x9990)
            return {
                "frames": [_amfi_return(), _outer(), bad],
                "fault": tbe.fault_search(),
                "panic": None,
                "status": _status(),
                "private": identity,
            }
        return {
            "frames": [_outer(), _amfi_return(), _entry()],
            "fault": tbe.fault_search(),
            "panic": None,
            "status": _status(),
            "private": identity,
        }
    if row_id == "b0-model-short":
        frames = [_amfi_return(), _outer(), _entry()]
        if variant == "prefix-long":
            frames = [*frames, {"name": "late.point", "regs": {}, "offset_rel": 0x2200}]
        if variant == "prefix-bad":
            frames = [
                *frames[:2],
                {"name": "other.point", "regs": {}, "offset_rel": 0x2200},
            ]
        if variant == "early-exit":
            return {
                "frames": frames,
                "fault": None,
                "panic": None,
                "status": _status(early_exit=True, timed_out=False),
                "private": identity,
            }
        return {
            "frames": frames,
            "fault": None,
            "panic": None,
            "status": _status(timed_out=True),
            "private": identity,
        }
    if row_id == "rsv-model":
        if variant in ("reject", "reject-panic"):
            frames = [
                _amfi_return(),
                _outer(),
                _entry(),
                _return(tbe.raw_return(0x24)),
            ]
            if variant == "reject-panic":
                return {
                    "frames": frames,
                    "fault": None,
                    "panic": {
                        "category": "missing-model",
                        "format_ok": True,
                        "entry_ok": True,
                    },
                    "status": _status(),
                    "private": identity,
                }
            return {
                "frames": frames,
                "fault": tbe.fault_search(),
                "panic": None,
                "status": _status(),
                "private": identity,
            }
        if variant == "unknown-code":
            frames = [
                _amfi_return(),
                _outer(),
                _entry(),
                _return(tbe.raw_return(0x7E)),
            ]
            return {
                "frames": frames,
                "fault": tbe.fault_search(),
                "panic": None,
                "status": _status(),
                "private": identity,
            }
        if variant == "value-missing":
            frames = [_amfi_return(), _outer(), _entry(), _return(None)]
            return {
                "frames": frames,
                "fault": tbe.fault_search(),
                "panic": None,
                "status": _status(),
                "private": identity,
            }
        if variant == "before-return-exception":
            frames = [_amfi_return(), _outer(), _entry()]
            return {
                "frames": frames,
                "fault": tbe.fault_search(),
                "panic": None,
                "status": _status(),
                "private": identity,
            }
        frames = [_amfi_return(), _outer(), _entry(), _return(tbe.raw_return(0))]
        return {
            "frames": frames,
            "fault": tbe.fault_search(),
            "panic": None,
            "status": _status(),
            "private": identity,
        }
    raise AssertionError(row_id)


class Recorder:
    """Launcher that counts calls and can inject variants or side effects."""

    def __init__(self, variants=None, private=None, hook=None):
        self.variants = variants or {}
        self.private = private
        self.hook = hook
        self.calls = []

    def __call__(self, row, bundle):
        self.calls.append((row["row_id"], bundle["role"]))
        if self.hook is not None:
            self.hook(row, bundle, len(self.calls))
        variant = self.variants.get(row["row_id"], "healthy")
        identity = self.private() if callable(self.private) else self.private
        return row_evidence(
            row["row_id"], variant, _private() if identity is None else identity
        )


def run_fixture(
    root,
    variants=None,
    private=None,
    hook=None,
    checklist=None,
    receipt=None,
    build=None,
    bundles=None,
    session_id=None,
    roots=None,
):
    roots = make_roots(root) if roots is None else roots
    receipt = make_receipt() if receipt is None else receipt
    checklist = make_checklist(roots) if checklist is None else checklist
    build = make_build() if build is None else build
    bundles = make_bundles() if bundles is None else bundles
    matrix = br.freeze_matrix(500)
    recorder = Recorder(variants, private, hook)
    session = br.run_session(
        matrix,
        bundles,
        roots,
        Path(root) / "session",
        receipt,
        checklist,
        build,
        recorder,
        project_base_sha=PROJECT_BASE,
        experiment_commit=EXPERIMENT,
        environment_digest="c" * 64,
        session_id=session_id,
    )
    return {
        "session": session,
        "recorder": recorder,
        "roots": roots,
        "matrix": matrix,
        "bundles": bundles,
        "checklist": checklist,
        "receipt": receipt,
        "session_dir": Path(root) / "session",
    }


class Admission(unittest.TestCase):
    """AC-R3-23 to AC-R3-26: preflight, admission refusals and exit codes."""

    def test_valid_admission_and_launch_counts(self):
        with tempfile.TemporaryDirectory() as td:
            fixture = run_fixture(td)
            self.assertEqual(fixture["session"]["exit_code"], 0)
            self.assertEqual(len(fixture["recorder"].calls), 10)
            for call in fixture["recorder"].calls:
                self.assertEqual(
                    call[1],
                    fixture["session"]["rows"][call[0]]["actual_spec"]["bundle_role"],
                )
            admission = json.loads(
                (fixture["session_dir"] / "admission.json").read_text()
            )
            self.assertEqual(admission["decision"], "admitted")
            for item in admission["items"]:
                self.assertEqual(item["identity_status"], "verified")
                self.assertEqual(item["decision"], "admitted")
                self.assertIsNotNone(item["expected"])
                self.assertIsNotNone(item["actual"])
                self.assertIsNotNone(item["anchor"])

    def assert_refused(self, transform, reason, launches=0):
        with tempfile.TemporaryDirectory() as td:
            roots = make_roots(td)
            checklist = make_checklist(roots, transform)
            outcome = run_fixture(td, checklist=checklist, roots=roots)
            session = outcome["session"]
            self.assertEqual(session["exit_code"], 3, reason)
            self.assertEqual(session["reason"], reason)
            self.assertEqual(session["launches"], 0)
            self.assertEqual(len(outcome["recorder"].calls), launches)
            self.assertFalse((outcome["session_dir"] / "runs").exists())
            admission = json.loads(
                (outcome["session_dir"] / "admission.json").read_text()
            )
            self.assertEqual(admission["decision"], "refused")
            self.assertEqual(admission["reason"], reason)
            self.assertFalse(admission["started"])
            self.assertEqual(admission["launches"], 0)

    def test_must_stop_input_mutations(self):
        def missing(checklist, roots):
            (roots["work"] / "inputs/kernel.bin").unlink()

        def no_anchor(checklist, roots):
            entry = checklist["inputs"][0]
            entry.pop("anchors")
            entry.pop("expected")

        def conflict(checklist, roots):
            checklist["inputs"][0]["anchors"] = {"a": "1" * 64, "b": "2" * 64}

        def mismatch(checklist, roots):
            checklist["inputs"][0]["expected"] = "0" * 64
            checklist["inputs"][0]["anchors"] = {"published": "0" * 64}

        cases = [
            (missing, "input-missing"),
            (no_anchor, "source-unverified"),
            (conflict, "source-unverified"),
            (mismatch, "digest-mismatch"),
        ]
        for transform, reason in cases:
            self.assert_refused(transform, reason)

    def test_must_stop_version_binding_and_receipt_mutations(self):
        def version_unknown(checklist, roots):
            checklist["versions"]["actual"].pop("qemu")

        def version_mismatch(checklist, roots):
            checklist["versions"]["actual"]["xnu"] = "12377.0.0"

        def bundle_invalid(checklist, roots):
            checklist["bundle"]["manifest_verified"] = False

        def binding_invalid(checklist, roots):
            checklist["bundle"]["manifest_inputs"] = ["member", "unknown"]

        def attachment_length(checklist, roots):
            checklist["attachment"]["actual_length"] = 57

        def attachment_digest(checklist, roots):
            checklist["attachment"]["actual_sha256"] = "0" * 64

        def attachment_loader(checklist, roots):
            checklist["attachment"]["loader_matches"] = False

        def code_changed(checklist, roots):
            checklist["controlled"]["changed"] = True

        def commit_unknown(checklist, roots):
            checklist["commit"]["actual"] = "not-a-commit"

        def tool_missing(checklist, roots):
            checklist["tool_available"] = False

        cases = [
            (version_unknown, "version-unknown"),
            (version_mismatch, "version-mismatch"),
            (bundle_invalid, "bundle-invalid"),
            (binding_invalid, "binding-invalid"),
            (attachment_length, "binding-invalid"),
            (attachment_digest, "binding-invalid"),
            (attachment_loader, "binding-invalid"),
            (code_changed, "code-changed"),
            (commit_unknown, "code-changed"),
            (tool_missing, "tool-unavailable"),
        ]
        for transform, reason in cases:
            self.assert_refused(transform, reason)

    def test_receipt_mutations(self):
        cases = [
            ({"status": "blocked"}, "receipt-invalid"),
            ({"selftest": "OK 29"}, "receipt-invalid"),
            ({"terms_count": 0}, "receipt-invalid"),
            ({"isolation": {"restrict": False}}, "isolation-failed"),
            ({"chain": []}, "receipt-invalid"),
            ({"checked_at": None}, "receipt-invalid"),
        ]
        for change, reason in cases:
            receipt = make_receipt(lambda item, change=change: item.update(change))
            with tempfile.TemporaryDirectory() as td:
                outcome = run_fixture(td, receipt=receipt)
                self.assertEqual(outcome["session"]["exit_code"], 3, reason)
                self.assertEqual(outcome["session"]["reason"], reason)
                self.assertEqual(len(outcome["recorder"].calls), 0)
                self.assertFalse((outcome["session_dir"] / "runs").exists())

    def test_unknown_content_origin_is_allowed(self):
        with tempfile.TemporaryDirectory() as td:
            build = make_build(content_origin="unknown")
            outcome = run_fixture(td, build=build)
            self.assertEqual(outcome["session"]["exit_code"], 0)
            run = outcome["session"]["runs"][0]
            self.assertEqual(run["cache_container"]["content_origin"], "unknown")
            self.assertEqual(run["cache_container"]["module_count"], 1)
            self.assertIs(run["trust_verified"], False)

    def test_bad_build_inputs_refuse_without_launch(self):
        for change, reason in (
            ({"probe": {"fault_sites": []}}, "abi-invalid"),
            ({"ranges": {}}, "range-invalid"),
        ):
            with tempfile.TemporaryDirectory() as td:
                build = {**make_build(), **change}
                outcome = run_fixture(td, build=build)
                self.assertEqual(outcome["session"]["exit_code"], 3)
                self.assertEqual(outcome["session"]["reason"], reason)
                self.assertEqual(len(outcome["recorder"].calls), 0)

    def test_parameter_errors_and_existing_output(self):
        with tempfile.TemporaryDirectory() as td:
            roots = make_roots(td)
            checklist = make_checklist(roots)
            matrix = br.freeze_matrix(500)
            (Path(td) / "session").mkdir()
            with self.assertRaises(br.UsageError):
                br.run_session(
                    matrix,
                    make_bundles(),
                    roots,
                    Path(td) / "session",
                    make_receipt(),
                    checklist,
                    make_build(),
                    Recorder(),
                    project_base_sha=PROJECT_BASE,
                    experiment_commit=EXPERIMENT,
                )
            out = Path(td) / "matrix.json"
            br.atomic_write_json(out, matrix)
            self.assertEqual(
                br.main(
                    [
                        "freeze",
                        "--group",
                        "matrix",
                        "--after-entry-short",
                        "0.5",
                        "--out",
                        str(out),
                        "--observation-check",
                        str(Path(td) / "check"),
                    ]
                ),
                2,
            )
            self.assertEqual(
                json.loads(out.read_text())["matrix_sha256"], matrix["matrix_sha256"]
            )
            self.assertEqual(
                br.main(
                    [
                        "freeze",
                        "--group",
                        "matrix",
                        "--after-entry-short",
                        "2.0",
                        "--out",
                        str(Path(td) / "x.json"),
                        "--observation-check",
                        str(Path(td) / "check"),
                    ]
                ),
                2,
            )
            self.assertEqual(
                br.main(
                    [
                        "freeze",
                        "--group",
                        "matrix",
                        "--out",
                        str(Path(td) / "missing/x.json"),
                        "--observation-check",
                        str(Path(td) / "check"),
                    ]
                ),
                2,
            )
            self.assertEqual(
                br.main(
                    [
                        "freeze",
                        "--group",
                        "matrix",
                        "--after-entry-short",
                        "0.5",
                        "--out",
                        str(Path(td) / "no-check.json"),
                    ]
                ),
                3,
            )

    def test_short_limit_range(self):
        with self.assertRaises(br.UsageError):
            br.freeze_matrix(0)
        with self.assertRaises(br.UsageError):
            br.freeze_matrix(1001)
        matrix = br.freeze_matrix(1)
        short = next(row for row in matrix["rows"] if row["row_id"] == "b0-model-short")
        self.assertEqual(short["limits"]["after_entry_ms"], 1)
        default = next(row for row in matrix["rows"] if row["row_id"] == "b0-model")
        self.assertEqual(
            default["limits"], {"total_ms": 180000, "after_entry_ms": 75000}
        )


class SuiteAdmission(unittest.TestCase):
    """AC-R3-57/58 entry points: admit_suite refuses unverified suites."""

    def suite(self, klass, planned):
        return {
            "suite": "clock",
            "class": klass,
            "planned_launches": planned,
            "test_ids": ["test_clock.EarlyClock.test_live"],
        }

    def inputs(self, verified=True, missing=False):
        digest = "a" * 64
        items = []
        for name in ("clock.adt", "kernel.macho"):
            item = {
                "input": name,
                "required": True,
                "expected": digest if verified else None,
                "actual": None if missing else digest,
                "anchors": {"published": digest} if verified else None,
                "content_origin": "placeholder",
            }
            items.append(item)
        return items

    def test_launching_suite_refused_when_source_unverified(self):
        record = br.admit_suite(
            self.suite("launching", 3), self.inputs(verified=False), make_receipt()
        )
        self.assertEqual(record["decision"], "refused")
        self.assertEqual(record["reason"], "source-unverified")
        self.assertEqual(record["planned_launches"], 0)
        self.assertEqual(record["actual_launches"], 0)
        self.assertEqual(record["exit_code"], 3)
        self.assertEqual(record["input_identity"], "unverified")
        self.assertIsNone(record["started_at"])

    def test_launching_suite_refusals(self):
        cases = [
            (self.inputs(missing=True), "input-missing"),
            (
                [
                    {
                        "input": "clock.adt",
                        "required": True,
                        "expected": "a" * 64,
                        "actual": "b" * 64,
                        "anchors": {"published": "a" * 64},
                    }
                ],
                "digest-mismatch",
            ),
            (
                [
                    {
                        "input": "clock.adt",
                        "required": True,
                        "expected": "a" * 64,
                        "actual": "a" * 64,
                        "anchors": {"published": "a" * 64, "archive": "b" * 64},
                    }
                ],
                "source-unverified",
            ),
        ]
        for inputs, reason in cases:
            record = br.admit_suite(self.suite("launching", 3), inputs, make_receipt())
            self.assertEqual(record["decision"], "refused")
            self.assertEqual(record["reason"], reason)
            self.assertEqual(
                (record["planned_launches"], record["actual_launches"]), (0, 0)
            )
            self.assertEqual(record["exit_code"], 3)
        receipt = make_receipt(lambda item: item.update({"status": "blocked"}))
        record = br.admit_suite(self.suite("launching", 3), self.inputs(), receipt)
        self.assertEqual(
            (record["decision"], record["reason"]), ("refused", "receipt-invalid")
        )
        self.assertEqual(record["exit_code"], 3)

    def test_launching_suite_admitted(self):
        record = br.admit_suite(
            self.suite("launching", 3), self.inputs(), make_receipt()
        )
        self.assertEqual(record["decision"], "admitted")
        self.assertIsNone(record["reason"])
        self.assertEqual(record["planned_launches"], 3)
        self.assertIsNone(record["actual_launches"])
        self.assertEqual(record["exit_code"], 0)
        self.assertEqual(record["input_identity"], "verified")
        self.assertTrue(
            all(item["identity_status"] == "verified" for item in record["admission"])
        )

    def test_offline_suite_shares_the_unverified_fixture(self):
        record = br.admit_suite(
            self.suite("offline", 0), self.inputs(verified=False), make_receipt()
        )
        self.assertEqual(record["decision"], "admitted")
        self.assertIsNone(record["reason"])
        self.assertEqual(
            (record["planned_launches"], record["actual_launches"]), (0, 0)
        )
        self.assertEqual(record["exit_code"], 0)
        self.assertEqual(record["input_identity"], "unverified")
        verified = br.admit_suite(
            self.suite("offline", 0), self.inputs(), make_receipt()
        )
        self.assertEqual(verified["input_identity"], "verified")

    def test_offline_suite_refuses_missing_or_mismatch(self):
        missing = self.inputs(missing=True)
        record = br.admit_suite(self.suite("offline", 0), missing, make_receipt())
        self.assertEqual(record["decision"], "refused")
        self.assertEqual(record["reason"], "input-missing")
        self.assertEqual(record["exit_code"], 3)
        self.assertEqual(record["actual_launches"], 0)
        mismatch = [
            {
                "input": "clock.adt",
                "required": True,
                "expected": "a" * 64,
                "actual": "b" * 64,
                "anchors": {"published": "a" * 64},
            }
        ]
        record = br.admit_suite(self.suite("offline", 0), mismatch, make_receipt())
        self.assertEqual(
            (record["decision"], record["reason"]), ("refused", "digest-mismatch")
        )

    def test_suite_launch_count_and_exit_resolution(self):
        record = br.admit_suite(
            self.suite("launching", 3), self.inputs(), make_receipt()
        )
        self.assertEqual(br.suite_exit_code(record, actual_launches=3, suite_exit=0), 0)
        record = br.admit_suite(
            self.suite("launching", 3), self.inputs(), make_receipt()
        )
        self.assertEqual(br.suite_exit_code(record, actual_launches=2, suite_exit=0), 4)
        self.assertEqual(record["reason"], "launch-count-mismatch")
        record = br.admit_suite(
            self.suite("launching", 3), self.inputs(), make_receipt()
        )
        record["decision"] = "admitted"
        self.assertEqual(br.suite_exit_code(record, actual_launches=3, suite_exit=1), 1)


def rebuild_record(**overrides):
    digest = "5" * 64
    record = {
        "suite": "fileset-0.22",
        "piece": "ordered/member.macho",
        "method": "recompile-from-archive",
        "commands": ["./build-member.sh"],
        "tool_versions": {"clang": "19.1.7", "ld": "19.1.7"},
        "inputs": [
            {
                "alias": "member-source",
                "sha256": digest,
                "archive_member": "T970-XNU-0.22/member-source",
                "source": "archive",
            }
        ],
        "origin_members": [
            {
                "alias": "clang",
                "sha256": digest,
                "archive_member": "T970-XNU-0.22/tools/clang",
                "source": "archive",
            }
        ],
        "output_sha256": "a" * 64,
        "history_field": "chained_sha256",
        "expected": "b" * 64,
        "actual": "b" * 64,
        "matches": True,
        "step0_receipt_ref": "env-receipt",
        "build_record_ref": "labvm-build-1",
        "copy_alias": "HIST/rebuild/fileset-0.22",
        "location": {"tree": "LAB", "vm": "LABVM", "copy": "independent"},
    }
    record.update(overrides)
    return record


class RebuildEvidence(unittest.TestCase):
    """Q1 option 3: rebuild evidence validation and refusal conditions."""

    def suite(self, records):
        return {
            "suite": "fileset",
            "class": "offline",
            "planned_launches": 0,
            "rebuild_records": records,
        }

    def inputs(self, origin="rebuild"):
        digest = "a" * 64
        return [
            {
                "input": "ordered/member.macho",
                "required": True,
                "expected": digest,
                "actual": digest,
                "anchors": {"published": digest},
                "content_origin": "placeholder",
                "origin": origin,
            }
        ]

    def test_valid_rebuild_record_is_admitted_but_marked(self):
        record = rebuild_record()
        self.assertEqual(br.validate_rebuild_record(record), [])
        result = br.admit_suite(self.suite([record]), self.inputs(), make_receipt())
        self.assertEqual(result["decision"], "admitted")
        self.assertIs(result["rebuild"], True)
        self.assertEqual(result["rebuild_problems"], [])
        self.assertEqual(result["input_identity"], "verified")
        self.assertEqual(result["planned_launches"], 0)
        # non-rebuild suites are untouched
        plain = br.admit_suite(
            self.suite([]), self.inputs(origin="archive"), make_receipt()
        )
        self.assertIs(plain["rebuild"], False)
        self.assertEqual(plain["decision"], "admitted")

    def test_location_outside_labvm_refused(self):
        record = rebuild_record(
            location={"tree": "host", "vm": "LABVM", "copy": "independent"}
        )
        self.assertIn("location-outside-labvm", br.validate_rebuild_record(record))
        result = br.admit_suite(self.suite([record]), self.inputs(), make_receipt())
        self.assertEqual(result["decision"], "refused")
        self.assertEqual(result["reason"], "source-unverified")
        self.assertEqual(result["exit_code"], 3)
        self.assertEqual(result["actual_launches"], 0)

    def test_forbidden_or_external_sources_refused(self):
        external = rebuild_record(
            inputs=[
                {
                    "alias": "src",
                    "sha256": "5" * 64,
                    "archive_member": "T970-XNU-0.22/src",
                    "source": "network",
                }
            ]
        )
        self.assertIn("forbidden-source", br.validate_rebuild_record(external))
        bare = rebuild_record(
            inputs=[{"alias": "src", "sha256": "5" * 64, "source": "archive"}]
        )
        self.assertIn("source-outside-archive", br.validate_rebuild_record(bare))
        for record in (external, bare):
            result = br.admit_suite(self.suite([record]), self.inputs(), make_receipt())
            self.assertEqual(result["decision"], "refused")
            self.assertEqual(result["reason"], "source-unverified")

    def test_pin_mismatch_refused_as_digest_mismatch(self):
        record = rebuild_record(expected="c" * 64, actual="b" * 64, matches=False)
        self.assertIn("not-equivalent", br.validate_rebuild_record(record))
        result = br.admit_suite(self.suite([record]), self.inputs(), make_receipt())
        self.assertEqual(result["decision"], "refused")
        self.assertEqual(result["reason"], "digest-mismatch")

    def test_missing_record_and_missing_fields_refused(self):
        result = br.admit_suite(self.suite([]), self.inputs(), make_receipt())
        self.assertEqual(result["decision"], "refused")
        self.assertEqual(result["reason"], "source-unverified")
        record = rebuild_record()
        record.pop("commands")
        self.assertTrue(
            any(
                problem == "missing-field:commands"
                for problem in br.validate_rebuild_record(record)
            )
        )
        unknown = rebuild_record(piece="linked/other.o")
        self.assertIn("unknown-piece", br.validate_rebuild_record(unknown))
        wrong_history = rebuild_record(matches=None)
        self.assertIn("history-missing", br.validate_rebuild_record(wrong_history))


class Persistence(unittest.TestCase):
    """AC-R3-25, AC-R3-27: started first, atomic records, interruption."""

    def test_started_written_before_process(self):
        with tempfile.TemporaryDirectory() as td:
            seen = []

            def hook(row, bundle, count):
                runs = Path(td) / "session/runs"
                started = sorted(p.name for p in runs.glob("*.started.json"))
                seen.append(
                    (
                        row["row_id"],
                        len(list(runs.glob("*.json"))) - len(started),
                        len(started),
                    )
                )

            outcome = run_fixture(td, hook=hook)
            self.assertEqual(len(seen), 10)
            for index, (_row, finished_files, started_files) in enumerate(
                seen, start=1
            ):
                self.assertEqual(started_files, index)
                self.assertEqual(finished_files, index - 1)
            runs_dir = outcome["session_dir"] / "runs"
            self.assertEqual(len(list(runs_dir.glob("*.started.json"))), 10)
            for path in runs_dir.glob("*.json"):
                self.assertFalse(path.name.startswith("."))
                json.loads(path.read_text())

    def test_interrupted_launch_keeps_previous_records(self):
        with tempfile.TemporaryDirectory() as td:

            def hook(row, bundle, count):
                if count == 3:
                    raise RuntimeError("process killed")

            outcome = run_fixture(td, hook=hook)
            session = outcome["session"]
            self.assertEqual(session["exit_code"], 4)
            self.assertEqual(session["stop_reason"], "interrupted")
            self.assertEqual(len(session["runs"]), 3)
            for run in session["runs"][:2]:
                self.assertIs(run["row_complete"], True)
                self.assertEqual(run["state"], "finished")
            broken = session["runs"][2]
            self.assertEqual(broken["state"], "interrupted")
            self.assertIs(broken["row_complete"], False)
            self.assertEqual(broken["incomplete_reason"], "interrupted")
            self.assertEqual(broken["stop"]["outcome"], "unknown")
            self.assertEqual(broken["stop"]["reason"], "interrupted")
            self.assertIsNotNone(broken["finished_at"])
            on_disk = json.loads(
                (
                    outcome["session_dir"] / "runs" / f"{broken['run_id']}.json"
                ).read_text()
            )
            self.assertEqual(on_disk["state"], "interrupted")
            self.assertEqual(
                len(list((outcome["session_dir"] / "runs").glob("*.json"))), 6
            )

    def test_unknown_stop_keeps_stage_sequence_and_reason(self):
        with tempfile.TemporaryDirectory() as td:
            roots = make_roots(td)
            checklist = make_checklist(roots)
            matrix = br.freeze_matrix(500)

            def launcher(row, bundle):
                private = _private()
                if row["row_id"] == "b0-model-short":
                    return {
                        "frames": [_amfi_return(), _outer(), _entry()],
                        "fault": None,
                        "panic": {
                            "category": "unregistered-panic",
                            "format_ok": True,
                            "entry_ok": True,
                        },
                        "status": _status(),
                        "private": private,
                    }
                return row_evidence(row["row_id"], "healthy", private)

            session = br.run_session(
                matrix,
                make_bundles(),
                roots,
                Path(td) / "session",
                make_receipt(),
                checklist,
                make_build(),
                launcher,
                project_base_sha=PROJECT_BASE,
                experiment_commit=EXPERIMENT,
            )
            self.assertEqual(session["exit_code"], 4)
            run = next(r for r in session["runs"] if r["row_id"] == "b0-model-short")
            self.assertEqual(run["stop"]["outcome"], "unknown")
            self.assertEqual(run["stop"]["reason"], "panic-unregistered")
            self.assertEqual(run["unknown_reason"], "panic-unregistered")
            self.assertEqual(run["phase"], "after-entry")
            self.assertEqual(len(run["checkpoints"]), 3)
            self.assertEqual(
                [c["name"] for c in run["checkpoints"]][:3],
                [
                    "amfi.return",
                    "_load_static_trust_cache",
                    be.MODULE_ENTRY_NAME,
                ],
            )
            self.assertIs(run["row_complete"], False)

    def test_input_change_after_first_launch_stops_remaining(self):
        with tempfile.TemporaryDirectory() as td:
            roots = make_roots(td)
            checklist = make_checklist(roots)
            matrix = br.freeze_matrix(500)
            target = roots["work"] / "inputs/kernel.bin"

            def launcher(row, bundle):
                if row["row_id"] == "b0-model":
                    target.write_bytes(b"changed-mid-run")
                return row_evidence(row["row_id"], "healthy", _private())

            session = br.run_session(
                matrix,
                make_bundles(),
                roots,
                Path(td) / "session",
                make_receipt(),
                checklist,
                make_build(),
                launcher,
                project_base_sha=PROJECT_BASE,
                experiment_commit=EXPERIMENT,
            )
            self.assertEqual(session["exit_code"], 4)
            self.assertEqual(session["stop_reason"], "input-changed")
            self.assertEqual(len(session["runs"]), 1)
            self.assertEqual(session["runs"][0]["row_id"], "b0-model")
            for run in session["runs"]:
                self.assertIs(run["row_complete"], True)
            self.assertEqual(
                len(list((Path(td) / "session/runs").glob("*.started.json"))), 1
            )

    def test_toolchain_environment_and_linker_preflight(self):
        with tempfile.TemporaryDirectory() as td:
            work = Path(td) / "work"
            (work / "toolchain/bin").mkdir(parents=True)
            (work / "toolchain/lib").mkdir()
            env = br.tool_environment(work)
            self.assertEqual(env["PATH"], str(work / "toolchain/bin"))
            self.assertEqual(env["LD_LIBRARY_PATH"], str(work / "toolchain/lib"))
            missing = br.check_linker(work)
            self.assertFalse(missing["ok"])
            self.assertEqual(missing["reason"], "tool-unavailable")
            linker = work / "toolchain/bin/ld.lld"
            linker.write_text("#!/bin/sh\necho 'LLD 19.1.7'\n")
            linker.chmod(linker.stat().st_mode | stat.S_IXUSR)
            env = br.tool_environment(
                work, {"PATH": "/usr/bin:/bin", "LD_LIBRARY_PATH": "/bad"}
            )
            self.assertEqual(env["PATH"], str(work / "toolchain/bin"))
            self.assertNotIn("/bad", env["LD_LIBRARY_PATH"])
            result = br.check_linker(work)
            self.assertTrue(result["ok"])
            self.assertIn("LLD 19.1.7", result["version"])
            empty = br.check_linker(Path(td) / "empty")
            self.assertFalse(empty["ok"])
            self.assertEqual(empty["reason"], "tool-unavailable")

    def test_linker_version_falls_back_to_dash_v(self):
        with tempfile.TemporaryDirectory() as td:
            work = Path(td) / "work"
            binary = work / "toolchain/bin"
            binary.mkdir(parents=True)
            linker = binary / "ld"
            linker.write_text(
                "#!/bin/sh\n"
                'if [ "$1" = "--version" ]; then echo "unknown option" >&2; exit 1; fi\n'
                "echo '@(#)PROGRAM:ld  PROJECT:ld64-956.6'\n"
            )
            linker.chmod(linker.stat().st_mode | stat.S_IXUSR)
            result = br.check_linker(work)
            self.assertTrue(result["ok"])
            self.assertIn("ld64-956.6", result["version"])


class CrossSessionCases(unittest.TestCase):
    """AC-R3-29 to AC-R3-31 and AC-R3-42 to AC-R3-45: repeat verdicts."""

    def two_sessions(self, root, variants_a=None, variants_b=None, **kwargs):
        first = run_fixture(Path(root) / "a", variants=variants_a, **kwargs)
        second = run_fixture(Path(root) / "b", variants=variants_b, **kwargs)
        report = br.repeat_sessions(
            first["session_dir"], second["session_dir"], first["matrix"]
        )
        return first, second, report

    def test_repeatable_and_orders(self):
        with tempfile.TemporaryDirectory() as td:
            first, second, report = self.two_sessions(td)
            self.assertEqual(report["verdict"], "repeatable")
            self.assertEqual(report["exit_code"], 0)
            self.assertTrue(report["independent"])
            self.assertEqual(
                report["coverage_missing"],
                {
                    first["session"]["session_id"]: [],
                    second["session"]["session_id"]: [],
                },
            )
            self.assertEqual(
                [item["row_id"] for item in report["items"]], list(br.P1_ROW_IDS)
            )
            self.assertTrue(all(item["consistent"] for item in report["items"]))
            # out-of-order storage still repeats
            left = br.load_session(first["session_dir"])
            right = br.load_session(second["session_dir"])
            left["runs"] = list(reversed(left["runs"]))
            right["runs"] = sorted(
                right["runs"], key=lambda run: run["ordinal"], reverse=True
            )
            shuffled = be.compare(first["matrix"], left, right)
            self.assertEqual(shuffled["verdict"], "repeatable")
            self.assertEqual(shuffled["exit_code"], 0)

    def test_edge_sessions_write_reports(self):
        with tempfile.TemporaryDirectory() as td:
            first, second, _ = self.two_sessions(td)
            out = Path(td) / "repeat.json"
            code = br.main(
                [
                    "repeat",
                    str(first["session_dir"]),
                    str(second["session_dir"]),
                    "--matrix",
                    str(self._matrix_file(td, first["matrix"])),
                    "--json",
                    str(out),
                ]
            )
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out.read_text())["verdict"], "repeatable")

    def _matrix_file(self, root, matrix):
        path = Path(root) / "matrix.json"
        if not path.exists():
            br.atomic_write_json(path, matrix)
        return path

    def test_divergent_returns_five(self):
        with tempfile.TemporaryDirectory() as td:
            first, second, report = self.two_sessions(
                td, variants_b={"rsv-model": "reject"}
            )
            self.assertEqual(report["verdict"], "divergent")
            self.assertEqual(report["exit_code"], 5)
            missing = report["coverage_missing"][second["session"]["session_id"]]
            self.assertIn("returned", missing)
            self.assertEqual(
                report["coverage_missing"][first["session"]["session_id"]], []
            )
            self.assertTrue(
                any(entry["kind"] == "divergent" for entry in report["differences"])
            )

    def test_coverage_insufficient_x11_and_x14(self):
        with tempfile.TemporaryDirectory() as td:
            variants = {"rsv-model": "reject"}
            first, second, report = self.two_sessions(
                td, variants_a=variants, variants_b=variants
            )
            self.assertEqual(first["session"]["exit_code"], 0)
            self.assertEqual(
                first["session"]["coverage"], ["rejected", "exception", "timeout"]
            )
            self.assertEqual(first["session"]["coverage_missing"], ["returned"])
            self.assertEqual(report["verdict"], "coverage-insufficient")
            self.assertEqual(report["exit_code"], 4)
            for session in (first["session"], second["session"]):
                self.assertEqual(
                    report["coverage_missing"][session["session_id"]], ["returned"]
                )
            self.assertEqual(
                report["coverage"][first["session"]["session_id"]]["tc_return"],
                "observed",
            )
            self.assertEqual(
                [item["row_id"] for item in report["items"]], list(br.P1_ROW_IDS)
            )
            # X14: aux records cannot fill the missing class
            aux_run = dict(first["session"]["runs"][-1])
            aux_run.update({"matrix": False, "run_id": str(uuid.uuid4())})
            self.assertEqual(be.run_coverage(aux_run), [])
            again = br.repeat_sessions(
                first["session_dir"], second["session_dir"], first["matrix"]
            )
            self.assertEqual(again["verdict"], "coverage-insufficient")
            self.assertEqual(again["exit_code"], 4)

    def test_guard_only_rejection_marks_tc_return_not_observed(self):
        with tempfile.TemporaryDirectory() as td:
            first, _second, report = self.two_sessions(td)
            self.assertEqual(report["verdict"], "repeatable")
            self.assertEqual(
                report["coverage"][first["session"]["session_id"]]["tc_return"],
                "not-observed",
            )
            self.assertEqual(
                report["coverage"][first["session"]["session_id"]]["sources"],
                ["guard-panic"],
            )
        with tempfile.TemporaryDirectory() as td:
            variants = {"rsv-model": "reject"}
            _first, _second, report = self.two_sessions(
                td, variants_a=variants, variants_b=variants
            )
            self.assertEqual(
                report["coverage"][_first["session"]["session_id"]]["tc_return"],
                "observed",
            )

    def test_insufficient_missing_and_incomplete_rows(self):
        with tempfile.TemporaryDirectory() as td:
            first, second, _ = self.two_sessions(td)
            left = br.load_session(first["session_dir"])
            right = br.load_session(second["session_dir"])
            del left["runs"][0]
            report = be.compare(first["matrix"], left, right)
            self.assertEqual(report["verdict"], "insufficient")
            self.assertEqual(report["exit_code"], 4)
            self.assertTrue(
                any(entry["kind"] == "missing" for entry in report["differences"])
            )
        with tempfile.TemporaryDirectory() as td:
            first, second, _ = self.two_sessions(
                td, variants_b={"b0-model": "truncated"}
            )
            self.assertEqual(second["session"]["exit_code"], 4)
            report = br.repeat_sessions(
                first["session_dir"], second["session_dir"], first["matrix"]
            )
            self.assertEqual(report["verdict"], "insufficient")
            self.assertEqual(report["exit_code"], 4)

    def test_not_independent(self):
        fixed = _private()
        with tempfile.TemporaryDirectory() as td:
            _first, _second, report = self.two_sessions(td, private=lambda: fixed)
            self.assertFalse(report["independent"])
            self.assertEqual(report["verdict"], "not-independent")
            self.assertEqual(report["exit_code"], 5)

    def test_not_independent_within_one_session(self):
        with tempfile.TemporaryDirectory() as td:
            first, second, _ = self.two_sessions(td)
            right = br.load_session(second["session_dir"])
            right["runs"][1]["private"]["seed_sha256"] = right["runs"][0]["private"][
                "seed_sha256"
            ]
            report = be.compare(
                first["matrix"], br.load_session(first["session_dir"]), right
            )
            self.assertEqual(report["verdict"], "not-independent")
            self.assertEqual(report["exit_code"], 5)

    def test_not_comparable(self):
        with tempfile.TemporaryDirectory() as td:
            other_bundles = make_bundles()
            other_bundles["B0"]["member_sha256"] = "a" * 64
            _first = run_fixture(Path(td) / "a")
            _second = run_fixture(Path(td) / "b", bundles=other_bundles)
            report = br.repeat_sessions(
                _first["session_dir"], _second["session_dir"], _first["matrix"]
            )
            self.assertEqual(report["verdict"], "not-comparable")
            self.assertEqual(report["exit_code"], 5)
            mismatched = [
                row_id
                for row_id, entry in report["fingerprints"].items()
                if not entry["match"]
            ]
            self.assertEqual(
                sorted(mismatched),
                ["b0-model", "b0-model-short", "b0-sha384"],
            )

    def test_timeout_prefix_is_excluded(self):
        with tempfile.TemporaryDirectory() as td:
            _first, _second, report = self.two_sessions(
                td, variants_b={"b0-model-short": "prefix-long"}
            )
            self.assertEqual(report["verdict"], "repeatable")
            self.assertEqual(len(report["excluded"]), 1)
            entry = report["excluded"][0]
            self.assertEqual(entry["row_id"], "b0-model-short")
            self.assertEqual(entry["lengths"], [3, 4])
            self.assertEqual(entry["difference"], 1)
        with tempfile.TemporaryDirectory() as td:
            _first, _second, report = self.two_sessions(
                td, variants_b={"b0-model-short": "prefix-bad"}
            )
            self.assertEqual(report["verdict"], "divergent")
            self.assertEqual(report["exit_code"], 5)

    def test_invalid_matrix_mutations(self):
        with tempfile.TemporaryDirectory() as td:
            first, second, _ = self.two_sessions(td)
            matrix = first["matrix"]

            def check(left, right, mat=None):
                return be.compare(mat or matrix, left, right)

            base_left = br.load_session(first["session_dir"])
            base_right = br.load_session(second["session_dir"])

            # duplicate row inside one session
            left = json.loads(json.dumps(base_left))
            extra = json.loads(json.dumps(left["runs"][0]))
            extra["run_id"] = "dup-run"
            extra["row_id"] = left["runs"][0]["row_id"]
            left["runs"].append(extra)
            self.assertEqual(check(left, base_right)["verdict"], "invalid-matrix")
            # unknown row
            left = json.loads(json.dumps(base_left))
            left["runs"][0]["row_id"] = "aux-row"
            self.assertEqual(check(left, base_right)["verdict"], "invalid-matrix")
            # aux record mixed into session
            left = json.loads(json.dumps(base_left))
            left["runs"][0]["matrix"] = False
            self.assertEqual(check(left, base_right)["verdict"], "invalid-matrix")
            # swapped rows
            left = json.loads(json.dumps(base_left))
            by_row = {run["row_id"]: run for run in left["runs"]}
            long_row, short_row = by_row["b0-model"], by_row["b0-model-short"]
            left["runs"] = [
                run
                for run in left["runs"]
                if run["row_id"] not in ("b0-model", "b0-model-short")
            ] + [
                {**long_row, "row_id": "b0-model-short"},
                {**short_row, "row_id": "b0-model"},
            ]
            self.assertEqual(check(left, base_right)["verdict"], "invalid-matrix")
            # row spec digest mismatch
            left = json.loads(json.dumps(base_left))
            left["runs"][0]["row_spec_sha256"] = "0" * 64
            self.assertEqual(check(left, base_right)["verdict"], "invalid-matrix")
            # actual spec mismatch
            left = json.loads(json.dumps(base_left))
            left["runs"][0]["actual_spec"]["observer"] = "gdbstub"
            self.assertEqual(check(left, base_right)["verdict"], "invalid-matrix")
            # matrix digest differs between sessions
            left = json.loads(json.dumps(base_left))
            left["matrix_sha256"] = "0" * 64
            self.assertEqual(check(left, base_right)["verdict"], "invalid-matrix")
            # matrix record itself tampered
            bad_matrix = json.loads(json.dumps(matrix))
            bad_matrix["matrix_sha256"] = "0" * 64
            self.assertEqual(
                check(base_left, base_right, bad_matrix)["verdict"], "invalid-matrix"
            )
            bad_matrix = json.loads(json.dumps(matrix))
            bad_matrix["rows"][0]["limits"]["after_entry_ms"] = 999999
            self.assertEqual(
                check(base_left, base_right, bad_matrix)["verdict"], "invalid-matrix"
            )

    def test_precedence_orders(self):
        with tempfile.TemporaryDirectory() as td:
            fixed = _private()
            first, second, _ = self.two_sessions(td, private=lambda: fixed)
            left = br.load_session(first["session_dir"])
            right = br.load_session(second["session_dir"])
            # invalid-matrix outranks not-independent
            left["matrix_sha256"] = "0" * 64
            report = be.compare(first["matrix"], left, right)
            self.assertEqual(report["verdict"], "invalid-matrix")
        with tempfile.TemporaryDirectory() as td:
            first, second, _ = self.two_sessions(td, private=lambda: _private())
            left = br.load_session(first["session_dir"])
            right = br.load_session(second["session_dir"])
            # build a not-independent + divergent combination: not-independent wins
            right["runs"][1]["private"]["seed_sha256"] = left["runs"][1]["private"][
                "seed_sha256"
            ]
            right["runs"] = [
                {**run, "stop": {**run["stop"], "category": "other"}}
                if run["row_id"] == "rsv-model"
                else run
                for run in right["runs"]
            ]
            report = be.compare(first["matrix"], left, right)
            self.assertEqual(report["verdict"], "not-independent")
        with tempfile.TemporaryDirectory() as td:
            variants = {"rsv-model": "reject"}
            first, second, _ = self.two_sessions(
                td, variants_a=variants, variants_b={"rsv-model": "healthy"}
            )
            # divergent outranks coverage-insufficient
            report = br.repeat_sessions(
                first["session_dir"], second["session_dir"], first["matrix"]
            )
            self.assertEqual(report["verdict"], "divergent")
            self.assertEqual(report["exit_code"], 5)


class R4SessionRules(unittest.TestCase):
    """AC-R4-79/81/83: candidate set binding, private ids and divergence."""

    def run_with(self, root, matrix, build, **kwargs):
        roots = make_roots(root)
        receipt = make_receipt()
        checklist = make_checklist(roots)
        recorder = Recorder(**kwargs)
        session = br.run_session(
            matrix,
            make_bundles(),
            roots,
            Path(root) / "session",
            receipt,
            checklist,
            build,
            recorder,
            project_base_sha=PROJECT_BASE,
            experiment_commit=EXPERIMENT,
        )
        return session, recorder

    def test_callsite_set_mismatch_refused_zero_launch(self):
        with tempfile.TemporaryDirectory() as td:
            calls = {role: "a" * 64 for role in ("controls", "B0", "reserve")}
            matrix = br.freeze_matrix(500, callsites=calls)
            session, recorder = self.run_with(td, matrix, make_build())
            self.assertEqual(session["exit_code"], 3)
            self.assertEqual(session["status"], "not-run")
            self.assertEqual(session["reason"], "callsite-set-mismatch")
            self.assertEqual(recorder.calls, [])
            self.assertFalse((Path(td) / "session" / "runs").exists())
            admission = json.loads(
                (Path(td) / "session" / "admission.json").read_text()
            )
            self.assertFalse(admission["started"])
            self.assertEqual(admission["launches"], 0)

    def test_callsite_unobserved_refused_zero_launch(self):
        with tempfile.TemporaryDirectory() as td:
            build = make_build()
            build["observed_points"] = [tbe.MODULE_RETURN]
            session, recorder = self.run_with(td, br.freeze_matrix(500), build)
            self.assertEqual(session["reason"], "callsite-unobserved")
            self.assertEqual(session["exit_code"], 3)
            self.assertEqual(recorder.calls, [])
            self.assertFalse((Path(td) / "session" / "runs").exists())

    def test_complete_observation_list_admitted(self):
        with tempfile.TemporaryDirectory() as td:
            build = make_build()
            build["observed_points"] = [
                tbe.OUTER_START,
                tbe.MODULE_ENTRY,
                tbe.MODULE_RETURN,
                tbe.OUTER_RETURN,
            ]
            session, recorder = self.run_with(td, br.freeze_matrix(500), build)
            self.assertEqual(session["exit_code"], 0)
            self.assertEqual(len(recorder.calls), 10)

    def test_matrix_callsites_digest_recorded_and_checked(self):
        with tempfile.TemporaryDirectory() as td:
            digest = tbe.SITES["callsites_sha256"]
            calls = {role: digest for role in ("controls", "B0", "reserve")}
            matrix = br.freeze_matrix(500, callsites=calls)
            session, recorder = self.run_with(td, matrix, make_build())
            self.assertEqual(session["exit_code"], 0)
            self.assertEqual(len(recorder.calls), 10)
            for run in session["runs"]:
                self.assertEqual(run["callsites_sha256"], digest)
                self.assertEqual(run["actual_spec"]["callsites_sha256"], digest)
                if run["calls"]:
                    self.assertEqual(run["calls"][0]["callsite_id"], "cs-1")

    def test_missing_private_ids_not_fabricated(self):
        with tempfile.TemporaryDirectory() as td:
            session, _ = self.run_with(
                td,
                br.freeze_matrix(500),
                make_build(),
                private={"trace_ref": "trace-missing"},
            )
            self.assertEqual(session["exit_code"], 4)
            for run in session["runs"]:
                private = run["private"]
                self.assertIsNone(private["process_launch_id"])
                self.assertIsNone(private["seed_sha256"])
                self.assertIsNone(private["trace_sha256"])
                self.assertEqual(run["incomplete_reason"], "private-id-missing")
                self.assertFalse(run["row_complete"])
                self.assertEqual(run["evidence_status"], "incomplete")
                self.assertEqual(run["coverage"], [])
                self.assertEqual(
                    sorted(run["private_id_missing"]),
                    ["process_launch_id", "seed_sha256", "trace_sha256"],
                )
                for key in (
                    "process_launch_id",
                    "seed_sha256",
                    "trace_sha256",
                ):
                    self.assertIn(key, run["incomplete_reasons"])

    def test_partial_private_ids_listed(self):
        with tempfile.TemporaryDirectory() as td:
            identity = _private()
            identity["seed_sha256"] = None
            session, _ = self.run_with(
                td, br.freeze_matrix(500), make_build(), private=identity
            )
            for run in session["runs"]:
                self.assertEqual(run["private_id_missing"], ["seed_sha256"])
                self.assertIsNone(run["private"]["seed_sha256"])
                self.assertEqual(
                    run["private"]["process_launch_id"], identity["process_launch_id"]
                )
                self.assertFalse(run["row_complete"])
                self.assertEqual(run["incomplete_reason"], "private-id-missing")

    def test_x22_callsite_divergence_returns_five(self):
        with tempfile.TemporaryDirectory() as td:
            first = run_fixture(Path(td) / "a")
            second = run_fixture(Path(td) / "b")
            report = br.repeat_sessions(
                first["session_dir"], second["session_dir"], first["matrix"]
            )
            self.assertEqual(report["verdict"], "repeatable")
            run_id = second["session"]["rows"]["rsv-model"]["run_id"]
            path = second["session_dir"] / "runs" / f"{run_id}.json"
            record = json.loads(path.read_text())
            record["calls"][0]["callsite_id"] = "cs-2"
            path.write_text(json.dumps(record))
            again = br.repeat_sessions(
                first["session_dir"], second["session_dir"], first["matrix"]
            )
            self.assertEqual(again["verdict"], "divergent")
            self.assertEqual(again["exit_code"], 5)
            self.assertTrue(
                any(
                    entry["kind"] == "divergent" and entry["row"] == "rsv-model"
                    for entry in again["differences"]
                )
            )
            # input fingerprints differ once the candidate set digest changes
            record["calls"][0]["callsite_id"] = "cs-1"
            record["callsites_sha256"] = "b" * 64
            path.write_text(json.dumps(record))
            again = br.repeat_sessions(
                first["session_dir"], second["session_dir"], first["matrix"]
            )
            self.assertEqual(again["verdict"], "not-comparable")
            self.assertEqual(again["exit_code"], 5)


class Aux(unittest.TestCase):
    """AC-R3-26/27 aux records and exit codes."""

    def make(
        self,
        root,
        purpose="legacy-smoke",
        entry="image4_boot.py",
        planned=None,
        launcher=None,
        transform=None,
    ):
        roots = make_roots(root)
        checklist = make_checklist(roots, transform)
        calls = []

        def default_launcher(request):
            calls.append(request)
            return {
                "exit_code": 0,
                "actual_launches": 3,
                "launches": [
                    {
                        "run_id": f"legacy-{index}",
                        "started_at": "2026-01-01T00:00:00Z",
                        "finished_at": "2026-01-01T00:00:01Z",
                    }
                    for index in range(1, 4)
                ],
            }

        record = br.aux(
            purpose,
            entry,
            ["--stage", "manifest"],
            Path(root) / "aux-out",
            roots,
            make_receipt(),
            checklist,
            launcher or default_launcher,
            planned_launches=planned,
        )
        return record, calls, Path(root) / "aux-out"

    def test_aux_records(self):
        with tempfile.TemporaryDirectory() as td:
            record, calls, out = self.make(td)
            self.assertEqual(record["exit_code"], 0)
            self.assertEqual(record["planned_launches"], 3)
            self.assertEqual(record["actual_launches"], 3)
            # one legacy command invocation, three launches counted by callback
            self.assertEqual(len(calls), 1)
            self.assertEqual(len(record["launches"]), 3)
            for index, launch in enumerate(record["launches"], start=1):
                self.assertIs(launch["matrix"], False)
                self.assertEqual(launch["ordinal"], index)
                self.assertEqual(launch["purpose"], "legacy-smoke")
                self.assertEqual(launch["entry"], "image4_boot.py")
                self.assertIsNotNone(launch["started_at"])
                self.assertIsNotNone(launch["finished_at"])
                self.assertEqual(launch["run_id"], f"legacy-{index}")
            finished = list((out / "runs").glob("*.json"))
            self.assertEqual(len(finished), 3)
            self.assertEqual(
                json.loads((out / "aux.json").read_text())["actual_launches"], 3
            )

    def test_aux_purpose_and_entry_limits(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(br.UsageError):
                self.make(td, purpose="unknown")
            with self.assertRaises(br.UsageError):
                self.make(td, entry="rm")
            with self.assertRaises(br.UsageError):
                self.make(td, purpose="calibration", planned=4)
            with self.assertRaises(br.UsageError):
                self.make(td, purpose="diagnostic", planned=3)

    def test_aux_refused_zero_launch(self):
        with tempfile.TemporaryDirectory() as td:

            def break_input(checklist, roots):
                (roots["work"] / "inputs/kernel.bin").unlink()

            record, calls, out = self.make(td, transform=break_input)
            self.assertEqual(record["exit_code"], 3)
            self.assertEqual(record["reason"], "input-missing")
            self.assertEqual(record["actual_launches"], 0)
            self.assertEqual(calls, [])
            self.assertFalse((out / "runs").exists())
            self.assertIs(record["matrix"], False)

    def test_au5_entry_refusal_before_first_launch(self):
        with tempfile.TemporaryDirectory() as td:
            calls = []

            def launcher(request):
                calls.append(request)
                raise br.RefusedError("range-invalid", "fault anchors missing")

            record, _calls, out = self.make(td, launcher=launcher)
            self.assertEqual(record["status"], "not-run")
            self.assertEqual(record["reason"], "range-invalid")
            self.assertEqual(record["exit_code"], 3)
            self.assertEqual(record["actual_launches"], 0)
            self.assertEqual(record["launches"], [])
            self.assertEqual(len(calls), 1)
            self.assertFalse((out / "runs").exists())
            admission = json.loads((out / "admission.json").read_text())
            self.assertEqual(admission["decision"], "refused")
            self.assertEqual(admission["reason"], "range-invalid")

    def test_smoke_mismatch_stops_after_first(self):
        with tempfile.TemporaryDirectory() as td:
            calls = []

            def launcher(request):
                calls.append(request)
                return {
                    "exit_code": 1,
                    "actual_launches": 1,
                    "launches": [
                        {
                            "run_id": "legacy-1",
                            "started_at": "2026-01-01T00:00:00Z",
                            "finished_at": "2026-01-01T00:00:01Z",
                        }
                    ],
                }

            record, _calls, out = self.make(td, launcher=launcher)
            self.assertEqual(record["exit_code"], 4)
            self.assertEqual(record["reason"], "smoke-mismatch")
            self.assertEqual(len(calls), 1)
            self.assertEqual(record["actual_launches"], 1)
            self.assertEqual(len(list((out / "runs").glob("*.json"))), 1)

    def test_legacy_launch_count_must_match_plan(self):
        with tempfile.TemporaryDirectory() as td:

            def launcher(request):
                del request
                return {
                    "exit_code": 0,
                    "actual_launches": 2,
                    "launches": [
                        {
                            "run_id": f"legacy-{index}",
                            "started_at": "2026-01-01T00:00:00Z",
                            "finished_at": "2026-01-01T00:00:01Z",
                        }
                        for index in range(1, 3)
                    ],
                }

            record, _calls, _out = self.make(td, launcher=launcher)
            self.assertEqual(record["exit_code"], 4)
            self.assertEqual(record["reason"], "launch-count")
            self.assertEqual(record["actual_launches"], 2)

    def test_calibration_timeout_is_valid(self):
        with tempfile.TemporaryDirectory() as td:
            calls = []

            def launcher(request):
                calls.append(request)
                return {"exit_code": 4 if request["ordinal"] == 1 else 0}

            record, _listed, _out = self.make(
                td, purpose="calibration", launcher=launcher
            )
            self.assertEqual(record["exit_code"], 0)
            self.assertEqual(len(calls), 3)

    def test_aux_launch_interruption_keeps_record(self):
        with tempfile.TemporaryDirectory() as td:
            calls = []

            def launcher(request):
                calls.append(request)
                if request["ordinal"] == 2:
                    raise RuntimeError("killed")
                return {"exit_code": 0}

            record, _calls, out = self.make(
                td, purpose="calibration", launcher=launcher
            )
            self.assertEqual(record["exit_code"], 4)
            self.assertEqual(record["actual_launches"], 2)
            self.assertEqual(len(list((out / "runs").glob("*.started.json"))), 2)
            second = next(
                launch for launch in record["launches"] if launch["ordinal"] == 2
            )
            self.assertIsNone(second["exit_code"])
            self.assertIsNone(second["finished_at"])


class Publish(unittest.TestCase):
    """AC-R3-28: allowlisted projection and binding checks."""

    def build_public(self, root, variants_a=None, variants_b=None):
        first = run_fixture(Path(root) / "a", variants=variants_a)
        second = run_fixture(Path(root) / "b", variants=variants_b)
        report = br.repeat_sessions(
            first["session_dir"], second["session_dir"], first["matrix"]
        )
        repeat_file = Path(root) / "repeat.json"
        br.atomic_write_json(repeat_file, report)
        return first, second, report, repeat_file

    def test_publish_projection(self):
        with tempfile.TemporaryDirectory() as td:
            first, second, _report, repeat_file = self.build_public(td)
            # inject private and raw data into stored runs before projection
            run_file = next((first["session_dir"] / "runs").glob("*.json"))
            if run_file.name.endswith(".started.json"):
                run_file = next(
                    p
                    for p in (first["session_dir"] / "runs").glob("*.json")
                    if not p.name.endswith(".started.json")
                )
            stored = json.loads(run_file.read_text())
            stored["extra_nested"] = {
                "private": {"process_launch_id": "leak", "seed_sha256": "leak"},
                "regs": {"X00": 1},
                "path": "/private/tmp/leak",
            }
            stored["private"]["raw_buffer"] = "deadbeef"
            stored["free_error"] = "open /private/tmp/x failed"
            run_file.write_text(json.dumps(stored))
            out = Path(td) / "public"
            result = br.publish(
                first["session_dir"], second["session_dir"], repeat_file, out
            )
            self.assertEqual(
                sorted(result["files"]),
                ["repeat.json", "session-1.json", "session-2.json", "status.json"],
            )
            texts = {name: (out / name).read_text() for name in result["files"]}
            for name, text in texts.items():
                for forbidden in (
                    "process_launch_id",
                    "seed_sha256",
                    "trace_sha256",
                    "deadbeef",
                    "extra_nested",
                    "free_error",
                    "/private/tmp",
                    "raw_buffer",
                    '"regs"',
                ):
                    self.assertNotIn(forbidden, text, f"{name}: {forbidden}")
            public_repeat = texts["repeat.json"]
            data = json.loads(public_repeat)
            self.assertEqual(data["verdict"], "repeatable")
            session_one = json.loads(texts["session-1.json"])
            self.assertEqual(session_one["session_id"], first["session"]["session_id"])
            row = session_one["rows"]["b0-model"]
            self.assertNotIn("private", row)
            self.assertNotIn("esr", row["stop"])
            self.assertNotIn("opcode", row["stop"])
            self.assertEqual(row["trust_verified"], False)
            status = json.loads(texts["status.json"])
            self.assertEqual(status["verdict"], "repeatable")
            self.assertEqual(
                status["sessions"],
                [
                    first["session"]["session_id"],
                    second["session"]["session_id"],
                ],
            )

    def test_publish_refuses_tampered_binding(self):
        with tempfile.TemporaryDirectory() as td:
            first, second, _report, repeat_file = self.build_public(td)
            # tamper repeat session list
            tampered = json.loads(repeat_file.read_text())
            tampered["sessions"] = ["other", "other"]
            bad_repeat = Path(td) / "bad-repeat.json"
            bad_repeat.write_text(json.dumps(tampered))
            with self.assertRaises(br.RefusedError):
                br.publish(
                    first["session_dir"],
                    second["session_dir"],
                    bad_repeat,
                    Path(td) / "out1",
                )
            # tamper session binding
            session_file = first["session_dir"] / "session.json"
            original = session_file.read_text()
            data = json.loads(original)
            data["matrix_sha256"] = "0" * 64
            session_file.write_text(json.dumps(data))
            with self.assertRaises(br.RefusedError):
                br.publish(
                    first["session_dir"],
                    second["session_dir"],
                    repeat_file,
                    Path(td) / "out2",
                )
            session_file.write_text(original)
            code = br.main(
                [
                    "publish",
                    "--session",
                    str(first["session_dir"]),
                    "--session",
                    str(second["session_dir"]),
                    "--repeat",
                    str(repeat_file),
                    "--out",
                    str(Path(td) / "out3"),
                ]
            )
            self.assertEqual(code, 0)
            self.assertEqual(
                br.main(
                    [
                        "publish",
                        "--session",
                        str(first["session_dir"]),
                        "--session",
                        str(second["session_dir"]),
                        "--repeat",
                        str(repeat_file),
                        "--out",
                        str(Path(td) / "out3"),
                    ]
                ),
                2,
            )

    def test_publish_rejects_private_key_in_allowed_field(self):
        with tempfile.TemporaryDirectory() as td:
            first, second, _report, repeat_file = self.build_public(td)
            tampered = json.loads(repeat_file.read_text())
            tampered["excluded"] = [{"seed_sha256": "leak"}]
            bad_repeat = Path(td) / "bad-repeat.json"
            bad_repeat.write_text(json.dumps(tampered))
            with self.assertRaises(br.RefusedError):
                br.publish(
                    first["session_dir"],
                    second["session_dir"],
                    bad_repeat,
                    Path(td) / "out",
                )


class PrivateBootRuns(unittest.TestCase):
    """AC-R3-69 private entry: skipped when unset, failing when set but unusable."""

    @unittest.skipUnless(
        "T970_TEST_BOOT_RUNS" in os.environ,
        "requires private boot runs results directory",
    )
    def test_private_runs(self):
        root = os.environ["T970_TEST_BOOT_RUNS"]
        if not root:
            raise AssertionError("T970_TEST_BOOT_RUNS is set but empty")
        path = Path(root)
        if not path.is_dir():
            raise AssertionError("private results directory missing")
        required = (
            "session-1/session.json",
            "session-2/session.json",
            "repeat.json",
        )
        missing = [name for name in required if not (path / name).is_file()]
        if missing:
            raise AssertionError("missing private artifacts: " + ", ".join(missing))
        repeat = json.loads((path / "repeat.json").read_text())
        if repeat.get("verdict") != "repeatable":
            raise AssertionError("private repeat is not repeatable")
        sessions = [
            br.load_session(path / "session-1"),
            br.load_session(path / "session-2"),
        ]
        if repeat.get("sessions") != [item["session_id"] for item in sessions]:
            raise AssertionError("session binding mismatch")
        for session in sessions:
            if session["record"].get("completed") != 10:
                raise AssertionError("session incomplete")


class CliEntry(unittest.TestCase):
    def test_preflight_cli_and_refusals(self):
        with tempfile.TemporaryDirectory() as td:
            roots = make_roots(td)
            checklist = make_checklist(roots)
            checklist_path = Path(td) / "checklist.json"
            checklist_path.write_text(json.dumps(checklist))
            receipt_path = Path(td) / "receipt.json"
            receipt_path.write_text(json.dumps(make_receipt()))
            out = Path(td) / "preflight.json"
            code = br.main(
                [
                    "preflight",
                    "--work",
                    str(roots["work"]),
                    "--prelink",
                    str(roots["prelink"]),
                    "--cache",
                    str(roots["cache"]),
                    "--checklist",
                    str(checklist_path),
                    "--receipt",
                    str(receipt_path),
                    "--json",
                    str(out),
                ]
            )
            self.assertEqual(code, 0)
            record = json.loads(out.read_text())
            self.assertEqual(record["decision"], "admitted")
            self.assertFalse(record["started"])
            self.assertEqual(record["launches"], 0)
            code = br.main(
                [
                    "preflight",
                    "--work",
                    str(roots["work"]),
                    "--prelink",
                    str(roots["prelink"]),
                    "--cache",
                    str(roots["cache"]),
                    "--checklist",
                    str(checklist_path),
                    "--receipt",
                    str(receipt_path),
                    "--json",
                    str(out),
                ]
            )
            self.assertEqual(code, 2)
            (roots["cache"] / "vma2").unlink()
            second = Path(td) / "preflight2.json"
            code = br.main(
                [
                    "preflight",
                    "--work",
                    str(roots["work"]),
                    "--prelink",
                    str(roots["prelink"]),
                    "--cache",
                    str(roots["cache"]),
                    "--checklist",
                    str(checklist_path),
                    "--receipt",
                    str(receipt_path),
                    "--json",
                    str(second),
                ]
            )
            self.assertEqual(code, 3)
            self.assertEqual(json.loads(second.read_text())["reason"], "input-missing")
            self.assertFalse(json.loads(second.read_text())["started"])

    def test_aux_cli_usage_errors(self):
        with tempfile.TemporaryDirectory() as td:
            roots = make_roots(td)
            checklist_path = Path(td) / "checklist.json"
            checklist_path.write_text(json.dumps(make_checklist(roots)))
            code = br.main(
                [
                    "aux",
                    "--purpose",
                    "nope",
                    "--out",
                    str(Path(td) / "aux"),
                    "--checklist",
                    str(checklist_path),
                    "--",
                    "image4_boot.py",
                ]
            )
            self.assertEqual(code, 2)
            code = br.main(
                [
                    "aux",
                    "--purpose",
                    "legacy-smoke",
                    "--out",
                    str(Path(td) / "aux2"),
                    "--checklist",
                    str(checklist_path),
                    "--",
                    "rm",
                ]
            )
            self.assertEqual(code, 2)

    def test_matrix_freeze_cli(self):
        # BR-13: a missing control record with no build inputs is refused
        # before any matrix is written; it never freezes an unbound matrix.
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "matrix.json"
            code = br.main(
                [
                    "freeze",
                    "--group",
                    "matrix",
                    "--after-entry-short",
                    "0.5",
                    "--out",
                    str(out),
                    "--observation-check",
                    str(Path(td) / "check"),
                ]
            )
            self.assertEqual(code, 3)
            self.assertFalse(out.exists())

    def test_run_cli_requires_private_host(self):
        with tempfile.TemporaryDirectory() as td:
            code = br.main(
                [
                    "run",
                    "--matrix",
                    str(Path(td) / "m.json"),
                    "--controls",
                    str(Path(td) / "c"),
                    "--b0",
                    str(Path(td) / "b"),
                    "--reserve",
                    str(Path(td) / "r"),
                    "--work",
                    str(Path(td) / "w"),
                    "--prelink",
                    str(Path(td) / "p"),
                    "--cache",
                    str(Path(td) / "ca"),
                    "--session",
                    str(Path(td) / "s"),
                    "--observation-check",
                    str(Path(td) / "check"),
                ]
            )
            self.assertEqual(code, 3)
            code = br.main(
                [
                    "run",
                    "--matrix",
                    str(Path(td) / "m.json"),
                    "--controls",
                    str(Path(td) / "c"),
                    "--b0",
                    str(Path(td) / "b"),
                    "--reserve",
                    str(Path(td) / "r"),
                    "--work",
                    str(Path(td) / "w"),
                    "--prelink",
                    str(Path(td) / "p"),
                    "--cache",
                    str(Path(td) / "ca"),
                    "--session",
                    str(Path(td) / "s2"),
                ]
            )
            self.assertEqual(code, 3)


PANIC_TEXT = {
    "missing-product": b"panic: failed to get product node",
    "missing-manifest-properties": b"panic: failed to get manifest properties",
    "missing-chrp": b"IONVRAMCHRPHandler creation failed\n @%s:%d",
    "missing-hash-method": b"panic: non-sensical crypto hash method: %s",
    "missing-amfi": b"amfi interface not available @%s:%d",
    "missing-model": b'"AMFI: no /model device tree node!" @%s:%d',
}
PANIC_BASE = 0x8000
AMFI_RETURN = 0x9000
EXT_ENTRY = 0xA000
IMAGE4_RETURN = 0xA100
AMFI_POLICY = 0xA200
PANIC_NPX = 0xA300
OSKEXT_START_RETURN = 0xA400
KERNEL_PANIC = 0x13000
EXTENSION_OWNER = "com.example.ext"


def fixture_extension_points():
    """Extension observation points the fixed cache builder would return."""
    return [
        {
            "address": BASE + EXT_ENTRY,
            "name": EXTENSION_OWNER,
            "owner": EXTENSION_OWNER,
            "class": "extension-entry",
        },
        {
            "address": BASE + IMAGE4_RETURN,
            "name": "image4.return",
            "owner": "com.apple.security.AppleImage4",
            "class": "extension-return",
        },
        {
            "address": BASE + AMFI_RETURN,
            "name": "amfi.return",
            "owner": "com.apple.driver.AppleMobileFileIntegrity",
            "class": "extension-return",
        },
        {
            "address": BASE + AMFI_POLICY,
            "name": "amfi_policy",
            "owner": "com.apple.driver.AppleMobileFileIntegrity",
            "class": "extension-return",
        },
        {
            "address": BASE + PANIC_NPX,
            "name": "panic_npx",
            "owner": EXTENSION_OWNER,
            "class": "guard-panic",
        },
    ]


def fixture_checkpoints(sy, binary, points, extra=()):
    """Kernel checkpoint set a real ``image4_boot.checkpoints`` would return."""
    del binary
    watch = {
        sy[name]: name
        for name in ("_arm_init", "_PE_init_platform", "_sleh_synchronous", "_panic")
        if name in sy
    }
    for index in range(16):
        watch[sy["_ExceptionVectorsBase"] + 128 * index] = f"vector-{index}"
    watch[BASE + OSKEXT_START_RETURN] = "module.return"
    # the v0.28 list also watches the outer entry, which is a p1-call point
    watch[BASE + tbe.OUTER_START] = "_load_static_trust_cache"
    watch.update(points)
    for address, name in extra:
        watch[address] = name
    return watch


def fixture_point_list():
    """One complete five-class observation set matching the fixture sites."""
    return [
        {
            "class": "kernel",
            "name": "vector-0",
            "offset_rel": 0x20000,
            "owner": "com.apple.kernel",
        },
        {
            "class": "kernel",
            "name": "_arm_init",
            "offset_rel": 0x20040,
            "owner": "com.apple.kernel",
        },
        {
            "class": "extension-return",
            "name": "oskext.start.return",
            "offset_rel": OSKEXT_START_RETURN,
            "owner": "com.apple.kernel",
        },
        {
            "class": "guard-panic",
            "name": "_panic",
            "offset_rel": 0x20010,
            "owner": "com.apple.kernel",
        },
        {
            "class": "extension-entry",
            "name": EXTENSION_OWNER,
            "offset_rel": EXT_ENTRY,
            "owner": EXTENSION_OWNER,
        },
        {
            "class": "extension-return",
            "name": "image4.return",
            "offset_rel": IMAGE4_RETURN,
            "owner": "com.apple.security.AppleImage4",
        },
        {
            "class": "extension-return",
            "name": "amfi.return",
            "offset_rel": AMFI_RETURN,
            "owner": "com.apple.driver.AppleMobileFileIntegrity",
        },
        {
            "class": "extension-return",
            "name": "amfi_policy",
            "offset_rel": AMFI_POLICY,
            "owner": "com.apple.driver.AppleMobileFileIntegrity",
        },
        {
            "class": "guard-panic",
            "name": "panic_npx",
            "offset_rel": PANIC_NPX,
            "owner": EXTENSION_OWNER,
        },
        {
            "class": "p1-call",
            "name": be.MODULE_ENTRY_NAME,
            "offset_rel": tbe.MODULE_ENTRY,
            "owner": "com.apple.driver.AppleMobileFileIntegrity",
        },
        {
            "class": "p1-call",
            "name": be.MODULE_RETURN_NAME,
            "offset_rel": tbe.MODULE_RETURN,
            "owner": "com.apple.kernel",
        },
        {
            "class": "p1-call",
            "name": be.OUTER_SYMBOL,
            "offset_rel": tbe.OUTER_START,
            "owner": "com.apple.kernel",
        },
        {
            "class": "p1-call",
            "name": be.OUTER_RETURN_NAME,
            "offset_rel": tbe.OUTER_RETURN,
            "owner": "com.apple.kernel",
        },
    ]


def fixture_arms():
    return be.observation_arms(fixture_point_list())


OBSERVATION_STOP = {
    "outcome": "rejected",
    "function": "_panic",
    "offset_rel": 0x20010,
    "function_offset": None,
    "bound_source": None,
    "fault_class": None,
    "access": None,
    "category": "missing-product",
    "known_site": False,
}
OBSERVATION_PROJECTION_SEQUENCE = [["vector-0", 0x20000], ["_arm_init", 0x20040]]
OBSERVATION_PROJECTION = be.canonical_digest(OBSERVATION_PROJECTION_SEQUENCE)
OBSERVATION_REFERENCE_SEQUENCE = [["vector-0", 0x20000], ["_arm_init", 0x20040]]
OBSERVATION_REFERENCE_SHA = be.canonical_digest(OBSERVATION_REFERENCE_SEQUENCE)
OBSERVATION_COMMIT = "a" * 40


def neutral_launches(arms, probe=(0, 0, 0, 0, 0, 0)):
    """Six complete launches in the order A B C C B A with probe counts."""
    launches = []
    for ordinal, arm in enumerate(br.OBSERVATION_CHECK_ORDER, start=1):
        value = probe[ordinal - 1]
        hits = []
        for entry in arms[arm]["points"]:
            count = value if arm != "A" and entry["name"] == be.PROBE_POINT_NAME else 0
            hits.append(
                {
                    "name": entry["name"],
                    "offset_rel": entry["offset_rel"],
                    "count": count,
                }
            )
        launch = {
            "ordinal": ordinal,
            "arm": arm,
            "run_id": f"oc-{ordinal}",
            "observation_sha256": arms[arm]["observation_sha256"],
            "stop": dict(OBSERVATION_STOP),
            "panic_frame": "panic_npx",
            "expected_stop": True,
            "sequence_sha256": OBSERVATION_PROJECTION,
            "projection_sha256": OBSERVATION_PROJECTION,
            "projection": [list(item) for item in OBSERVATION_PROJECTION_SEQUENCE],
            "probe_hits": "not-observed" if arm == "A" else value,
            "hits": hits,
            "private_id_missing": [],
            "incomplete_reasons": [],
            "complete": True,
        }
        if arm == "C":
            launch["r4_projection"] = [
                list(item) for item in OBSERVATION_REFERENCE_SEQUENCE
            ]
            launch["r4_projection_sha256"] = OBSERVATION_REFERENCE_SHA
        launches.append(launch)
    return launches


def observation_check_record(
    arms,
    launches=None,
    matches=True,
    experiment_commit=OBSERVATION_COMMIT,
    mutate=None,
):
    """A neutral observation check record for the fixture arms."""
    references = [
        {
            "session_id": f"r4-session-{index}",
            "run_id": f"r4-run-{index}",
            "sequence_sha256": OBSERVATION_REFERENCE_SHA,
            "sequence": [list(item) for item in OBSERVATION_REFERENCE_SEQUENCE],
        }
        for index in (1, 2)
    ]
    record = br.build_observation_check(
        arms,
        neutral_launches(arms) if launches is None else launches,
        references,
        matches,
        experiment_commit=experiment_commit,
        bundle={
            "role": "controls",
            "member_sha256": br.PUBLISHED["controls_member"],
            "collection_sha256": br.PUBLISHED["controls_collection"],
            "manifest_sha256": "3" * 64,
        },
        qemu_version=br.PUBLISHED["qemu"],
    )
    if mutate is not None:
        mutate(record)
        record["check_record_sha256"] = be.canonical_digest(
            {
                key: value
                for key, value in record.items()
                if key != "check_record_sha256"
            }
        )
    return record


OBSERVATION_MUTATIONS = (
    "swap-b-c",
    "drop-b-set",
    "b-stop",
    "drop-projection",
    "clear-references",
    "negative-hits",
    "sync-references",
    "c-hits-probe-only",
    "duplicate-probe-count",
    "wrong-hit-name",
)


def observation_check_mutant(arms, name):
    """One independent BR-13 mutation of a valid record, digest recomputed."""

    def mutate(record):
        if name == "swap-b-c":
            record["launches"][1], record["launches"][2] = (
                record["launches"][2],
                record["launches"][1],
            )
        elif name == "drop-b-set":
            for item in record["arms"]:
                if item["arm"] == "B":
                    del item["observation_set"]
        elif name == "b-stop":
            for launch in record["launches"]:
                if launch["arm"] == "B":
                    launch["expected_stop"] = False
                    launch["panic_frame"] = "other-frame"
                    break
        elif name == "drop-projection":
            for launch in record["launches"]:
                launch.pop("projection_sha256", None)
                launch.pop("sequence_sha256", None)
        elif name == "clear-references":
            record["r4_comparison"]["references"] = []
        elif name == "negative-hits":
            for launch in record["launches"]:
                if launch["arm"] == "B":
                    launch["probe_hits"] = -1
                    for item in launch["hits"]:
                        item["count"] = -1
                    break
        elif name == "sync-references":
            # both historical references repeat the same sequence and keep
            # their digests valid while this round's launches stay unchanged
            for item in record["r4_comparison"]["references"]:
                doubled = [list(entry) for entry in item["sequence"]] * 2
                item["sequence"] = doubled
                item["sequence_sha256"] = be.canonical_digest(doubled)
        elif name == "c-hits-probe-only":
            # one C record keeps only the probe count, dropping every other
            # point of the arm's list
            for launch in record["launches"]:
                if launch["arm"] == "C":
                    launch["hits"] = [
                        item
                        for item in launch["hits"]
                        if item["name"] == be.MODULE_ENTRY_NAME
                    ]
                    break
        elif name == "duplicate-probe-count":
            # a second nonzero count for the probe point precedes the real
            # zero count; the duplicate must not overwrite it
            for launch in record["launches"]:
                if launch["arm"] == "C":
                    probe = next(
                        item
                        for item in launch["hits"]
                        if item["name"] == be.MODULE_ENTRY_NAME
                    )
                    launch["hits"].insert(
                        0,
                        {
                            "name": probe["name"],
                            "offset_rel": probe["offset_rel"],
                            "count": 1,
                        },
                    )
                    break
        elif name == "wrong-hit-name":
            # one hit entry names a different point than the arm's list
            for launch in record["launches"]:
                if launch["arm"] == "C":
                    for item in launch["hits"]:
                        if item["name"] != be.MODULE_ENTRY_NAME:
                            item["name"] = "other.point"
                            break
                    break
        else:
            raise AssertionError(name)

    return observation_check_record(arms, mutate=mutate)


def fake_macho(base_va):
    """Minimal 64-bit Mach-O carrying one __TEXT segment at ``base_va``."""
    import struct

    return struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0x80000002, 2, 1, 72, 0, 0) + (
        struct.pack(
            "<II16sQQQQIIII",
            0x19,
            72,
            b"__TEXT".ljust(16, b"\0"),
            base_va,
            0x1000,
            0,
            0x1000,
            5,
            5,
            0,
            0,
        )
    )


def frame_text(pc, regs):
    values = {f"X{index:02d}": 0 for index in range(31)}
    values["SP"] = regs.get("SP", 0)
    values.update({key: value for key, value in regs.items() if key in values})
    body = " ".join(f"{key}={value:016x}" for key, value in values.items())
    return f" PC={pc:016x} {body}\nPSTATE=00000005\n"


def fault_text(esr, far, elr):
    return (
        "Taking exception 4 [Data Abort] on EC 0x25\n"
        f" ...with ESR 0x8/{esr:#x}\n...with FAR {far:#x}\n...with ELR {elr:#x}\n"
    )


def fake_serial(sy, mapping):
    va, pa = mapping
    entry = sy["__start"] - va + pa
    args = pa + 0x1000
    from native import WINDOW

    return (
        f"DARWINBOOT: ARM64 va={va:#x} pa={pa:#x} args={args:#x} "
        f"entry={entry:#x} owned={WINDOW:#x}\n"
        "inputs validated; exiting boot services\n"
    )


class LaunchChain(unittest.TestCase):
    """AC-R4-82 and AC-R4-83: the real launch path with a process double."""

    ROLES = ("controls", "B0", "reserve")

    def setUp(self):
        from unittest import mock

        self.patches = []
        self.td = tempfile.TemporaryDirectory()
        root = Path(self.td.name)
        self.roots = make_roots(root)
        checklist = make_checklist(self.roots)
        self.checklist_path = root / "checklist.json"
        self.checklist_path.write_text(json.dumps(checklist))
        self.receipt_path = root / "receipt.json"
        self.receipt_path.write_text(json.dumps(make_receipt()))
        self.mapping = (BASE + 0x4000, PA + 0x4000)
        self.collections = {role: self.collection_image(role) for role in self.ROLES}
        self.members = {
            role: ("member-" + role).encode() + bytes(80) for role in self.ROLES
        }
        self.bundle_dir = root / "bundles"
        self.contexts = {}
        for role in self.ROLES:
            folder = self.bundle_dir / role
            folder.mkdir(parents=True)
            (folder / "member.macho").write_bytes(self.members[role])
            (folder / "collection.macho").write_bytes(self.collections[role])
            self.contexts[role] = {
                "manifest": {
                    "manifest_sha256": "9" * 64,
                    "checkpoints": {"amfi.return": AMFI_RETURN},
                    "collection": {"extensions": ["com.example.ext"]},
                },
                "member": self.members[role],
                "collection": self.collections[role],
                "member_path": str(folder / "member.macho"),
                "collection_path": str(folder / "collection.macho"),
                "role": role,
                "member_sha256": sha(self.members[role]),
                "collection_sha256": sha(self.collections[role]),
                "manifest_sha256": "9" * 64,
            }
        self.sy = self.make_sy()
        self.resolved = {
            role: {
                "rules": tbe.RULES,
                "abi": tbe.ABI,
                "sites": tbe.SITES,
                "extension_points": fixture_extension_points(),
                "container": be.parse_cache_container(b"", "unknown"),
                "observed_points": None,
            }
            for role in self.ROLES
        }
        self.matrix = br.freeze_matrix(
            1000, callsites={role: tbe.SITES["callsites_sha256"] for role in self.ROLES}
        )
        self.bundles = {
            role: {
                "member_sha256": self.contexts[role]["member_sha256"],
                "collection_sha256": self.contexts[role]["collection_sha256"],
                "manifest_sha256": "9" * 64,
                "role": role,
            }
            for role in self.ROLES
        }
        self.calls = []
        self.stage = None
        self.session_dir = root / "session"
        self.plan = self.default_plan
        self.launch_error = None
        self.skip_seed = False
        self.by_image = {bytes(item): role for role, item in self.collections.items()}
        self.install(mock)

    def tearDown(self):
        for item in self.patches:
            item.stop()
        self.td.cleanup()

    def install(self, mock):
        def keep(patcher):
            self.patches.append(patcher)
            return patcher.start()

        def identify(path, case, extra=()):
            del case, extra
            role = next(
                r for r in self.ROLES if str(path).endswith(f"{r}/member.macho")
            )
            return dict(self.sy), {"sha256": self.contexts[role]["member_sha256"]}

        def launch(
            work,
            case,
            binary,
            watch,
            seconds,
            *,
            adt_extra=None,
            through_faults=False,
            observe=None,
            tolerant=False,
            status=None,
            after_entry_seconds=None,
            on_launch=None,
        ):
            del work, case, through_faults, observe, tolerant, on_launch
            role = self.by_image[bytes(binary)]
            runs = self.session_dir / "runs"
            started = len(list(runs.glob("*.started.json"))) if runs.is_dir() else 0
            self.calls.append(
                {
                    "role": role,
                    "seconds": seconds,
                    "after": after_entry_seconds,
                    "started_files": started,
                    "watch": len(watch),
                }
            )
            if self.launch_error is not None:
                raise ValueError(self.launch_error)
            if adt_extra is not None and not self.skip_seed:
                seed = os.urandom(16)
                block = b"random-seed".ljust(32, b"\0") + (16).to_bytes(4, "little")
                adt_extra(block + seed)
            specs, fault, updates = self.plan(role, self.stage, after_entry_seconds)
            text = self.build_trace(watch, specs, fault)
            if status is not None:
                status.update(
                    {
                        "mode": "normal",
                        "total_limit_seconds": seconds,
                        "after_entry_limit_seconds": after_entry_seconds or 75.0,
                        "started": False,
                        "stop_seen": False,
                        "timed_out": False,
                        "entry_timed_out": False,
                        "trace_limit": False,
                        "early_exit": False,
                        "elapsed_seconds": 1.0,
                    }
                )
                status.update(updates)
            serial = (
                fake_serial(self.sy, self.mapping)
                if status and status.get("started")
                else ""
            )
            return serial, text, {"case": "scaled"}

        keep(mock.patch.object(br.boot, "identify", identify))
        keep(mock.patch.object(br.boot, "launch", launch))
        keep(mock.patch.object(br.image4_boot, "checkpoints", fixture_checkpoints))
        keep(mock.patch.object(br.image4_boot, "bank", lambda work: []))
        keep(
            mock.patch.object(
                br.image4_boot,
                "extend_tree",
                lambda data, stage, props: self.set_stage(stage) or data,
            )
        )

    def set_stage(self, stage):
        self.stage = stage

    def remember_stage(self, stage):
        self.stage = stage

    def collection_image(self, role):
        import struct

        image = bytearray(fake_macho(self.mapping[0]))
        image.extend(
            b"\0" * (PANIC_BASE + 0x100 * len(PANIC_TEXT) + 0x100 - len(image))
        )
        image.extend(b"collection-" + role.encode())
        struct.pack_into("<I", image, tbe.IOKIT_SITE, tbe.IOKIT_OPCODE)
        struct.pack_into("<I", image, tbe.SEARCH_SITE, tbe.SEARCH_OPCODE)
        image[0x80 : 0x80 + 20] = b"unregistered panic\0\0"
        for index, name in enumerate(sorted(PANIC_TEXT)):
            offset = PANIC_BASE + 0x100 * index
            text = PANIC_TEXT[name] + b"\0"
            image[offset : offset + len(text)] = text
        return bytes(image)

    def make_sy(self):
        sy = {}
        for index, name in enumerate(br.boot.POINTS + br.boot.TARGETS):
            sy[name] = BASE + 0x20000 + 4 * index
        sy["__start"] = BASE + 0x100000
        return sy

    def panic_offset(self, name):
        return PANIC_BASE + 0x100 * sorted(PANIC_TEXT).index(name)

    def build_trace(self, watch, specs, fault):
        parts = []
        for name, offset_rel, regs in specs:
            if name == "_fault_":
                parts.append(fault_text(*regs))
                continue
            address = None
            for addr, label in watch.items():
                if label == name and (offset_rel is None or addr - BASE == offset_rel):
                    address = addr
                    break
            self.assertIsNotNone(address, name)
            parts.append(frame_text(address, regs))
        if fault is not None:
            parts.append(fault_text(*fault))
        return "".join(parts)

    def fault_spec(self, esr, far, elr):
        return ("_fault_", None, (esr, far, elr))

    def guard(self, name):
        return (
            [("_panic", None, {"X00": BASE + self.panic_offset(name)})],
            None,
            {"started": True, "timed_out": False},
        )

    def default_plan(self, role, stage, after_entry_seconds):
        panic_of = {
            "base": "missing-product",
            "product": "missing-manifest-properties",
            "options": "missing-chrp",
            "nvram": "missing-hash-method",
            "sha384": "missing-amfi",
        }
        if role == "controls" and stage in panic_of:
            return self.guard(panic_of[stage])
        if role == "controls" and stage == "manifest":
            return (
                [
                    self.fault_spec(0x96000005, 0, BASE + tbe.IOKIT_SITE),
                    ("vector-0", None, {"X00": 0}),
                ],
                None,
                {"started": True, "timed_out": False},
            )
        if role == "B0" and stage == "sha384":
            return self.guard("missing-model")
        if role == "B0" and stage == "model" and after_entry_seconds == 1.0:
            return (
                [("_load_static_trust_cache", tbe.OUTER_START, {"X30": BASE + 0x1184})],
                None,
                {"started": True, "timed_out": True},
            )
        if role == "B0" and stage == "model":
            specs = [
                ("amfi.return", AMFI_RETURN, {}),
                ("_load_static_trust_cache", tbe.OUTER_START, {"X30": BASE + 0x1184}),
                (
                    be.MODULE_ENTRY_NAME,
                    tbe.MODULE_ENTRY,
                    {"X30": BASE + tbe.MODULE_RETURN, "SP": tbe.ENTRY_SP},
                ),
                self.fault_spec(0x96000005, 0x33000009, BASE + tbe.SEARCH_SITE),
                ("vector-0", None, {"X19": 0x33000000}),
                ("_panic", None, {"X00": BASE + 0x80}),
            ]
            return specs, None, {"started": True, "timed_out": False}
        if role == "reserve" and stage == "model":
            specs = [
                ("amfi.return", AMFI_RETURN, {}),
                ("_load_static_trust_cache", tbe.OUTER_START, {"X30": BASE + 0x1184}),
                (
                    be.MODULE_ENTRY_NAME,
                    tbe.MODULE_ENTRY,
                    {"X30": BASE + tbe.MODULE_RETURN, "SP": tbe.ENTRY_SP},
                ),
                (
                    be.MODULE_RETURN_NAME,
                    tbe.MODULE_RETURN,
                    {"X30": BASE + tbe.MODULE_RETURN, "SP": tbe.ENTRY_SP, "X00": 0},
                ),
                ("outer.return", 0x1184, {"X30": BASE + 0x1184, "SP": tbe.ENTRY_SP}),
                self.fault_spec(0x9600004F, 0x1000, BASE + tbe.SEARCH_SITE),
                ("vector-0", None, {"X19": 0x33000000}),
            ]
            return specs, None, {"started": True, "timed_out": False}
        raise AssertionError((role, stage, after_entry_seconds))

    def run_one(self, **kwargs):
        with br._launch_environment(self.roots["work"]):
            observation = br._prepare_roles(
                self.contexts, self.resolved, self.roots["work"]
            )
        for role, prepared in observation.items():
            self.resolved[role]["observed_points"] = list(prepared["observed_points"])
            self.resolved[role]["observation_sha256"] = prepared["observation_sha256"]
        launcher = br._private_row_launcher(
            self.contexts, self.resolved, observation, self.roots["work"]
        )
        return br.run_session(
            self.matrix,
            self.bundles,
            self.roots,
            self.session_dir,
            make_receipt(),
            make_checklist(self.roots),
            {"resolved_roles": self.resolved},
            launcher,
            project_base_sha=PROJECT_BASE,
            experiment_commit=EXPERIMENT,
            **kwargs,
        )

    def test_matrix_session_with_a_process_double(self):
        session = self.run_one()
        self.assertEqual(session["exit_code"], 0)
        self.assertEqual(session["completed"], 10)
        self.assertEqual(
            session["coverage"], ["returned", "rejected", "exception", "timeout"]
        )
        self.assertEqual(session["coverage_missing"], [])
        self.assertEqual(session["coverage_sources"], ["guard-panic"])
        self.assertEqual(session["tc_return"], "not-observed")
        self.assertEqual(len(self.calls), 10)
        # fixture kernel points (21) + extension points (5) + p1-call (4)
        self.assertTrue(all(call["watch"] >= 30 for call in self.calls))
        self.assertEqual(
            [call["started_files"] for call in self.calls], list(range(1, 11))
        )
        runs = session["runs"]
        self.assertEqual(len({run["run_id"] for run in runs}), 10)
        for key in ("process_launch_id", "seed_sha256", "trace_sha256"):
            values = [run["private"][key] for run in runs]
            self.assertTrue(
                all(isinstance(value, str) and len(value) == 64 for value in values)
            )
            self.assertEqual(len(set(values)), 10)
        by_row = {run["row_id"]: run for run in runs}
        for row_id in (
            "ctl-base",
            "ctl-product",
            "ctl-options",
            "ctl-nvram",
            "ctl-sha384",
            "b0-sha384",
        ):
            self.assertEqual(
                by_row[row_id]["stop"]["category"] in PANIC_TEXT, True, row_id
            )
            self.assertEqual(by_row[row_id]["coverage"], ["rejected"], row_id)
        self.assertEqual(by_row["ctl-manifest"]["coverage"], ["exception"])
        self.assertEqual(by_row["ctl-manifest"]["stop"]["category"], "null-iokit-node")
        self.assertEqual(by_row["b0-model"]["coverage"], ["exception"])
        self.assertEqual(by_row["b0-model"]["load_state"], "module-called")
        self.assertEqual(by_row["b0-model"]["outer_status"], "not-returned")
        self.assertEqual(by_row["b0-model-short"]["coverage"], ["timeout"])
        self.assertEqual(by_row["rsv-model"]["coverage"], ["returned", "exception"])
        self.assertEqual(by_row["rsv-model"]["load_state"], "outer-returned")
        self.assertEqual(by_row["rsv-model"]["calls"][0]["callsite_id"], "cs-1")
        self.assertEqual(by_row["rsv-model"]["calls"][0]["outcome"], "returned")

    def test_private_ids_not_fabricated_without_a_launch_trace(self):
        self.skip_seed = True

        def plan(role, stage, after):
            del role, stage, after
            return (
                [],
                None,
                {"started": False, "timed_out": True, "entry_timed_out": True},
            )

        self.plan = plan
        session = self.run_one()
        self.assertEqual(session["exit_code"], 4)
        self.assertEqual(len(session["runs"]), 10)
        for run in session["runs"]:
            self.assertEqual(run["state"], "finished")
            self.assertEqual(run["incomplete_reason"], "before-entry-timeout")
            self.assertIsNone(run["private"]["seed_sha256"])
            self.assertIsNone(run["private"]["trace_sha256"])
            self.assertIsInstance(run["private"]["process_launch_id"], str)

    def test_launch_failure_keeps_evidence(self):
        self.launch_error = "boom"
        session = self.run_one()
        self.assertEqual(session["exit_code"], 4)
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(len(session["runs"]), 1)
        run = session["runs"][0]
        self.assertEqual(run["state"], "interrupted")
        self.assertEqual(run["launch_error"], "ValueError")
        self.assertIsNone(run["private"]["trace_sha256"])
        started = list((self.session_dir / "runs").glob("*.started.json"))
        self.assertEqual(len(started), 1)

    def test_launcher_accepts_a_string_work_path(self):
        with br._launch_environment(self.roots["work"]):
            observation = br._prepare_roles(
                self.contexts, self.resolved, self.roots["work"]
            )
        for role, prepared in observation.items():
            self.resolved[role]["observed_points"] = list(prepared["observed_points"])
            self.resolved[role]["observation_sha256"] = prepared["observation_sha256"]
        launcher = br._private_row_launcher(
            self.contexts, self.resolved, observation, str(self.roots["work"])
        )
        row = next(x for x in self.matrix["rows"] if x["row_id"] == "ctl-base")
        evidence = launcher(row, {"role": "controls"})
        self.assertEqual(evidence["panic"]["category"], "missing-product")

    def test_observation_list_needs_every_point(self):
        code = {"sites": dict(tbe.SITES)}
        code["sites"].pop("module_entry")
        collection = self.contexts["controls"]["collection"]
        with self.assertRaises(ValueError) as caught:
            br.observation_set(
                self.sy, collection, fixture_extension_points(), code["sites"]
            )
        self.assertTrue(str(caught.exception).startswith("callsite-unobserved"))
        with self.assertRaises(ValueError) as caught:
            br.observation_set(
                self.sy, collection, fixture_extension_points(), {"outer_entry": 0x1000}
            )
        self.assertTrue(str(caught.exception).startswith("callsite-unobserved"))

    def test_watch_includes_legacy_checkpoints_and_new_points(self):
        built = br.observation_set(
            self.sy,
            self.contexts["controls"]["collection"],
            fixture_extension_points(),
            tbe.SITES,
        )
        watch = built["watch"]
        classes = {entry["class"] for entry in built["observation_set"]}
        self.assertEqual(classes, set(be.OBSERVATION_CLASSES))
        self.assertEqual(watch[BASE + tbe.MODULE_ENTRY], be.MODULE_ENTRY_NAME)
        self.assertEqual(watch[BASE + AMFI_RETURN], "amfi.return")
        self.assertEqual(watch[BASE + EXT_ENTRY], EXTENSION_OWNER)
        self.assertEqual(watch[BASE + PANIC_NPX], "panic_npx")
        outer = [
            entry
            for entry in built["observation_set"]
            if entry["offset_rel"] == tbe.OUTER_START
        ]
        self.assertEqual(len(outer), 1)
        self.assertEqual(outer[0]["class"], "p1-call")
        self.assertEqual(watch[BASE + OSKEXT_START_RETURN], "oskext.start.return")
        self.assertEqual(watch[self.sy["_panic"]], "_panic")
        arms = be.observation_arms(built["observation_set"])
        self.assertEqual(arms["A"]["added_points"], [])
        self.assertEqual(arms["B"]["added_points"], [tbe.MODULE_ENTRY])
        self.assertEqual(
            sorted(arms["C"]["added_points"]),
            sorted(
                [
                    tbe.MODULE_ENTRY,
                    tbe.OUTER_START,
                    tbe.MODULE_RETURN,
                    tbe.OUTER_RETURN,
                ]
            ),
        )
        self.assertNotEqual(
            arms["A"]["observation_sha256"], arms["B"]["observation_sha256"]
        )
        self.assertNotEqual(
            arms["B"]["observation_sha256"], arms["C"]["observation_sha256"]
        )

    def test_member_mapping_and_frames(self):
        self.assertEqual(
            br._member_mapping(self.collections["B0"]), (BASE + 0x4000, PA + 0x4000)
        )
        with self.assertRaises(br.RefusedError):
            br._member_mapping(b"not a mach-o image at all, really not")
        serial = fake_serial(self.sy, self.mapping)
        trace = frame_text(BASE + 0x20000, {"SP": 0x10})
        rows = br._read_point_frames(
            serial, trace, {BASE + 0x20000: "first.point"}, self.sy, self.mapping
        )
        self.assertEqual([row[0] for row in rows], ["first.point"])
        from native import PA as _PA
        from native import VA as _VA

        with self.assertRaises(ValueError):
            br._read_point_frames(
                serial, trace, {BASE + 0x20000: "first.point"}, self.sy, (_VA, _PA)
            )
        with self.assertRaises(ValueError):
            br._read_point_frames(serial, trace, {}, self.sy, self.mapping)

    def test_gdbstub_observer_records_point_fields(self):
        observer = br._PointObserver({}, watch={})
        observer.breakpoint_names = {BASE + 0x1000: be.MODULE_ENTRY_NAME}
        observer._last_regs = {
            "X00": 7,
            "X30": BASE + tbe.MODULE_RETURN,
            "SP": 0x8000,
            "X01": 1,
        }
        observer._record_sample({"kind": "breakpoint", "pc": BASE + 0x1000})
        self.assertEqual(
            observer.frames,
            [
                {
                    "name": be.MODULE_ENTRY_NAME,
                    "offset_rel": 0x1000,
                    "regs": {
                        "X00": 7,
                        "X01": 1,
                        "X19": None,
                        "X30": BASE + tbe.MODULE_RETURN,
                        "SP": 0x8000,
                    },
                }
            ],
        )
        observer._last_regs = {"X00": None, "X30": None, "SP": None}
        observer._record_sample(
            {"kind": "panic", "pc": BASE + 0x2000, "symbol": "_panic"}
        )
        self.assertEqual(observer.frames[-1]["name"], "_panic")
        self.assertIsNone(observer.frames[-1]["regs"]["X30"])
        observer._record_sample({"kind": "breakpoint", "pc": "bad"})
        self.assertEqual(len(observer.frames), 2)


class FreezeCli(unittest.TestCase):
    """AC-R4-81 and AC-R5-90..93: callsites freeze and the bound matrix."""

    def setUp(self):
        from unittest import mock

        self.patches = []
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.out = self.root / "callsites.json"
        self.arms = fixture_arms()
        self.contexts = {
            "controls": {
                "member_sha256": br.PUBLISHED["controls_member"],
                "collection_sha256": br.PUBLISHED["controls_collection"],
                "manifest_sha256": "3" * 64,
                "role": "controls",
            },
            "B0": {
                "member_sha256": "1" * 64,
                "collection_sha256": "2" * 64,
                "manifest_sha256": "3" * 64,
                "role": "B0",
            },
            "reserve": {
                "member_sha256": "1" * 64,
                "collection_sha256": "2" * 64,
                "manifest_sha256": "3" * 64,
                "role": "reserve",
            },
        }
        self.resolved = {
            role: {"sites": tbe.SITES} for role in ("controls", "B0", "reserve")
        }
        self.prepared = {
            role: {
                "observation_sha256": self.arms["C"]["observation_sha256"],
                "observation_set": fixture_point_list(),
                "arms": self.arms,
            }
            for role in ("controls", "B0", "reserve")
        }
        self.check_dir = self.root / "observation-check"
        self.check_dir.mkdir()
        self.write_record()
        for name, value in (
            ("private_bundles", lambda *a, **k: self.contexts),
            ("_private_resolve", lambda *a, **k: self.resolved),
            ("_prepare_roles", lambda *a, **k: self.prepared),
            ("_git_head", lambda: OBSERVATION_COMMIT),
        ):
            patcher = mock.patch.object(br, name, value)
            self.patches.append(patcher)
            patcher.start()

    def tearDown(self):
        for item in self.patches:
            item.stop()
        self.td.cleanup()

    def write_record(self, record=None):
        record = observation_check_record(self.arms) if record is None else record
        (self.check_dir / "observation_check.json").write_text(
            json.dumps(record, ensure_ascii=False)
        )
        return record

    def base_args(self):
        return [
            "--controls",
            str(self.root / "c"),
            "--b0",
            str(self.root / "b"),
            "--reserve",
            str(self.root / "r"),
            "--work",
            str(self.root / "w"),
            "--prelink",
            str(self.root / "p"),
            "--cache",
            str(self.root / "ca"),
        ]

    def matrix_args(self, out):
        return [
            "freeze",
            "--group",
            "matrix",
            "--after-entry-short",
            "1.0",
            "--out",
            str(out),
            "--observation-check",
            str(self.check_dir),
            *self.base_args(),
        ]

    def test_callsites_freeze_writes_every_role(self):
        code = br.main(
            [
                "freeze",
                "--group",
                "callsites",
                "--out",
                str(self.out),
                *self.base_args(),
            ]
        )
        self.assertEqual(code, 0)
        record = json.loads(self.out.read_text())
        self.assertEqual(record["kind"], "callsites")
        self.assertEqual(record["launches"], 0)
        self.assertEqual(sorted(record["roles"]), ["B0", "controls", "reserve"])
        for item in record["roles"].values():
            self.assertEqual(item["callsites_sha256"], tbe.SITES["callsites_sha256"])
            self.assertEqual(len(item["callsites"]), 1)
            self.assertEqual(item["outer_returns"], list(tbe.SITES["outer_returns"]))
            self.assertEqual(
                item["observation_sha256"], self.arms["C"]["observation_sha256"]
            )
            self.assertEqual(
                item["observation_arms"]["B"]["observation_sha256"],
                self.arms["B"]["observation_sha256"],
            )
            self.assertEqual(len(item["observation_set"]), len(fixture_point_list()))
        self.assertTrue(record["controls_matches_published"]["member_sha256"])
        again = br.main(
            [
                "freeze",
                "--group",
                "callsites",
                "--out",
                str(self.out),
                *self.base_args(),
            ]
        )
        self.assertEqual(again, 2)

    def test_callsites_freeze_requires_every_argument(self):
        code = br.main(["freeze", "--group", "callsites", "--out", str(self.out)])
        self.assertEqual(code, 2)

    def test_matrix_freeze_binds_every_build(self):
        out = self.root / "matrix.json"
        code = br.main(self.matrix_args(out))
        self.assertEqual(code, 0)
        matrix = json.loads(out.read_text())
        self.assertEqual(br.validate_matrix(matrix), [])
        digests = {row["callsites_sha256"] for row in matrix["rows"]}
        self.assertEqual(digests, {tbe.SITES["callsites_sha256"]})
        observations = {row["observation_sha256"] for row in matrix["rows"]}
        self.assertEqual(observations, {self.arms["C"]["observation_sha256"]})
        self.assertEqual(
            matrix["observation_check"]["arm_digests"],
            {arm: self.arms[arm]["observation_sha256"] for arm in br.OBSERVATION_ARMS},
        )
        self.assertEqual(
            matrix["observation_check"]["check_record_sha256"],
            json.loads((self.check_dir / "observation_check.json").read_text())[
                "check_record_sha256"
            ],
        )
        short = next(row for row in matrix["rows"] if row["row_id"] == "b0-model-short")
        self.assertEqual(short["limits"]["after_entry_ms"], 1000)

    def test_matrix_freeze_refuses_other_controls(self):
        self.contexts["controls"]["member_sha256"] = "9" * 64
        out = self.root / "matrix.json"
        code = br.main(self.matrix_args(out))
        self.assertEqual(code, 3)
        self.assertFalse(out.exists())

    def test_matrix_freeze_refuses_incomplete_binding(self):
        out = self.root / "matrix.json"
        code = br.main(
            [
                "freeze",
                "--group",
                "matrix",
                "--after-entry-short",
                "0.5",
                "--out",
                str(out),
                "--observation-check",
                str(self.check_dir),
                "--controls",
                str(self.root / "c"),
            ]
        )
        self.assertEqual(code, 2)
        self.assertFalse(out.exists())

    def test_matrix_freeze_requires_observation_check(self):
        out = self.root / "matrix.json"
        code = br.main(
            [
                "freeze",
                "--group",
                "matrix",
                "--after-entry-short",
                "1.0",
                "--out",
                str(out),
                *self.base_args(),
            ]
        )
        self.assertEqual(code, 3)
        self.assertFalse(out.exists())

    def test_matrix_freeze_refuses_non_neutral_record(self):
        arms = self.arms
        launches = neutral_launches(arms, probe=(0, 0, 1, 0, 0, 0))
        record = observation_check_record(arms, launches=launches)
        self.assertEqual(record["verdict"], "probe-point-hit")
        self.write_record(record)
        out = self.root / "matrix.json"
        self.assertEqual(br.main(self.matrix_args(out)), 3)
        self.assertFalse(out.exists())

    def test_matrix_freeze_refuses_forged_neutral_verdict(self):
        arms = self.arms
        launches = neutral_launches(arms, probe=(0, 0, 1, 0, 0, 0))

        def forge(record):
            # only the verdict field is rewritten; the hit counts stay
            record["verdict"] = "neutral"
            record["exit_code"] = 0

        record = observation_check_record(arms, launches=launches, mutate=forge)
        self.assertEqual(record["verdict"], "neutral")
        self.write_record(record)
        out = self.root / "matrix.json"
        self.assertEqual(br.main(self.matrix_args(out)), 3)
        self.assertFalse(out.exists())

    def test_matrix_freeze_refuses_tampered_arm_digest(self):
        arms = self.arms

        def tamper(record):
            record["arm_digests"]["B"] = "f" * 64

        self.write_record(observation_check_record(arms, mutate=tamper))
        out = self.root / "matrix.json"
        self.assertEqual(br.main(self.matrix_args(out)), 3)
        self.assertFalse(out.exists())

    def test_matrix_freeze_refuses_every_record_mutation(self):
        for name in OBSERVATION_MUTATIONS:
            self.write_record(observation_check_mutant(self.arms, name))
            out = self.root / f"matrix-{name}.json"
            self.assertEqual(br.main(self.matrix_args(out)), 3, name)
            self.assertFalse(out.exists(), name)

    def test_matrix_freeze_refuses_missing_record(self):
        (self.check_dir / "observation_check.json").unlink()
        out = self.root / "matrix.json"
        self.assertEqual(br.main(self.matrix_args(out)), 3)
        self.assertFalse(out.exists())

    def test_matrix_freeze_refuses_malformed_arms(self):
        self.prepared["controls"]["arms"] = 7
        out = self.root / "matrix.json"
        self.assertEqual(br.main(self.matrix_args(out)), 3)
        self.assertFalse(out.exists())


class AuxChain(unittest.TestCase):
    """AC-R4-82: the aux entries dispatch through the same launch chain."""

    def test_legacy_planned_counts_stages(self):
        self.assertEqual(
            br._aux_entry_planned(
                ["image4_boot.py", "--stage", "manifest", "--stage", "sha384"]
            ),
            2,
        )
        self.assertEqual(
            br._aux_entry_planned(
                ["image4_boot.py", "--early-amfi", "--stage", "model"]
            ),
            1,
        )
        self.assertEqual(br._aux_entry_planned(["image4_boot.py"]), 6)

    def test_after_entry_limit_is_milliseconds(self):
        self.assertEqual(br._aux_short_ms(["x", "--after-entry", "1"]), 1000)
        self.assertEqual(br._aux_short_ms(["x"]), br.SHORT_MS_MIN)
        with self.assertRaises(br.UsageError):
            br._aux_short_ms(["x", "--after-entry", "soon"])

    def test_legacy_entry_runs_in_process(self):
        from unittest import mock

        seen = {}

        def main(argv, **kwargs):
            seen["argv"] = list(argv)
            seen["kwargs"] = kwargs
            return 0

        with tempfile.TemporaryDirectory() as td:
            with mock.patch("image4_boot.main", main):
                code = br._aux_entry_main(
                    "image4_boot.py", ["--work", "out/xnu"], on_launch=lambda *a: None
                )
            self.assertEqual(code, 0)
            self.assertEqual(seen["argv"], ["--work", "out/xnu"])
            self.assertIn("on_launch", seen["kwargs"])
            launcher = br._aux_launcher(
                "legacy-smoke",
                ["image4_boot.py", "--stage", "base"],
                None,
                None,
                None,
                None,
            )
            folder = Path(td) / "aux"
            (folder / "runs").mkdir(parents=True)
            with mock.patch("image4_boot.main", main):
                result = launcher({"ordinal": 1, "out_dir": folder})
            self.assertEqual(result["exit_code"], 0)
            self.assertEqual(result["actual_launches"], 0)
            self.assertEqual(result["launches"], [])

    def test_legacy_entry_counts_real_launches(self):
        from unittest import mock

        def main(argv, *, on_launch=None):
            del argv
            on_launch("about-to-launch", {})
            on_launch("entered-kernel", {})
            on_launch("finished", {})
            on_launch("about-to-launch", {})
            on_launch("finished", {})
            return 0

        with tempfile.TemporaryDirectory() as td:
            folder = Path(td) / "aux"
            (folder / "runs").mkdir(parents=True)
            launcher = br._aux_launcher(
                "legacy-smoke",
                ["image4_boot.py", "--stage", "manifest", "--stage", "sha384"],
                None,
                None,
                None,
                None,
            )
            with mock.patch("image4_boot.main", main):
                result = launcher({"ordinal": 1, "out_dir": folder})
            self.assertEqual(result["exit_code"], 0)
            self.assertEqual(result["actual_launches"], 2)
            self.assertEqual(len(result["launches"]), 2)
            self.assertEqual(len(list((folder / "runs").glob("*.started.json"))), 2)

    def test_legacy_refusal_before_first_launch(self):
        from unittest import mock

        def main(argv, *, on_launch=None):
            del argv, on_launch
            raise ValueError("range-invalid: fault anchors missing")

        with tempfile.TemporaryDirectory() as td:
            folder = Path(td) / "aux"
            (folder / "runs").mkdir(parents=True)
            launcher = br._aux_launcher(
                "legacy-smoke",
                ["image4_boot.py", "--stage", "base"],
                None,
                None,
                None,
                None,
            )
            with (
                mock.patch("image4_boot.main", main),
                self.assertRaises(br.RefusedError) as caught,
            ):
                launcher({"ordinal": 1, "out_dir": folder})
            self.assertEqual(caught.exception.reason, "range-invalid")
            self.assertEqual(list((folder / "runs").glob("*.started.json")), [])

    def test_observation_check_cli_requires_two_references(self):
        with tempfile.TemporaryDirectory() as td:
            code = br.main(
                [
                    "aux",
                    "--purpose",
                    "observation-check",
                    "--out",
                    str(Path(td) / "check"),
                    "--controls",
                    str(Path(td) / "c"),
                    "--work",
                    str(Path(td) / "w"),
                    "--prelink",
                    str(Path(td) / "p"),
                    "--cache",
                    str(Path(td) / "ca"),
                ]
            )
            self.assertEqual(code, 2)
            code = br.main(
                [
                    "aux",
                    "--purpose",
                    "observation-check",
                    "--out",
                    str(Path(td) / "check"),
                    "--reference-session",
                    str(Path(td) / "r1"),
                    "--controls",
                    str(Path(td) / "c"),
                    "--work",
                    str(Path(td) / "w"),
                    "--prelink",
                    str(Path(td) / "p"),
                    "--cache",
                    str(Path(td) / "ca"),
                ]
            )
            self.assertEqual(code, 2)

    def test_legacy_smoke_plan_from_stages(self):
        code = br.main(
            [
                "aux",
                "--purpose",
                "legacy-smoke",
                "--out",
                "results/should-not-exist",
                "--planned-launches",
                "1",
                "--",
                "image4_boot.py",
                "--stage",
                "manifest",
                "--stage",
                "sha384",
            ]
        )
        self.assertEqual(code, 2)

    def test_calibration_requires_the_frozen_bundles(self):
        with self.assertRaises(br.RefusedError):
            br._aux_launcher("calibration", ["image4_boot.py"], ".", None, None, None)


class FakeImage:
    """Minimal fixed-cache image double for the shared point and anchor builders."""

    def __init__(self, base, segments, symbols, function_starts=()):
        self.base = base
        self.segments = segments
        self._symbols = symbols
        self._starts = list(function_starts)

    def symbols(self):
        return {address: set(names) for address, names in self._symbols.items()}

    def function_starts(self):
        return list(self._starts)

    def section(self, va):
        for segment in self.segments:
            for section in segment.get("sections", ()):
                if section["va"] <= va < section["va"] + section["size"]:
                    return section
        raise KeyError(hex(va))


class FakeCollection:
    def __init__(self, data, base, fixups):
        self.data = bytes(data)
        self.base = base
        self._fixups = dict(fixups)

    def read(self, va, size):
        start = va - self.base
        if start < 0 or start + size > len(self.data):
            raise ValueError("out of range")
        return self.data[start : start + size]

    def fixups(self):
        return dict(self._fixups)


class FakeReader:
    def __init__(self, original, collection):
        self.original = bytes(original)
        self.collection = collection
        self._cache = FakeCollection(
            self.original, collection.base, collection.fixups()
        )

    def Image(self, data):
        data = bytes(data)
        if data == self.original:
            return self._cache
        return self.collection


def fake_cache_view():
    """Fixed cache view with three extensions, two panic_npx and two returns."""
    base = BASE
    original = bytearray(0x8000)

    def branch(off, target_rel):
        disp = (base + target_rel - (base + off)) // 4
        word = 0x94000000 | (disp & 0x3FFFFFF)
        original[off : off + 4] = word.to_bytes(4, "little")

    def function(va, size, name):
        return {
            "name": "__TEXT_EXEC",
            "va": va,
            "size": size,
            "fileoff": va - base,
            "filesize": size,
            "sections": [{"name": "__text", "va": va, "size": size}],
        }

    image4 = "com.apple.security.AppleImage4"
    amfi = "com.apple.driver.AppleMobileFileIntegrity"
    corecrypto = "com.apple.kec.corecrypto"
    images = {
        image4: FakeImage(
            base,
            [function(base + 0x1000, 0x100, image4)],
            {
                base + 0x1000: ["_fn_a"],
                base + 0x1040: ["_fn_b"],
                base + 0x1020: ["___panic_npx"],
            },
            function_starts=[base + 0x1000, base + 0x1040],
        ),
        amfi: FakeImage(
            base,
            [function(base + 0x2000, 0x100, amfi)],
            {
                base + 0x2000: ["_search"],
                base + 0x2050: ["_amfi_register_mac_policy"],
            },
            function_starts=[base + 0x2000],
        ),
        corecrypto: FakeImage(
            base,
            [function(base + 0x3000, 0x80, corecrypto)],
            {base + 0x3020: ["___panic_npx"]},
            function_starts=[],
        ),
    }
    apple = FakeImage(
        base,
        [],
        {
            base + 0x5000: ["_img4_interface_register"],
            base + 0x5010: ["_amfi_interface_register"],
        },
    )
    branch(0x1010, 0x5000)
    branch(0x2010, 0x5010)
    fixups = {}
    bundles = {}
    for index, name in enumerate(sorted(images)):
        kmod = base + 0x6000 + 0x20 * index
        fixups[kmod + 180] = (base + 0x7000 + 0x20 * index, 0)
        bundles[name] = {"_PrelinkKmodInfo": kmod}
    collection = FakeCollection(original, base, fixups)
    reader = FakeReader(original, collection)
    view = {
        "reader": reader,
        "base": base,
        "delta": 0,
        "original": bytes(original),
        "images": images,
        "bundles": bundles,
        "apple": apple,
    }
    return view, bytes(original)


class ExtensionPoints(unittest.TestCase):
    """AC-R5-91 and BR-12/14: the shared extension point and anchor builder."""

    def test_two_same_named_panic_points_are_both_kept(self):
        import image4_collection

        view, collection = fake_cache_view()
        points = image4_collection.extension_points(view, collection)
        panic = sorted(
            item["address"] - BASE for item in points if item["name"] == "panic_npx"
        )
        self.assertEqual(panic, [0x1020, 0x3020])
        classes = {item["class"] for item in points}
        self.assertEqual(
            classes, {"extension-entry", "extension-return", "guard-panic"}
        )
        entries = sorted(
            item["name"] for item in points if item["class"] == "extension-entry"
        )
        self.assertEqual(len(entries), 3)
        returns = sorted(
            item["name"] for item in points if item["class"] == "extension-return"
        )
        self.assertEqual(returns, ["amfi.return", "amfi_policy", "image4.return"])

    def test_missing_extension_classes_are_refused(self):
        import image4_collection

        view, collection = fake_cache_view()
        # missing extension entry: drop one kmod fixup
        name = "com.apple.kec.corecrypto"
        broken = dict(view["bundles"])
        broken[name] = {}
        broken_view = {**view, "bundles": broken}
        with self.assertRaisesRegex(ValueError, "observation-incomplete"):
            image4_collection.extension_points(broken_view, collection)

    def test_missing_return_point_is_refused(self):
        import image4_collection

        view, _collection = fake_cache_view()
        # remove the image4 registration branch by pointing it elsewhere
        original = bytearray(view["original"])
        original[0x1010:0x1014] = (0x94000000 | 0x10).to_bytes(4, "little")
        collection = FakeCollection(original, BASE, view["reader"].collection.fixups())
        reader = FakeReader(bytes(original), collection)
        broken = {**view, "original": bytes(original), "reader": reader}
        with self.assertRaisesRegex(ValueError, "observation-incomplete"):
            image4_collection.extension_points(broken, bytes(original))

    def test_missing_panic_point_is_refused(self):
        import image4_collection

        view, collection = fake_cache_view()
        images = {}
        for name, image in view["images"].items():
            symbols = {
                address: [item for item in names if item != "___panic_npx"]
                for address, names in image.symbols().items()
            }
            images[name] = FakeImage(
                BASE, image.segments, {k: v for k, v in symbols.items() if v}
            )
        broken = {**view, "images": images}
        with self.assertRaisesRegex(ValueError, "observation-incomplete"):
            image4_collection.extension_points(broken, collection)

    def test_extension_anchor_resolves_from_the_fixed_cache(self):
        import image4_collection

        view, collection = fake_cache_view()
        anchors = [
            {
                "name": "null-iokit-node",
                "owner": "extension",
                "site_rel": 0x1010,
            },
            {
                "name": "static-cache-search-fault",
                "owner": "extension",
                "site_rel": 0x2010,
            },
        ]
        resolved = image4_collection.anchor_ranges(view, anchors, collection)
        self.assertEqual(resolved["null-iokit-node"]["function"], "_fn_a")
        self.assertEqual(resolved["null-iokit-node"]["start_rel"], 0x1000)
        self.assertEqual(resolved["null-iokit-node"]["end_rel"], 0x1020)
        self.assertEqual(
            resolved["null-iokit-node"]["component"], "com.apple.security.AppleImage4"
        )
        self.assertEqual(resolved["static-cache-search-fault"]["function"], "_search")
        self.assertEqual(
            resolved["static-cache-search-fault"]["component"],
            "com.apple.driver.AppleMobileFileIntegrity",
        )

    def test_anchor_refusals(self):
        import image4_collection

        view, collection = fake_cache_view()
        # ownership wrong: extension anchor outside every component
        with self.assertRaisesRegex(ValueError, "symbol-missing"):
            image4_collection.anchor_ranges(
                view,
                [{"name": "null-iokit-node", "owner": "extension", "site_rel": 0x7010}],
                collection,
            )
        # code bytes differ from the fixed cache
        changed = bytearray(collection)
        changed[0x1014] ^= 0xFF
        mutated = FakeCollection(changed, BASE, view["reader"].collection.fixups())
        reader = FakeReader(view["original"], mutated)
        broken = {**view, "reader": reader}
        with self.assertRaisesRegex(ValueError, "digest-mismatch"):
            image4_collection.anchor_ranges(
                broken,
                [{"name": "null-iokit-node", "owner": "extension", "site_rel": 0x1010}],
                bytes(changed),
            )
        # both owners resolve the same anchor
        member = tbe.build_macho(
            [(("__TEXT_EXEC"), "__text", 0x1000, 0x2000)],
            [("_fn_a", 0x1000, 1), ("_fn_b", 0x1040, 1)],
            None,
            (),
        )
        with self.assertRaisesRegex(ValueError, "symbol-ambiguous"):
            image4_collection.anchor_ranges(
                view,
                [{"name": "null-iokit-node", "owner": "extension", "site_rel": 0x1010}],
                collection,
                member,
            )
        with self.assertRaisesRegex(ValueError, "range-invalid"):
            image4_collection.anchor_ranges(
                view,
                [{"name": "null-iokit-node", "owner": "somewhere", "site_rel": 0x1010}],
                collection,
            )

    def test_kernel_anchor_uses_the_member_only(self):
        import image4_collection

        view, collection = fake_cache_view()
        member = tbe.build_macho(
            [(("__TEXT_EXEC"), "__text", 0x4000, 0x2000)],
            [("_kernel_fn", 0x4000, 1), ("_kernel_next", 0x4040, 1)],
            None,
            (),
        )
        resolved = image4_collection.anchor_ranges(
            view,
            [{"name": "null-iokit-node", "owner": "kernel", "site_rel": 0x4010}],
            collection,
            member,
        )
        self.assertEqual(resolved["null-iokit-node"]["component"], "com.apple.kernel")
        self.assertEqual(resolved["null-iokit-node"]["function"], "_kernel_fn")
        with self.assertRaisesRegex(ValueError, "symbol-missing"):
            image4_collection.anchor_ranges(
                view,
                [{"name": "null-iokit-node", "owner": "kernel", "site_rel": 0x1010}],
                collection,
                member,
            )
        with self.assertRaisesRegex(ValueError, "range-invalid"):
            image4_collection.anchor_ranges(
                view,
                [{"name": "null-iokit-node", "owner": "kernel", "site_rel": 0x4010}],
                collection,
            )


class ObservationArms(unittest.TestCase):
    """BR-12: the three arms, their digests and their refusals."""

    def test_arm_definition_and_digests(self):
        arms = fixture_arms()
        self.assertEqual(arms["A"]["added_points"], [])
        self.assertEqual(arms["B"]["added_points"], [tbe.MODULE_ENTRY])
        self.assertEqual(
            sorted(arms["C"]["added_points"]),
            sorted(
                [tbe.MODULE_ENTRY, tbe.MODULE_RETURN, tbe.OUTER_START, tbe.OUTER_RETURN]
            ),
        )
        digests = {arm: arms[arm]["observation_sha256"] for arm in br.OBSERVATION_ARMS}
        self.assertEqual(len(set(digests.values())), 3)
        self.assertEqual(digests["C"], be.observation_digest(fixture_point_list()))
        # reordering the input does not change a digest
        self.assertEqual(
            be.observation_digest(list(reversed(fixture_point_list()))), digests["C"]
        )
        # adding an unexecuted legal point only changes the digest (no clash)
        extra = fixture_point_list() + [
            {
                "class": "kernel",
                "name": "_PE_init_platform",
                "offset_rel": 0x21000,
                "owner": "com.apple.kernel",
            }
        ]
        self.assertNotEqual(be.observation_digest(extra), digests["C"])

    def test_unexecuted_point_only_changes_the_digest(self):
        frames = [
            {"name": "vector-0", "offset_rel": 0x20000},
            {"name": "amfi.return", "offset_rel": AMFI_RETURN},
            {"name": be.MODULE_ENTRY_NAME, "offset_rel": tbe.MODULE_ENTRY},
            {"name": "_panic", "offset_rel": 0x20010},
        ]
        extra = fixture_point_list() + [
            {
                "class": "kernel",
                "name": "_PE_init_platform",
                "offset_rel": 0x21000,
                "owner": "com.apple.kernel",
            }
        ]
        base_sequence = br.projection_sequence(frames, fixture_point_list())
        more_sequence = br.projection_sequence(frames, extra)
        self.assertEqual(base_sequence, more_sequence)
        self.assertEqual(
            base_sequence,
            [
                ["vector-0", 0x20000],
                ["amfi.return", AMFI_RETURN],
                ["amfi.load-module", tbe.MODULE_ENTRY],
            ],
        )
        # the implementation r4 projection keeps the OSKext startup return
        self.assertIn(
            ["oskext.start.return", OSKEXT_START_RETURN],
            br.projection_sequence(
                [{"name": "oskext.start.return", "offset_rel": OSKEXT_START_RETURN}],
                br._r4_projection_points(fixture_point_list()),
            ),
        )
        self.assertNotEqual(
            be.observation_digest(extra), be.observation_digest(fixture_point_list())
        )

    def test_each_missing_class_is_refused(self):
        for missing in be.OBSERVATION_CLASSES:
            points = [item for item in fixture_point_list() if item["class"] != missing]
            with self.assertRaises(ValueError) as caught:
                be.observation_arms(points)
            self.assertTrue(
                str(caught.exception).startswith("observation-incomplete"), missing
            )
        points = [
            item
            for item in fixture_point_list()
            if item["name"] != be.MODULE_ENTRY_NAME
        ]
        with self.assertRaises(ValueError) as caught:
            be.observation_arms(points)
        self.assertTrue(str(caught.exception).startswith("observation-incomplete"))

    def test_address_conflict_is_refused(self):
        points = fixture_point_list() + [
            {
                "class": "kernel",
                "name": "other.name",
                "offset_rel": tbe.OUTER_START,
                "owner": "com.apple.kernel",
            }
        ]
        with self.assertRaises(ValueError) as caught:
            be.observation_digest(points)
        self.assertTrue(str(caught.exception).startswith("observation-conflict"))


class ObservationVerdicts(unittest.TestCase):
    """BR-13: X31, X33 and X35 verdicts and their precedence."""

    def setUp(self):
        self.arms = fixture_arms()

    def test_neutral(self):
        launches = neutral_launches(self.arms)
        result = br.observation_verdict(launches, True)
        self.assertEqual(
            result, {"verdict": "neutral", "concurrent_reasons": [], "exit_code": 0}
        )

    def test_x33_probe_point_hit_is_never_neutral(self):
        for index in range(1, 5):
            probe = [0, 0, 0, 0, 0, 0]
            probe[index] = 1
            launches = neutral_launches(self.arms, probe=tuple(probe))
            result = br.observation_verdict(launches, True)
            self.assertEqual(result["verdict"], "probe-point-hit", index)
            self.assertEqual(result["exit_code"], 4, index)
            self.assertEqual(result["concurrent_reasons"], [], index)
        # zero hits is the only neutral control
        self.assertEqual(
            br.observation_verdict(neutral_launches(self.arms), True)["verdict"],
            "neutral",
        )

    def test_x31_observer_interference(self):
        launches = neutral_launches(self.arms)
        for index in (1, 2, 3, 4):
            changed = [dict(item) for item in launches]
            changed[index]["stop"] = {**OBSERVATION_STOP, "category": "missing-amfi"}
            result = br.observation_verdict(changed, True)
            self.assertEqual(result["verdict"], "observer-interference", index)
            self.assertEqual(result["exit_code"], 4)
        changed = [dict(item) for item in launches]
        changed[2]["projection_sha256"] = "9" * 64
        self.assertEqual(
            br.observation_verdict(changed, True)["verdict"], "observer-interference"
        )

    def test_x35_concurrent_reasons_and_precedence(self):
        # probe hit concurrent with a projection difference stays probe-point-hit
        launches = neutral_launches(self.arms, probe=(0, 0, 1, 0, 0, 0))
        changed = [dict(item) for item in launches]
        changed[2]["projection_sha256"] = "9" * 64
        result = br.observation_verdict(changed, True)
        self.assertEqual(result["verdict"], "probe-point-hit")
        self.assertEqual(result["concurrent_reasons"], ["observer-interference"])
        # probe hit concurrent with an unstable baseline is baseline-unstable
        changed = [dict(item) for item in launches]
        changed[0]["stop"] = {**OBSERVATION_STOP, "category": "missing-amfi"}
        result = br.observation_verdict(changed, True)
        self.assertEqual(result["verdict"], "baseline-unstable")
        self.assertEqual(result["concurrent_reasons"], ["probe-point-hit"])
        # a missing hit count is incomplete
        changed = [dict(item) for item in launches]
        changed[3]["probe_hits"] = None
        result = br.observation_verdict(changed, True)
        self.assertEqual(result["verdict"], "incomplete")
        # only the C arm hits the probe point
        launches = neutral_launches(self.arms, probe=(0, 0, 0, 1, 0, 0))
        self.assertEqual(
            br.observation_verdict(launches, True)["verdict"], "probe-point-hit"
        )

    def test_incomplete_record_and_private_id(self):
        launches = neutral_launches(self.arms)
        changed = [dict(item) for item in launches]
        changed[1]["complete"] = False
        changed[1]["incomplete_reasons"] = ["private-id-missing"]
        result = br.observation_verdict(changed, True)
        self.assertEqual(result["verdict"], "incomplete")
        # A arm without the expected stop is unstable
        changed = [dict(item) for item in launches]
        changed[0]["expected_stop"] = False
        self.assertEqual(
            br.observation_verdict(changed, True)["verdict"], "baseline-unstable"
        )
        # the two A arms differing from each other is unstable
        changed = [dict(item) for item in launches]
        changed[5]["projection_sha256"] = "9" * 64
        self.assertEqual(
            br.observation_verdict(changed, True)["verdict"], "baseline-unstable"
        )

    def test_cause_unconfirmed_when_history_differs(self):
        result = br.observation_verdict(neutral_launches(self.arms), False)
        self.assertEqual(result["verdict"], "cause-unconfirmed")
        self.assertEqual(result["exit_code"], 4)


class ObservationBinding(unittest.TestCase):
    """BR-13 binding: X34 per-arm mutations and the freeze/run refusals."""

    def setUp(self):
        self.arms = fixture_arms()
        self.expected = {
            "experiment_commit": OBSERVATION_COMMIT,
            "qemu_version": br.PUBLISHED["qemu"],
            "bundle": {
                "role": "controls",
                "member_sha256": br.PUBLISHED["controls_member"],
                "collection_sha256": br.PUBLISHED["controls_collection"],
                "manifest_sha256": "3" * 64,
            },
        }
        self.record = observation_check_record(self.arms)
        self.binding = {
            "check_record_sha256": self.record["check_record_sha256"],
            "arm_digests": {
                arm: self.arms[arm]["observation_sha256"] for arm in br.OBSERVATION_ARMS
            },
        }

    def problems(self, record=None, binding=None, arms=None, expected=None):
        return br.observation_check_problems(
            self.record if record is None else record,
            self.binding if binding is None else binding,
            self.arms if arms is None else arms,
            self.expected if expected is None else expected,
        )

    def test_valid_record_and_binding_pass(self):
        self.assertEqual(self.problems(), [])

    def test_each_record_mutation_is_refused_with_valid_binding(self):
        for name in OBSERVATION_MUTATIONS:
            record = observation_check_mutant(self.arms, name)
            binding = {
                "check_record_sha256": record["check_record_sha256"],
                "arm_digests": {
                    arm: self.arms[arm]["observation_sha256"]
                    for arm in br.OBSERVATION_ARMS
                },
            }
            self.assertTrue(self.problems(record=record, binding=binding), name)

    def test_x34_only_arm_summary_changes(self):
        arms = self.arms
        for arm in br.OBSERVATION_ARMS:
            # 1. the arm digest key is missing
            record = observation_check_record(arms)
            del record["arm_digests"][arm]
            self.assertTrue(self.problems(record=record), ("missing digest", arm))
            # 2. the arm digest value changes
            record = observation_check_record(arms)

            def change(value, arm=arm):
                value["arm_digests"][arm] = "f" * 64

            record = observation_check_record(arms, mutate=change)
            self.assertTrue(self.problems(record=record), ("changed digest", arm))
            # 3. one of the arm's launches disagrees
            record = observation_check_record(arms)

            def edit_launch(value, arm=arm):
                for launch in value["launches"]:
                    if launch["arm"] == arm:
                        launch["observation_sha256"] = "e" * 64
                        break

            record = observation_check_record(arms, mutate=edit_launch)
            self.assertTrue(self.problems(record=record), ("launch digest", arm))
            # 4. the recomputed arm digest differs from the recorded one
            recomputed = {name: dict(item) for name, item in arms.items()}
            recomputed[arm] = {
                **arms[arm],
                "observation_sha256": "d" * 64,
            }
            self.assertTrue(self.problems(arms=recomputed), ("recomputed digest", arm))
            # 5. the matrix binding loses or changes that arm summary
            binding = {
                "check_record_sha256": self.binding["check_record_sha256"],
                "arm_digests": dict(self.binding["arm_digests"]),
            }
            del binding["arm_digests"][arm]
            self.assertTrue(self.problems(binding=binding), ("binding missing", arm))
            binding = {
                "check_record_sha256": self.binding["check_record_sha256"],
                "arm_digests": dict(self.binding["arm_digests"]),
            }
            binding["arm_digests"][arm] = "c" * 64
            self.assertTrue(self.problems(binding=binding), ("binding changed", arm))

    def test_record_binding_commit_and_verdict(self):
        # tampered record digest
        record = observation_check_record(self.arms)
        record["verdict"] = "neutral"
        record["experiment_commit"] = "b" * 40
        self.assertTrue(self.problems(record=record))
        # a non-neutral record is refused
        launches = neutral_launches(self.arms, probe=(0, 0, 1, 0, 0, 0))
        record = observation_check_record(self.arms, launches=launches)
        self.assertEqual(record["verdict"], "probe-point-hit")
        self.assertTrue(self.problems(record=record))
        # wrong commit, bundle, qemu or check digest
        for key, value in (
            ("experiment_commit", "b" * 40),
            ("qemu_version", "0.0.0"),
            ("bundle", {"role": "controls", "member_sha256": "1" * 64}),
        ):
            expected = dict(self.expected)
            expected[key] = value
            self.assertTrue(self.problems(expected=expected), key)
        binding = dict(self.binding)
        binding["check_record_sha256"] = "0" * 64
        self.assertTrue(self.problems(binding=binding))
        # missing record file
        with (
            tempfile.TemporaryDirectory() as td,
            self.assertRaises(br.RefusedError),
        ):
            br.load_observation_check(Path(td))

    def _run_with_record(self, root, record):
        from unittest import mock

        root.mkdir(parents=True, exist_ok=True)
        check = root / "check"
        check.mkdir()
        (check / "observation_check.json").write_text(
            json.dumps(record, ensure_ascii=False)
        )
        binding = {
            "check_record_sha256": record.get("check_record_sha256"),
            "arm_digests": {
                arm: self.arms[arm]["observation_sha256"] for arm in br.OBSERVATION_ARMS
            },
        }
        matrix = br.freeze_matrix(
            1000,
            callsites={
                role: tbe.SITES["callsites_sha256"]
                for role in ("controls", "B0", "reserve")
            },
            observations={
                role: self.arms["C"]["observation_sha256"]
                for role in ("controls", "B0", "reserve")
            },
            observation_check=binding,
        )
        matrix_path = root / "matrix.json"
        matrix_path.write_text(json.dumps(matrix, ensure_ascii=False))
        contexts = {
            role: {
                "member_sha256": br.PUBLISHED["controls_member"],
                "collection_sha256": br.PUBLISHED["controls_collection"],
                "manifest_sha256": "3" * 64,
                "role": role,
                "member_path": __file__,
                "collection": b"x",
                "member": b"y",
                "manifest": {},
            }
            for role in ("controls", "B0", "reserve")
        }
        resolved = {
            role: {
                "sites": tbe.SITES,
                "extension_points": fixture_extension_points(),
            }
            for role in ("controls", "B0", "reserve")
        }
        prepared = {
            role: {
                "observation_sha256": self.arms["C"]["observation_sha256"],
                "observation_set": fixture_point_list(),
                "observed_points": [
                    item["offset_rel"] for item in fixture_point_list()
                ],
                "arms": self.arms,
                "sy": {},
                "mapping": (BASE, 0),
                "watch": {},
            }
            for role in ("controls", "B0", "reserve")
        }
        launched = []

        def fake_run_session(*args, **kwargs):
            launched.append((args, kwargs))
            return {"exit_code": 0}

        session = root / "session"
        with (
            mock.patch.object(br, "_private_default_inputs", lambda *a, **k: ({}, {})),
            mock.patch.object(
                br,
                "private_preflight",
                lambda *a, **k: {"decision": "admitted", "items": [], "checks": {}},
            ),
            mock.patch.object(br, "private_bundles", lambda *a, **k: contexts),
            mock.patch.object(br, "_private_resolve", lambda *a, **k: resolved),
            mock.patch.object(br, "_prepare_roles", lambda *a, **k: prepared),
            mock.patch.object(br, "_git_head", lambda: OBSERVATION_COMMIT),
            mock.patch.object(br, "run_session", fake_run_session),
        ):
            code = br.main(
                [
                    "run",
                    "--matrix",
                    str(matrix_path),
                    "--controls",
                    str(root / "c"),
                    "--b0",
                    str(root / "b"),
                    "--reserve",
                    str(root / "r"),
                    "--work",
                    str(root / "w"),
                    "--prelink",
                    str(root / "p"),
                    "--cache",
                    str(root / "ca"),
                    "--observation-check",
                    str(check),
                    "--session",
                    str(session),
                ]
            )
        return code, session, launched

    def _assert_run_refused(self, root, record, label):
        code, session, launched = self._run_with_record(root, record)
        self.assertEqual(code, 3, label)
        self.assertEqual(launched, [], label)
        self.assertTrue((session / "session.json").is_file(), label)
        record_saved = json.loads((session / "session.json").read_text())
        self.assertEqual(record_saved["status"], "not-run", label)
        self.assertEqual(record_saved["launches"], 0, label)
        self.assertFalse((session / "runs").exists(), label)

    def test_neutral_record_reaches_the_session_launch(self):
        with tempfile.TemporaryDirectory() as td:
            code, session, launched = self._run_with_record(
                Path(td) / "valid", self.record
            )
            self.assertEqual(code, 0)
            self.assertEqual(len(launched), 1)
            self.assertFalse((session / "session.json").exists())

    def test_non_neutral_record_refuses_run_zero_launch(self):
        with tempfile.TemporaryDirectory() as td:
            launches = neutral_launches(self.arms, probe=(0, 0, 1, 0, 0, 0))
            record = observation_check_record(self.arms, launches=launches)
            self._assert_run_refused(Path(td) / "non-neutral", record, "non-neutral")

    def test_each_mutation_refuses_run_zero_launch(self):
        with tempfile.TemporaryDirectory() as td:
            for name in OBSERVATION_MUTATIONS:
                record = observation_check_mutant(self.arms, name)
                self._assert_run_refused(Path(td) / name, record, name)
                self.assertTrue(
                    br.observation_check_problems(
                        record, None, self.arms, self.expected
                    ),
                    name,
                )

    def test_f3a_and_f3b_reason_codes(self):
        expected = {
            "sync-references": "r4-reference-match",
            "c-hits-probe-only": "launch:3:hit-missing",
            "duplicate-probe-count": "launch:3:hit-duplicate",
            "wrong-hit-name": "launch:3:hit-name",
        }
        for name, reason in expected.items():
            record = observation_check_mutant(self.arms, name)
            problems = self.problems(record=record)
            self.assertIn("observation-unverified: " + reason, problems, name)

    def test_f3_variants_refuse_two_runs_zero_launch(self):
        # two independent run directories, both before any session starts
        with tempfile.TemporaryDirectory() as td:
            for name in (
                "sync-references",
                "c-hits-probe-only",
                "duplicate-probe-count",
                "wrong-hit-name",
            ):
                record = observation_check_mutant(self.arms, name)
                for attempt in (1, 2):
                    self._assert_run_refused(
                        Path(td) / f"{name}-run-{attempt}", record, name
                    )

    def test_malformed_inputs_are_reported_not_raised(self):
        self.assertTrue(
            br.observation_check_problems(self.record, None, 7, self.expected)
        )
        self.assertTrue(
            br.observation_check_problems(7, None, self.arms, self.expected)
        )
        self.assertTrue(br.observation_check_problems(self.record, None, self.arms, 7))
        self.assertTrue(br.observation_check_problems(None, None, None, None))


class ObservationCheckDriver(unittest.TestCase):
    """BR-13: the fixed six-launch control driver with a launch double."""

    def run_check(
        self,
        td,
        *,
        probe=(0, 0, 0, 0, 0, 0),
        reference_ok=True,
        wrong_b_arm=False,
        trace_parsed=True,
    ):
        from unittest import mock

        root = Path(td)
        root.mkdir(parents=True, exist_ok=True)
        arms = fixture_arms()
        contexts = {
            "controls": {
                "member_sha256": br.PUBLISHED["controls_member"],
                "collection_sha256": br.PUBLISHED["controls_collection"],
                "manifest_sha256": "3" * 64,
                "role": "controls",
                "member_path": __file__,
                "collection": b"x",
                "member": b"y",
                "manifest": {},
            }
        }
        resolved = {
            "controls": {
                "sites": tbe.SITES,
                "rules": tbe.RULES,
                "abi": tbe.ABI,
                "extension_points": fixture_extension_points(),
            }
        }
        points = fixture_point_list()
        prepared = {
            "controls": {
                "observation_sha256": arms["C"]["observation_sha256"],
                "observation_set": points,
                "observed_points": [item["offset_rel"] for item in points],
                "arms": arms,
                "sy": {},
                "mapping": (BASE, 0),
                "watch": {},
                "addresses": {
                    item["offset_rel"]: BASE + item["offset_rel"] for item in points
                },
            }
        }
        launches = []

        def fake_launcher(row, bundle):
            del row, bundle
            ordinal = len(launches) + 1
            arm = br.OBSERVATION_CHECK_ORDER[ordinal - 1]
            hit = probe[ordinal - 1] if arm != "A" else 0
            frames = [
                {"name": "vector-0", "regs": {}, "offset_rel": 0x20000},
                {"name": EXTENSION_OWNER, "regs": {}, "offset_rel": EXT_ENTRY},
                {"name": "_arm_init", "regs": {}, "offset_rel": 0x20040},
                {"name": "amfi.return", "regs": {}, "offset_rel": AMFI_RETURN},
            ]
            full = list(frames)
            if hit:
                full.append(
                    {"name": be.MODULE_ENTRY_NAME, "offset_rel": tbe.MODULE_ENTRY}
                )
                frames.append(
                    {"name": be.MODULE_ENTRY_NAME, "offset_rel": tbe.MODULE_ENTRY}
                )
            frames.append({"name": "_panic", "regs": {}, "offset_rel": 0x20010})
            full.append({"name": "_panic", "offset_rel": 0x20010})
            launches.append(arm)
            return {
                "frames": frames,
                "full_frames": full,
                "hits": [
                    {
                        "name": be.MODULE_ENTRY_NAME,
                        "offset_rel": tbe.MODULE_ENTRY,
                        "count": hit,
                    }
                ],
                "fault": None,
                "panic": {
                    "category": "missing-product",
                    "format_ok": True,
                    "entry_ok": True,
                    "frame": "panic_npx",
                },
                "status": {
                    "run_id": f"run-{ordinal}",
                    "entered_kernel": True,
                    "finished": True,
                    "trace_complete": True,
                    "trace_limit": False,
                    "timed_out": False,
                    "early_exit": False,
                },
                "private": {
                    "process_launch_id": "a" * 64,
                    "seed_sha256": "b" * 64,
                    "trace_sha256": "c" * 64,
                },
                "trace_parsed": trace_parsed,
            }

        reference = []
        for index in (1, 2):
            session_dir = root / f"ref-{index}"
            (session_dir / "runs").mkdir(parents=True)
            run_id = f"r4-run-{index}"
            projected = br.projection_sequence(
                [
                    {"name": "vector-0", "offset_rel": 0x20000},
                    {"name": "_arm_init", "offset_rel": 0x20040},
                    {"name": "_panic", "offset_rel": 0x20010},
                ],
                br._r4_projection_points(fixture_point_list()),
            )
            sequence = [
                {"seq": i, "name": name, "offset_rel": offset}
                for i, (name, offset) in enumerate(projected)
            ]
            if not reference_ok:
                sequence = sequence[:-1]
            run = {
                "run_id": run_id,
                "session_id": f"r4-session-{index}",
                "row_id": "ctl-base",
                "matrix": True,
                "matrix_sha256": "1" * 64,
                "row_spec_sha256": "2" * 64,
                "checkpoints": sequence,
            }
            (session_dir / "runs" / f"{run_id}.json").write_text(json.dumps(run))
            (session_dir / "session.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "kind": "session",
                        "session_id": f"r4-session-{index}",
                        "matrix_sha256": "1" * 64,
                        "rows": {
                            "ctl-base": {
                                "run_id": run_id,
                                "row_spec_sha256": "2" * 64,
                                "actual_spec": {},
                            }
                        },
                    }
                )
            )
            reference.append(session_dir)
        out = root / "check"
        args = [
            "aux",
            "--purpose",
            "observation-check",
            "--out",
            str(out),
            "--reference-session",
            str(reference[0]),
            "--reference-session",
            str(reference[1]),
            "--controls",
            str(root / "c"),
            "--work",
            str(root / "w"),
            "--prelink",
            str(root / "p"),
            "--cache",
            str(root / "ca"),
        ]
        watch_for_arm = br.watch_for_arm

        def maybe_wrong_watch(arms, arm, addresses):
            if wrong_b_arm and arm == "B":
                return watch_for_arm(arms, "A", addresses)
            return watch_for_arm(arms, arm, addresses)

        with (
            mock.patch.object(br, "_private_default_inputs", lambda *a, **k: ({}, {})),
            mock.patch.object(
                br,
                "private_preflight",
                lambda *a, **k: {"decision": "admitted", "items": [], "checks": {}},
            ),
            mock.patch.object(
                br, "load_bundle_context", lambda *a, **k: contexts["controls"]
            ),
            mock.patch.object(br, "_private_resolve", lambda *a, **k: resolved),
            mock.patch.object(br, "_prepare_roles", lambda *a, **k: prepared),
            mock.patch.object(
                br, "_private_row_launcher", lambda *a, **k: fake_launcher
            ),
            mock.patch.object(br, "watch_for_arm", maybe_wrong_watch),
            mock.patch.object(br, "_git_head", lambda: OBSERVATION_COMMIT),
        ):
            code = br.main(args)
        return code, out, arms, launches

    def test_neutral_control(self):
        with tempfile.TemporaryDirectory() as td:
            code, out, arms, launches = self.run_check(td)
            self.assertEqual(code, 0)
            self.assertEqual(launches, list(br.OBSERVATION_CHECK_ORDER))
            record = json.loads((out / "observation_check.json").read_text())
            self.assertEqual(record["verdict"], "neutral")
            self.assertEqual(record["concurrent_reasons"], [])
            self.assertEqual(record["planned_launches"], 6)
            self.assertEqual(record["actual_launches"], 6)
            self.assertEqual(len(record["launches"]), 6)
            self.assertEqual(
                record["arm_digests"],
                {arm: arms[arm]["observation_sha256"] for arm in br.OBSERVATION_ARMS},
            )
            for launch in record["launches"]:
                self.assertTrue(launch["complete"], launch)
                self.assertEqual(launch["panic_frame"], "panic_npx")
                self.assertTrue(launch["expected_stop"])
                self.assertEqual(
                    launch["observation_sha256"],
                    arms[launch["arm"]]["observation_sha256"],
                )
                if launch["arm"] == "C":
                    self.assertEqual(
                        launch["r4_projection"],
                        [["vector-0", 0x20000], ["_arm_init", 0x20040]],
                    )
                    self.assertEqual(
                        launch["r4_projection_sha256"],
                        be.canonical_digest(launch["r4_projection"]),
                    )
                else:
                    self.assertNotIn("r4_projection", launch)
            probe_hits = [item["probe_hits"] for item in record["launches"]]
            self.assertEqual(probe_hits, ["not-observed", 0, 0, 0, 0, "not-observed"])
            self.assertEqual(
                record["check_record_sha256"],
                be.canonical_digest(
                    {k: v for k, v in record.items() if k != "check_record_sha256"}
                ),
            )
            aux = json.loads((out / "aux.json").read_text())
            self.assertEqual(aux["purpose"], "observation-check")
            self.assertEqual(aux["planned_launches"], 6)
            self.assertEqual(aux["actual_launches"], 6)
            self.assertEqual(aux["verdict"], "neutral")
            self.assertEqual(
                json.loads((out / "admission.json").read_text())["decision"], "admitted"
            )
            self.assertEqual(len(list((out / "runs").glob("*.started.json"))), 6)

    def test_probe_hit_is_not_neutral_and_refused_later(self):
        with tempfile.TemporaryDirectory() as td:
            code, out, arms, _ = self.run_check(td, probe=(0, 0, 0, 1, 0, 0))
            self.assertEqual(code, 4)
            record = json.loads((out / "observation_check.json").read_text())
            self.assertEqual(record["verdict"], "probe-point-hit")
            self.assertEqual(record["exit_code"], 4)
            self.assertTrue(
                br.observation_check_problems(
                    record,
                    None,
                    arms,
                    {
                        "experiment_commit": OBSERVATION_COMMIT,
                        "qemu_version": br.PUBLISHED["qemu"],
                        "bundle": {
                            "role": "controls",
                            "member_sha256": br.PUBLISHED["controls_member"],
                            "collection_sha256": br.PUBLISHED["controls_collection"],
                            "manifest_sha256": "3" * 64,
                        },
                    },
                )
            )

    def test_reference_mismatch_is_cause_unconfirmed(self):
        with tempfile.TemporaryDirectory() as td:
            code, out, _arms, _ = self.run_check(td, reference_ok=False)
            self.assertEqual(code, 4)
            record = json.loads((out / "observation_check.json").read_text())
            self.assertEqual(record["verdict"], "cause-unconfirmed")
            self.assertFalse(record["r4_matches"])

    def _expected(self):
        return {
            "experiment_commit": OBSERVATION_COMMIT,
            "qemu_version": br.PUBLISHED["qemu"],
            "bundle": {
                "role": "controls",
                "member_sha256": br.PUBLISHED["controls_member"],
                "collection_sha256": br.PUBLISHED["controls_collection"],
                "manifest_sha256": "3" * 64,
            },
        }

    def test_neutral_record_passes_the_shared_verifier(self):
        with tempfile.TemporaryDirectory() as td:
            code, out, arms, _ = self.run_check(td)
            self.assertEqual(code, 0)
            record = json.loads((out / "observation_check.json").read_text())
            self.assertEqual(
                br.observation_check_problems(record, None, arms, self._expected()),
                [],
            )

    def test_wrong_actual_arm_is_incomplete(self):
        # BR-13 / X35: the digest is rebuilt from the watch mapping actually
        # handed to the launcher, so a B arm launched with A's list cannot be
        # neutral.
        with tempfile.TemporaryDirectory() as td:
            code, out, arms, _ = self.run_check(td, wrong_b_arm=True)
            self.assertEqual(code, 4)
            record = json.loads((out / "observation_check.json").read_text())
            self.assertEqual(record["verdict"], "incomplete")
            self.assertEqual(record["exit_code"], 4)
            for launch in record["launches"]:
                if launch["arm"] == "B":
                    self.assertFalse(launch["complete"])
                    self.assertIn(
                        "observation-digest-mismatch", launch["incomplete_reasons"]
                    )
                    self.assertEqual(
                        launch["observation_sha256"],
                        arms["A"]["observation_sha256"],
                    )
            self.assertTrue(
                br.observation_check_problems(record, None, arms, self._expected())
            )

    def test_unparsed_trace_marks_counts_not_observed(self):
        with tempfile.TemporaryDirectory() as td:
            code, out, arms, _ = self.run_check(td, trace_parsed=False)
            self.assertEqual(code, 4)
            record = json.loads((out / "observation_check.json").read_text())
            self.assertEqual(record["verdict"], "incomplete")
            for launch in record["launches"]:
                self.assertFalse(launch["complete"])
                self.assertIn("trace-truncated", launch["incomplete_reasons"])
                self.assertTrue(launch["hits"])
                self.assertTrue(
                    all(item["count"] == "not-observed" for item in launch["hits"])
                )
                if launch["arm"] == "A":
                    self.assertEqual(launch["probe_hits"], "not-observed")
                else:
                    self.assertIsNone(launch["probe_hits"])
            self.assertTrue(
                br.observation_check_problems(record, None, arms, self._expected())
            )


if __name__ == "__main__":
    unittest.main()
