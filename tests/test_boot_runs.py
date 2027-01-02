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
                    ]
                ),
                2,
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
            return {"exit_code": 0}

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
            self.assertEqual(len(calls), 3)
            self.assertEqual(len(record["launches"]), 3)
            for index, launch in enumerate(record["launches"], start=1):
                self.assertIs(launch["matrix"], False)
                self.assertEqual(launch["ordinal"], index)
                self.assertEqual(launch["purpose"], "legacy-smoke")
                self.assertEqual(launch["entry"], "image4_boot.py")
                self.assertIsNotNone(launch["started_at"])
                self.assertIsNotNone(launch["finished_at"])
            started = list((out / "runs").glob("*.started.json"))
            self.assertEqual(len(started), 3)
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

    def test_smoke_mismatch_stops_after_first(self):
        with tempfile.TemporaryDirectory() as td:
            calls = []

            def launcher(request):
                calls.append(request)
                return {"exit_code": 1}

            record, _calls, out = self.make(td, launcher=launcher)
            self.assertEqual(record["exit_code"], 4)
            self.assertEqual(record["reason"], "smoke-mismatch")
            self.assertEqual(len(calls), 1)
            self.assertEqual(record["actual_launches"], 1)
            self.assertEqual(len(list((out / "runs").glob("*.started.json"))), 1)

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

            record, _calls, out = self.make(td, launcher=launcher)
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
                ]
            )
            self.assertEqual(code, 0)
            matrix = json.loads(out.read_text())
            self.assertEqual(br.validate_matrix(matrix), [])
            self.assertEqual(len(matrix["rows"]), 10)
            self.assertEqual(
                [row["row_id"] for row in matrix["rows"]], list(br.P1_ROW_IDS)
            )
            short = next(
                row for row in matrix["rows"] if row["row_id"] == "b0-model-short"
            )
            self.assertEqual(
                short["limits"], {"total_ms": 180000, "after_entry_ms": 500}
            )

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
                ]
            )
            self.assertEqual(code, 3)


if __name__ == "__main__":
    unittest.main()
