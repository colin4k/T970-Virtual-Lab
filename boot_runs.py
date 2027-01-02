"""Run records, input admission, session execution and public projection.

This module owns the P1 matrix templates, admission (``preflight`` and
``admit_suite`` share the same decision logic), immediate on-disk recording,
the fixed ten-row session, ``aux`` launches, ``repeat`` and ``publish``.
Rejected inputs never create a run and never reach ``started``.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path

import boot_evidence as be

SCHEMA_VERSION = be.SCHEMA_VERSION

EXIT_OK = 0
EXIT_INTERNAL = 1
EXIT_USAGE = 2
EXIT_NOT_RUN = 3
EXIT_INCOMPLETE = 4
EXIT_REPEAT = 5

DEFAULT_TOTAL_MS = 180000
DEFAULT_AFTER_ENTRY_MS = 75000
SHORT_MS_MIN = 1
SHORT_MS_MAX = 1000

MATRIX_ID = "p1"

AUX_PURPOSES = ("legacy-smoke", "rebuild", "calibration", "diagnostic")
AUX_PLANNED = {"legacy-smoke": 3, "calibration": 3, "diagnostic": 2, "rebuild": 0}
AUX_MAX_PER_PURPOSE = {"legacy-smoke": 3, "calibration": 3, "diagnostic": 2}
AUX_ENTRIES = ("image4_boot.py", "trustcache_boot.py")

COVERAGE_FIELDS = be.COVERAGE_CATEGORIES

P1_MATRIX_ROWS = (
    {
        "row_id": "ctl-base",
        "bundle_role": "controls",
        "stage": "base",
        "observer": "trace",
        "limits": "default",
        "module_return": "none",
        "required": True,
        "expected_stop": "missing-product",
        "location": "n/a",
    },
    {
        "row_id": "ctl-product",
        "bundle_role": "controls",
        "stage": "product",
        "observer": "trace",
        "limits": "default",
        "module_return": "none",
        "required": True,
        "expected_stop": "missing-manifest-properties",
        "location": "n/a",
    },
    {
        "row_id": "ctl-manifest",
        "bundle_role": "controls",
        "stage": "manifest",
        "observer": "trace",
        "limits": "default",
        "module_return": "none",
        "required": True,
        "expected_stop": "null-iokit-node",
        "location": "required",
    },
    {
        "row_id": "ctl-options",
        "bundle_role": "controls",
        "stage": "options",
        "observer": "trace",
        "limits": "default",
        "module_return": "none",
        "required": True,
        "expected_stop": "missing-chrp",
        "location": "n/a",
    },
    {
        "row_id": "ctl-nvram",
        "bundle_role": "controls",
        "stage": "nvram",
        "observer": "trace",
        "limits": "default",
        "module_return": "none",
        "required": True,
        "expected_stop": "missing-hash-method",
        "location": "n/a",
    },
    {
        "row_id": "ctl-sha384",
        "bundle_role": "controls",
        "stage": "sha384",
        "observer": "trace",
        "limits": "default",
        "module_return": "none",
        "required": True,
        "expected_stop": "missing-amfi",
        "location": "n/a",
    },
    {
        "row_id": "b0-sha384",
        "bundle_role": "B0",
        "stage": "sha384",
        "observer": "trace",
        "limits": "default",
        "module_return": "none",
        "required": True,
        "expected_stop": "missing-model",
        "location": "n/a",
    },
    {
        "row_id": "b0-model",
        "bundle_role": "B0",
        "stage": "model",
        "observer": "trace",
        "limits": "default",
        "module_return": "must-not-return",
        "required": True,
        "expected_stop": "exception",
        "location": "required",
    },
    {
        "row_id": "b0-model-short",
        "bundle_role": "B0",
        "stage": "model",
        "observer": "trace",
        "limits": "short",
        "module_return": "none",
        "required": True,
        "expected_stop": "timeout",
        "location": "n/a",
    },
    {
        "row_id": "rsv-model",
        "bundle_role": "reserve",
        "stage": "model",
        "observer": "trace",
        "limits": "default",
        "module_return": "must-return",
        "required": True,
        "expected_stop": "loadModule 返回后 exception",
        "location": "optional",
    },
)

P1_ROW_IDS = tuple(sorted(row["row_id"] for row in P1_MATRIX_ROWS))

ADMISSION_REASONS = (
    "input-missing",
    "source-unverified",
    "digest-mismatch",
    "version-unknown",
    "version-mismatch",
    "binding-invalid",
    "bundle-invalid",
    "code-changed",
    "receipt-invalid",
    "isolation-failed",
    "tool-unavailable",
    "symbol-missing",
    "symbol-ambiguous",
    "range-invalid",
    "callsite-count",
    "relocation-invalid",
    "abi-invalid",
)

PRIVATE_PROJECTION_KEYS = (
    "private",
    "process_launch_id",
    "seed_sha256",
    "trace_sha256",
    "trace_ref",
    "trace_manifest",
    "opcode",
    "esr",
    "far",
    "elr",
    "regs",
    "raw_addresses",
)


PUBLIC_SESSION_KEYS = (
    "schema_version",
    "kind",
    "session_id",
    "matrix_id",
    "matrix_sha256",
    "completed",
    "coverage",
    "coverage_missing",
    "coverage_sources",
    "tc_return",
    "exit_code",
    "rows",
)


PUBLIC_STOP_KEYS = (
    "outcome",
    "function",
    "offset_rel",
    "function_offset",
    "bound_source",
    "fault_class",
    "access",
    "category",
    "known_site",
)

PUBLIC_CALL_KEYS = (
    "seq",
    "name",
    "entered",
    "returned",
    "caller_ok",
    "raw_return",
    "decoded",
    "outcome",
    "reject_kind",
    "closure",
)

PUBLIC_BUNDLE_KEYS = ("role", "member_sha256", "collection_sha256", "manifest_sha256")

PUBLIC_CONTAINER_KEYS = (
    "length",
    "sha256",
    "module_count",
    "versions",
    "entry_counts",
    "status",
    "reason",
    "content_origin",
)

PUBLIC_REPEAT_KEYS = (
    "schema_version",
    "kind",
    "matrix_id",
    "matrix_sha256",
    "sessions",
    "superseded_sessions",
    "integrity",
    "independent",
    "fingerprints",
    "items",
    "coverage",
    "coverage_missing",
    "excluded",
    "differences",
    "verdict",
    "exit_code",
)


TOOLCHAIN_BIN = (
    "toolchain/bin",
    "llvm/bin",
    "local/llvm/bin",
    "local/CommandLineTools/usr/bin",
    "bin",
)
TOOLCHAIN_LIB = (
    "toolchain/lib",
    "llvm/lib",
    "local/llvm/lib",
    "local/CommandLineTools/usr/libdispatch/lib",
    "local/CommandLineTools/usr/lib",
    "lib",
)
LINKER_NAMES = ("ld.lld", "ld64.lld", "ld")


def tool_environment(work, base_env=None):
    """Derive PATH and LD_LIBRARY_PATH from the build tree only."""
    work = Path(work)
    bin_dirs = [work / rel for rel in TOOLCHAIN_BIN if (work / rel).is_dir()]
    lib_dirs = [work / rel for rel in TOOLCHAIN_LIB if (work / rel).is_dir()]
    env = {
        key: value
        for key, value in (base_env or {}).items()
        if key not in ("PATH", "LD_LIBRARY_PATH")
    }
    env["PATH"] = os.pathsep.join(str(path) for path in bin_dirs)
    env["LD_LIBRARY_PATH"] = os.pathsep.join(str(path) for path in lib_dirs)
    return env


def check_linker(work, env=None, runner=subprocess.run):
    """Actually execute the derived linker to prove the toolchain is usable."""
    environment = env if env is not None else tool_environment(work)
    linker = None
    for directory in environment.get("PATH", "").split(os.pathsep):
        if not directory:
            continue
        for name in LINKER_NAMES:
            candidate = Path(directory) / name
            if candidate.is_file() and os.access(candidate, os.X_OK):
                linker = candidate
                break
        if linker is not None:
            break
    if linker is None:
        return {
            "ok": False,
            "reason": "tool-unavailable",
            "path": None,
            "version": None,
        }
    run_env = dict(os.environ)
    run_env.update(environment)
    output = ""
    ok = False
    for probe in ("--version", "-v"):
        try:
            completed = runner(
                [str(linker), probe],
                capture_output=True,
                text=True,
                env=run_env,
                timeout=30,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return {
                "ok": False,
                "reason": "tool-unavailable",
                "path": str(linker),
                "version": None,
            }
        text = (completed.stdout or completed.stderr or "").strip()
        if completed.returncode == 0 and text:
            output = text
            ok = True
            break
        if not output and text:
            output = text
    return {
        "ok": ok,
        "reason": None if ok else "tool-unavailable",
        "path": str(linker),
        "version": output.splitlines()[0] if output else None,
    }


class UsageError(Exception):
    """Parameter error or an output that must not be overwritten (exit 2)."""


class RefusedError(Exception):
    """Admission, environment or source refusal with zero launches (exit 3)."""

    def __init__(self, reason, message, record=None):
        super().__init__(message)
        self.reason = reason
        self.record = record

    def __str__(self):
        return super().__str__()


def require(ok, why):
    if not ok:
        raise UsageError(why)


def utc_now():
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def file_sha256(path):
    return sha256_hex(Path(path).read_bytes())


# --------------------------------------------------------------- records


def atomic_write_json(path, data, *, exclusive=True):
    """Write JSON through a temporary file and atomic rename, never overwrite."""
    path = Path(path)
    if not path.parent.is_dir():
        raise UsageError("output directory missing")
    if exclusive and path.exists():
        raise UsageError("output already exists: " + path.name)
    text = json.dumps(data, ensure_ascii=False, indent=2, sort_keys=False) + "\n"
    be.load_json_strict(json.dumps(data))
    temp = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    descriptor = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        if exclusive:
            try:
                os.link(temp, path)
            except FileExistsError:
                raise UsageError("output already exists: " + path.name) from None
        else:
            os.replace(temp, path)
    finally:
        if temp.exists():
            os.unlink(temp)
    return path


def read_json(path):
    try:
        data = be.load_json_strict(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RefusedError("receipt-invalid", f"{Path(path).name}: {exc}") from None
    require(isinstance(data, dict), "json object required: " + Path(path).name)
    return data


# ---------------------------------------------------------------- matrix


def _expand_limits(row, after_entry_short_ms):
    limits = row["limits"]
    if limits == "default":
        return {"total_ms": DEFAULT_TOTAL_MS, "after_entry_ms": DEFAULT_AFTER_ENTRY_MS}
    if limits == "short":
        require(
            isinstance(after_entry_short_ms, int)
            and not isinstance(after_entry_short_ms, bool)
            and SHORT_MS_MIN <= after_entry_short_ms <= SHORT_MS_MAX,
            "short limit must be 1 to 1000 milliseconds",
        )
        return {
            "total_ms": DEFAULT_TOTAL_MS,
            "after_entry_ms": after_entry_short_ms,
        }
    raise UsageError("unknown row limits template")


def freeze_row(row, after_entry_short_ms, callsites_sha256=None):
    require(isinstance(row, dict), "row must be an object")
    template = {
        key: row[key]
        for key in (
            "row_id",
            "bundle_role",
            "stage",
            "observer",
            "module_return",
            "required",
            "expected_stop",
            "location",
        )
    }
    spec = {
        "row_id": template["row_id"],
        "bundle_role": template["bundle_role"],
        "stage": template["stage"],
        "observer": template["observer"],
        "limits": _expand_limits(row, after_entry_short_ms),
        "module_return": template["module_return"],
        "callsites_sha256": callsites_sha256,
        "required": template["required"],
        "expected_stop": template["expected_stop"],
        "location": template["location"],
    }
    spec["row_spec_sha256"] = be.row_spec_digest(spec)
    return spec


def freeze_matrix(
    after_entry_short_ms=None, rows=None, matrix_id=MATRIX_ID, callsites=None
):
    """Freeze the matrix templates (default or short limits) into a record."""
    source = list(P1_MATRIX_ROWS if rows is None else rows)
    callsites = callsites if isinstance(callsites, dict) else {}
    frozen = sorted(
        (
            freeze_row(
                row,
                after_entry_short_ms,
                callsites.get(row.get("bundle_role")),
            )
            for row in source
        ),
        key=lambda row: row["row_id"],
    )
    matrix = {
        "schema_version": SCHEMA_VERSION,
        "kind": "matrix",
        "matrix_id": matrix_id,
        "rows": frozen,
    }
    matrix["matrix_sha256"] = be.matrix_digest(matrix)
    return matrix


def validate_matrix(matrix):
    """Return integrity problems of a frozen matrix record (empty if valid)."""
    problems = []
    if not isinstance(matrix, dict):
        return ["matrix-invalid"]
    if matrix.get("kind") != "matrix":
        problems.append("matrix-kind")
    if matrix.get("schema_version") != SCHEMA_VERSION:
        problems.append("matrix-schema")
    if matrix.get("matrix_id") != MATRIX_ID:
        problems.append("matrix-id")
    rows = matrix.get("rows")
    if not isinstance(rows, list):
        return [*problems, "matrix-rows"]
    ids = [row.get("row_id") if isinstance(row, dict) else None for row in rows]
    if len(ids) != len(P1_ROW_IDS) or sorted(str(item) for item in ids) != list(
        P1_ROW_IDS
    ):
        problems.append("matrix-rows-set")
    for row in rows:
        if not isinstance(row, dict):
            problems.append("matrix-row-invalid")
            continue
        if row.get("row_spec_sha256") != be.row_spec_digest(row):
            problems.append("matrix-row-digest")
        limits = row.get("limits")
        if (
            not isinstance(limits, dict)
            or not isinstance(limits.get("total_ms"), int)
            or not isinstance(limits.get("after_entry_ms"), int)
        ):
            problems.append("matrix-row-limits")
        try:
            be.stop_matches(row.get("expected_stop"), {"outcome": "unknown"}, "none")
        except ValueError:
            if not (
                isinstance(row.get("expected_stop"), str)
                and (
                    row["expected_stop"] in be.EXPECTED_GUARDS
                    or row["expected_stop"] in be.FAULT_CLASSES
                    or row["expected_stop"]
                    in ("exception", "timeout", "loadModule 返回后 exception")
                )
            ):
                problems.append("matrix-row-expected")
    try:
        expected = be.matrix_digest(matrix)
    except ValueError:
        return [*problems, "matrix-digest"]
    if matrix.get("matrix_sha256") != expected:
        problems.append("matrix-digest")
    return problems


# -------------------------------------------------------------- receipt


ENV_RECEIPT_KEYS = (
    "layers",
    "layer_digests",
    "chain",
    "isolation",
    "inputs",
    "terms_count",
    "selftest",
    "history_samples",
    "status",
)


def receipt_problems(receipt):
    if not isinstance(receipt, dict):
        return ["receipt-missing"]
    problems = []
    for key in ENV_RECEIPT_KEYS:
        if key not in receipt:
            problems.append("receipt-keys:" + key)
    if receipt.get("status") != "ready":
        problems.append("receipt-status")
    if receipt.get("selftest") != "OK 30":
        problems.append("receipt-selftest")
    if (
        not isinstance(receipt.get("terms_count"), int)
        or isinstance(receipt.get("terms_count"), bool)
        or receipt.get("terms_count", 0) < 1
    ):
        problems.append("receipt-terms")
    layers = receipt.get("layers")
    if (
        not isinstance(layers, list)
        or not layers
        or not all(isinstance(name, str) and name for name in layers)
    ):
        problems.append("receipt-layers")
    digests = receipt.get("layer_digests")
    if (
        not isinstance(digests, dict)
        or not digests
        or any(
            not isinstance(value, str) or len(value) != 64 for value in digests.values()
        )
    ):
        problems.append("receipt-layer-digests")
    chain = receipt.get("chain")
    if (
        not isinstance(chain, list)
        or len(chain) < 2
        or not all(isinstance(name, str) and name for name in chain)
    ):
        problems.append("receipt-chain")
    isolation = receipt.get("isolation")
    if (
        not isinstance(isolation, dict)
        or not isolation
        or any(value is not True for value in isolation.values())
    ):
        problems.append("isolation-failed")
    if not isinstance(receipt.get("inputs"), list):
        problems.append("receipt-inputs")
    if not isinstance(receipt.get("history_samples"), list):
        problems.append("receipt-history")
    if not isinstance(receipt.get("checked_at"), str):
        problems.append("receipt-checked-at")
    return problems


# -------------------------------------------------------------- admission


def admission_item(
    input_name,
    required,
    expected,
    actual,
    anchor,
    identity_status,
    content_origin,
    decision,
    reason,
):
    return {
        "input": input_name,
        "required": bool(required),
        "expected": expected,
        "actual": actual,
        "anchor": anchor,
        "identity_status": identity_status,
        "content_origin": content_origin,
        "decision": decision,
        "reason": reason,
    }


def resolve_anchor(anchors):
    """Return (anchor_label, value, conflict)."""
    if anchors is None:
        return None, None, False
    if isinstance(anchors, str):
        return "anchor", anchors, False
    if not isinstance(anchors, dict):
        return None, None, True
    values = [value for value in anchors.values() if value is not None]
    labels = [key for key, value in anchors.items() if value is not None]
    if not values:
        return None, None, False
    if len(set(values)) > 1:
        return None, None, True
    return labels[0], values[0], False


def judge_input(item, actual):
    """Admission decision for one input item; returns admission record dict."""
    input_name = item.get("input")
    required = bool(item.get("required", True))
    expected = item.get("expected")
    content_origin = item.get("content_origin") or "unknown"
    anchors = item.get("anchors")
    label, anchor_value, conflict = resolve_anchor(anchors)
    if expected is None:
        expected = anchor_value
    if actual is None:
        return admission_item(
            input_name,
            required,
            expected,
            None,
            label,
            "missing",
            content_origin,
            "refused" if required else "admitted",
            "input-missing" if required else None,
        )
    if required and conflict:
        return admission_item(
            input_name,
            required,
            expected,
            actual,
            None,
            "unverified",
            content_origin,
            "refused",
            "source-unverified",
        )
    if required and anchor_value is None and expected is None:
        return admission_item(
            input_name,
            required,
            expected,
            actual,
            None,
            "unverified",
            content_origin,
            "refused",
            "source-unverified",
        )
    reference = expected if expected is not None else anchor_value
    if reference != actual:
        return admission_item(
            input_name,
            required,
            expected,
            actual,
            label or "anchor",
            "mismatch",
            content_origin,
            "refused",
            "digest-mismatch",
        )
    return admission_item(
        input_name,
        required,
        expected,
        actual,
        label or "anchor",
        "verified",
        content_origin,
        "admitted",
        None,
    )


def admission_reason(items, checks):
    """First-hit admission refusal reason following the documented order."""
    reasons = set()
    for item in items:
        reason = item.get("reason")
        if item.get("decision") == "refused" and reason:
            reasons.add(reason)
    for name, value in checks.items():
        if isinstance(value, dict) and value.get("ok") is False:
            reasons.add(value.get("reason") or name)
    for reason in ADMISSION_REASONS:
        if reason in reasons:
            return reason
    return None


def _check(ok, reason):
    return {"ok": bool(ok), "reason": None if ok else reason}


def evaluate_admission(items, checks):
    reason = admission_reason(items, checks)
    return {
        "decision": "admitted" if reason is None else "refused",
        "reason": reason,
        "exit_code": EXIT_OK if reason is None else EXIT_NOT_RUN,
        "started": False,
        "launches": 0,
    }


def collect_inputs(checklist, roots):
    """Read each checklist input from its root and judge it."""
    items = []
    actuals = {}
    for entry in checklist.get("inputs") or []:
        require(isinstance(entry, dict), "checklist input must be an object")
        root_name = entry.get("root", "work")
        require(root_name in roots, "unknown input root")
        path = Path(roots[root_name]) / entry["path"]
        actual = file_sha256(path) if path.is_file() else None
        item = judge_input(entry, actual)
        items.append(item)
        actuals[item["input"]] = {"path": str(path), "sha256": actual}
    return items, actuals


def admission_checks(checklist, items, receipt):
    """Evaluate non-file admission checks in their documented order."""
    checks = {}
    versions = checklist.get("versions") or {}
    expected_versions = versions.get("expected") or {}
    actual_versions = versions.get("actual") or {}
    if expected_versions:
        unknown = [
            name
            for name, value in expected_versions.items()
            if not isinstance(actual_versions.get(name), str)
            or not actual_versions.get(name)
        ]
        mismatch = [
            name
            for name, value in expected_versions.items()
            if name not in unknown and actual_versions.get(name) != value
        ]
        checks["versions-unknown"] = _check(not unknown, "version-unknown")
        checks["versions"] = _check(not mismatch, "version-mismatch")
    commit = checklist.get("commit") or {}
    if commit:
        actual = commit.get("actual")
        expected = commit.get("expected")
        known = (
            isinstance(actual, str)
            and len(actual) == 40
            and all(ch in "0123456789abcdef" for ch in actual)
        )
        checks["commit"] = _check(
            known and (expected is None or actual == expected), "code-changed"
        )
    bundle = checklist.get("bundle") or {}
    if bundle:
        verified = bundle.get("manifest_verified") is True
        admitted_names = {
            item["input"] for item in items if item["identity_status"] == "verified"
        }
        inputs_admitted = set(bundle.get("manifest_inputs") or []) <= admitted_names
        checks["bundle"] = _check(verified, "bundle-invalid")
        checks["bundle-binding"] = _check(inputs_admitted, "binding-invalid")
    attachment = checklist.get("attachment") or {}
    if attachment:
        length_ok = attachment.get("actual_length") == attachment.get("expected_length")
        digest_ok = attachment.get("actual_sha256") == attachment.get("expected_sha256")
        loader_ok = attachment.get("loader_matches") is True
        checks["attachment"] = _check(
            length_ok and digest_ok and loader_ok, "binding-invalid"
        )
    controlled = checklist.get("controlled") or {}
    if controlled:
        checks["controlled"] = _check(
            controlled.get("changed") is not True, "code-changed"
        )
    tool_available = checklist.get("tool_available")
    if tool_available is not None:
        checks["tool"] = _check(tool_available is True, "tool-unavailable")
    if receipt is not None:
        problems = receipt_problems(receipt)
        isolation = "isolation-failed" in problems
        checks["receipt"] = _check(
            not problems,
            "isolation-failed" if isolation else "receipt-invalid",
        )
    return checks


def preflight(roots, receipt, checklist):
    """Judge every admission item; never launches a process or starts a run."""
    require(isinstance(checklist, dict), "checklist required")
    items, actuals = collect_inputs(checklist, roots)
    checks = admission_checks(checklist, items, receipt)
    verdict = evaluate_admission(items, checks)
    record = {
        "schema_version": SCHEMA_VERSION,
        "kind": "admission",
        "decision": verdict["decision"],
        "reason": verdict["reason"],
        "exit_code": verdict["exit_code"],
        "started": False,
        "launches": 0,
        "items": items,
        "checks": checks,
        "actuals": actuals,
    }
    return record


REBUILD_PIECES = {
    "fileset-0.22": ("ordered/member.macho", "lab.macho"),
    "catalogue-0.26": (
        "linked/member.macho",
        "linked/source.o",
        "linked/attempt2.o",
        "linked/attempt4.o",
    ),
}
REBUILD_REQUIRED_FIELDS = (
    "suite",
    "piece",
    "method",
    "commands",
    "tool_versions",
    "inputs",
    "output_sha256",
    "history_field",
    "expected",
    "actual",
    "matches",
    "step0_receipt_ref",
    "build_record_ref",
    "copy_alias",
    "location",
    "origin_members",
)
REBUILD_FORBIDDEN_SOURCES = ("network", "host-system", "other-repository")


def validate_rebuild_record(record):
    """Offline check of one rebuilt historical piece (Q1 option 3).

    Returns a list of problem codes; an empty list means the record proves the
    piece was rebuilt inside an independent copy under LAB/LABVM from delivered
    archive members only, with build, tool, input, output and history evidence.
    """
    problems = []
    if not isinstance(record, dict):
        return ["evidence-incomplete"]
    for field in REBUILD_REQUIRED_FIELDS:
        if field not in record or record[field] in (None, "", [], {}):
            problems.append("missing-field:" + field)
    suite_pieces = REBUILD_PIECES.get(record.get("suite"))
    if suite_pieces is None or record.get("piece") not in suite_pieces:
        problems.append("unknown-piece")
    location = record.get("location")
    if not isinstance(location, dict) or (
        location.get("tree") != "LAB"
        or location.get("vm") != "LABVM"
        or location.get("copy") != "independent"
    ):
        problems.append("location-outside-labvm")
    for group in ("inputs", "origin_members"):
        items = record.get(group)
        if not isinstance(items, list) or not items:
            problems.append("evidence-incomplete:" + group)
            continue
        for item in items:
            if not isinstance(item, dict):
                problems.append("evidence-incomplete:" + group)
                continue
            source = item.get("source")
            if source in REBUILD_FORBIDDEN_SOURCES or item.get("external") is True:
                problems.append("forbidden-source")
                continue
            member = item.get("archive_member")
            digest = item.get("sha256")
            if (
                not isinstance(member, str)
                or not member
                or not isinstance(digest, str)
                or len(digest) != 64
            ):
                problems.append("source-outside-archive")
    output = record.get("output_sha256")
    if not (
        isinstance(output, str)
        and len(output) == 64
        and all(ch in "0123456789abcdef" for ch in output)
    ):
        problems.append("evidence-incomplete:output_sha256")
    expected = record.get("expected")
    actual = record.get("actual")
    matches = record.get("matches")
    if not isinstance(matches, bool):
        problems.append("history-missing")
    elif matches is not (expected == actual):
        problems.append("history-mismatch")
    elif expected != actual:
        problems.append("not-equivalent")
    return problems


def _rebuild_refusal(suites, resolved):
    """Validate rebuild evidence for pieces declared with origin rebuild."""
    problems = []
    rebuild_items = [item for item in resolved or [] if item.get("origin") == "rebuild"]
    if not rebuild_items:
        return []
    suite = suites if isinstance(suites, dict) else {}
    records = suite.get("rebuild_records")
    if not isinstance(records, list) or not records:
        return ["evidence-incomplete"]
    for record in records:
        problems.extend(validate_rebuild_record(record))
    return problems


def admit_suite(suite, resolved_inputs, receipt):
    """Admission record for one historical suite; judges only, never launches."""
    require(isinstance(suite, dict), "suite required")
    require(
        suite.get("class") in ("launching", "offline"),
        "suite class must be launching or offline",
    )
    suite_class = suite["class"]
    items = []
    for entry in resolved_inputs or []:
        require(isinstance(entry, dict), "resolved input must be an object")
        item = dict(entry)
        if item.get("actual") is None and entry.get("path") is not None:
            path = Path(entry["path"])
            item["actual"] = file_sha256(path) if path.is_file() else None
        item.setdefault("root", None)
        items.append(judge_input(item, item.get("actual")))
    checks = {}
    problems = receipt_problems(receipt) if receipt is not None else ["receipt-missing"]
    isolation = "isolation-failed" in problems
    rebuild_problems = _rebuild_refusal(suite, resolved_inputs)
    checks["receipt"] = _check(
        not problems, "isolation-failed" if isolation else "receipt-invalid"
    )
    verified = all(
        item["identity_status"] == "verified" for item in items if item["required"]
    ) and not any(item["decision"] == "refused" for item in items if item["required"])
    input_identity = "verified" if verified and not problems else "unverified"

    def rebuild_reason():
        if any(
            problem.startswith(
                (
                    "location-",
                    "forbidden-",
                    "source-",
                    "evidence-",
                    "unknown-piece",
                    "missing-",
                )
            )
            for problem in rebuild_problems
        ):
            return "source-unverified"
        return "digest-mismatch"

    if problems:
        reason = "isolation-failed" if isolation else "receipt-invalid"
        decision, exit_code = "refused", EXIT_NOT_RUN
        planned, actual = 0, 0
    elif suite_class == "launching":
        reason = admission_reason(items, {})
        decision = "admitted" if reason is None else "refused"
        exit_code = EXIT_OK if decision == "admitted" else EXIT_NOT_RUN
        if decision == "admitted" and not verified:
            reason = "source-unverified"
            decision, exit_code = "refused", EXIT_NOT_RUN
        if decision == "admitted" and rebuild_problems:
            reason = rebuild_reason()
            decision, exit_code = "refused", EXIT_NOT_RUN
        planned = int(suite.get("planned_launches", 0)) if decision == "admitted" else 0
        actual = None if decision == "admitted" else 0
    else:
        reason = None
        decision, exit_code = "admitted", EXIT_OK
        if rebuild_problems:
            reason = rebuild_reason()
            decision, exit_code = "refused", EXIT_NOT_RUN
        else:
            item_reason = admission_reason(items, {})
            if item_reason in ("input-missing", "digest-mismatch"):
                reason = item_reason
                decision, exit_code = "refused", EXIT_NOT_RUN
        planned, actual = 0, 0
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "suite_launch",
        "suite": suite.get("suite"),
        "class": suite_class,
        "admission": items,
        "decision": decision,
        "reason": reason,
        "planned_launches": planned,
        "actual_launches": actual,
        "started_at": None,
        "finished_at": None,
        "exit_code": exit_code,
        "input_identity": input_identity,
        "rebuild": bool(
            [item for item in resolved_inputs or [] if item.get("origin") == "rebuild"]
        ),
        "rebuild_problems": rebuild_problems,
    }


def suite_exit_code(record, actual_launches=None, suite_exit=None):
    """Resolve the recorded exit code after a suite has run or been refused."""
    if record["decision"] == "refused":
        return EXIT_NOT_RUN
    if record["class"] == "offline":
        return 0 if suite_exit in (None, 0) else int(suite_exit)
    if actual_launches is not None:
        record["actual_launches"] = actual_launches
    if suite_exit not in (None, 0):
        record["exit_code"] = int(suite_exit)
        return int(suite_exit)
    if record.get("actual_launches") != record.get("planned_launches"):
        record["exit_code"] = EXIT_INCOMPLETE
        record["reason"] = "launch-count-mismatch"
        return EXIT_INCOMPLETE
    record["exit_code"] = EXIT_OK
    return EXIT_OK


# ------------------------------------------------------------- build ctx


def resolve_build(build):
    """Resolve fault rules, load sites and the cache container before launch."""
    require(isinstance(build, dict), "build inputs required")
    try:
        rules = be.resolve_fault_rules(
            build["member"], build.get("symbols") or {}, build["probe"]
        )
        sites = be.static_load_sites(
            build["member"], build["collection"], build["ranges"]
        )
    except ValueError as exc:
        reason = str(exc).split(":", 1)[0]
        if reason not in ADMISSION_REASONS:
            reason = "abi-invalid"
        raise RefusedError(reason, str(exc)) from None
    container = build.get("cache_container")
    if isinstance(container, (bytes, bytearray)):
        container = be.parse_cache_container(
            container, build.get("content_origin", "unknown")
        )
    if not isinstance(container, dict):
        container = be.parse_cache_container(
            b"", build.get("content_origin", "unknown")
        )
    return {
        "rules": rules,
        "abi": rules["abi"],
        "sites": sites,
        "container": container,
        "observed_points": build.get("observed_points"),
    }


def _required_observation_points(sites):
    points = set()
    if isinstance(sites.get("module_entry"), int):
        points.add(sites["module_entry"])
    if isinstance(sites.get("outer_entry"), int):
        points.add(sites["outer_entry"])
    for item in sites.get("callsites") or []:
        if isinstance(item.get("return_rel"), int):
            points.add(item["return_rel"])
    for item in sites.get("outer_returns") or []:
        if isinstance(item, int):
            points.add(item)
    return points


def _resolve_session_builds(build, bundles):
    """Resolve per-role builds for one session (single build reused for all)."""
    if isinstance(build, dict) and isinstance(build.get("resolved_roles"), dict):
        return build["resolved_roles"]
    if isinstance(build, dict) and isinstance(build.get("roles"), dict):
        return {role: resolve_build(raw) for role, raw in build["roles"].items()}
    single = resolve_build(build)
    return {role: single for role in bundles}


# --------------------------------------------------------------- session


def _base_run_record(
    run_id, session_id, ordinal, row, matrix, bundle, build, context, started_at
):
    spec = {
        key: row[key]
        for key in (
            "row_id",
            "bundle_role",
            "stage",
            "observer",
            "limits",
            "module_return",
            "callsites_sha256",
            "required",
            "expected_stop",
            "location",
        )
    }
    actual_spec = dict(spec)
    actual_spec["bundle_role"] = bundle["role"]
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "boot_run",
        "run_id": run_id,
        "session_id": session_id,
        "ordinal": ordinal,
        "started_at": started_at,
        "finished_at": None,
        "state": "started",
        "project_base_sha": context["project_base_sha"],
        "experiment_commit": context["experiment_commit"],
        "bundle": {
            "role": bundle["role"],
            "member_sha256": bundle["member_sha256"],
            "collection_sha256": bundle["collection_sha256"],
            "manifest_sha256": bundle["manifest_sha256"],
        },
        "row_id": row["row_id"],
        "row_spec_sha256": row["row_spec_sha256"],
        "matrix": True,
        "matrix_sha256": matrix["matrix_sha256"],
        "callsites_sha256": row.get("callsites_sha256"),
        "stage": row["stage"],
        "observer": row["observer"],
        "limits": row["limits"],
        "actual_spec": actual_spec,
        "input_fingerprint": None,
        "environment_digest": context.get("environment_digest"),
        "checkpoints": [],
        "calls": [],
        "load_state": "not-entered",
        "outer_status": "not-entered",
        "cache_container": build["cache_container"],
        "phase": "before-entry",
        "stop": None,
        "location_status": "not-applicable",
        "evidence_status": "incomplete",
        "row_complete": False,
        "coverage": [],
        "coverage_sources": [],
        "unknown_reason": None,
        "incomplete_reason": None,
        "handled_faults": [],
        "trust_verified": False,
        "stable_sha256": None,
        "private": {},
        "incomplete_reasons": [],
        "conflict_reasons": [],
        "completed_by": None,
        "action": "continue",
    }


def _finalise_run(record, evidence, build, rules, row, abi, sites):
    status = dict(evidence.get("status") or {})
    status.setdefault("run_id", record["run_id"])
    status.setdefault("base", be.BASE)
    frames = evidence.get("frames") or []
    private = evidence.get("private") or {}
    missing = [
        key
        for key in ("process_launch_id", "seed_sha256", "trace_sha256")
        if not (isinstance(private.get(key), str) and private.get(key))
    ]
    status["private_id_missing"] = missing
    classification = be.classify_run(
        frames,
        evidence.get("fault"),
        evidence.get("panic"),
        sites,
        status,
        rules=rules,
        abi=abi,
        row=row,
    )
    record.update(
        {
            "checkpoints": classification["checkpoints"],
            "calls": classification["calls"],
            "load_state": classification["load_state"],
            "outer_status": classification["outer_status"],
            "phase": classification["phase"],
            "stop": classification["stop"],
            "location_status": classification["location_status"],
            "evidence_status": classification["evidence_status"],
            "unknown_reason": classification["unknown_reason"],
            "handled_faults": status.get("handled_faults") or [],
            "row_complete": classification["row_complete"],
            "incomplete_reason": classification["incomplete_reason"],
            "completed_by": classification["completed_by"],
            "action": classification["action"],
            "incomplete_reasons": classification["incomplete_reasons"],
            "conflict_reasons": classification["conflict_reasons"],
            "private_id_missing": classification.get("private_id_missing") or [],
            "callsites_sha256": sites.get("callsites_sha256"),
            "trust_verified": False,
            "private": {
                "process_launch_id": private.get("process_launch_id") or None,
                "seed_sha256": private.get("seed_sha256") or None,
                "trace_sha256": private.get("trace_sha256") or None,
                "trace_ref": private.get("trace_ref") or f"trace-{record['run_id']}",
            },
        }
    )
    record["state"] = (
        "interrupted"
        if "interrupted" in classification["incomplete_reasons"]
        else (
            "entered-kernel" if classification["phase"] == "after-entry" else "finished"
        )
    )
    if record["state"] == "entered-kernel":
        record["state"] = "finished"
    record["coverage"] = be.run_coverage(record)
    record["coverage_sources"] = be.coverage_sources(record)
    record["input_fingerprint"] = be.input_fingerprint(record)
    record["stable_sha256"] = be.stable_sha256(record)
    return record


def _mark_interrupted(record, reason):
    record["state"] = "interrupted"
    record["finished_at"] = utc_now()
    record["evidence_status"] = "incomplete"
    record["incomplete_reason"] = reason
    record["incomplete_reasons"] = [reason]
    record["row_complete"] = False
    record["coverage"] = []
    record["coverage_sources"] = []
    record["phase"] = "before-entry"
    record["stop"] = {
        "outcome": "unknown",
        "function": None,
        "offset_rel": None,
        "bound_source": None,
        "opcode": None,
        "esr": None,
        "fault_class": None,
        "access": None,
        "category": "unknown",
        "function_offset": None,
        "known_site": False,
        "source": "interrupted",
        "reason": reason,
    }
    record["input_fingerprint"] = be.input_fingerprint(record)
    record["stable_sha256"] = be.stable_sha256(record)
    return record


def _snapshot_inputs(checklist, roots):
    items, _ = collect_inputs(checklist, roots)
    return {item["input"]: item["actual"] for item in items}


def run_session(
    matrix,
    bundles,
    roots,
    session_dir,
    receipt,
    checklist,
    build,
    launcher,
    *,
    project_base_sha,
    experiment_commit,
    environment_digest=None,
    session_id=None,
    matrix_path=None,
):
    """Execute the ten matrix rows in one fresh session directory."""
    problems = validate_matrix(matrix)
    if problems:
        raise UsageError("invalid matrix: " + ", ".join(sorted(set(problems))))
    session_dir = Path(session_dir)
    if session_dir.exists():
        raise UsageError("session directory already exists")
    for role in ("controls", "B0", "reserve"):
        require(role in bundles, "missing bundle metadata: " + role)
        bundle = bundles[role]
        for key in ("member_sha256", "collection_sha256", "manifest_sha256"):
            require(
                isinstance(bundle.get(key), str) and len(bundle[key]) == 64,
                f"bundle {role} {key} invalid",
            )
    require(
        isinstance(project_base_sha, str) and len(project_base_sha) == 40,
        "project_base_sha must be a 40-char commit id",
    )
    require(
        isinstance(experiment_commit, str) and len(experiment_commit) == 40,
        "experiment_commit must be a 40-char commit id",
    )
    session_id = session_id or str(uuid.uuid4())
    admission = preflight(roots, receipt, checklist)
    if admission["decision"] != "admitted":
        session_dir.mkdir(parents=True)
        atomic_write_json(session_dir / "admission.json", admission)
        record = {
            "schema_version": SCHEMA_VERSION,
            "kind": "session",
            "session_id": session_id,
            "matrix_id": matrix["matrix_id"],
            "matrix_sha256": matrix["matrix_sha256"],
            "status": "not-run",
            "reason": admission["reason"],
            "exit_code": EXIT_NOT_RUN,
            "launches": 0,
            "rows": {},
            "coverage": [],
            "coverage_missing": list(COVERAGE_FIELDS),
            "completed": 0,
        }
        atomic_write_json(session_dir / "session.json", record)
        record["admission"] = admission
        return record

    def refuse_session(reason):
        session_dir.mkdir(parents=True)
        refusal = {
            "schema_version": SCHEMA_VERSION,
            "kind": "admission",
            "decision": "refused",
            "reason": reason,
            "exit_code": EXIT_NOT_RUN,
            "started": False,
            "launches": 0,
            "items": [],
            "checks": {"resolve": _check(False, reason)},
        }
        atomic_write_json(session_dir / "admission.json", refusal)
        record = {
            "schema_version": SCHEMA_VERSION,
            "kind": "session",
            "session_id": session_id,
            "matrix_id": matrix["matrix_id"],
            "matrix_sha256": matrix["matrix_sha256"],
            "status": "not-run",
            "reason": reason,
            "exit_code": EXIT_NOT_RUN,
            "launches": 0,
            "rows": {},
            "coverage": [],
            "coverage_missing": list(COVERAGE_FIELDS),
            "completed": 0,
        }
        atomic_write_json(session_dir / "session.json", record)
        return record

    try:
        resolved_roles = _resolve_session_builds(build, bundles)
    except RefusedError as exc:
        return refuse_session(exc.reason)
    for row in matrix["rows"]:
        role = row["bundle_role"]
        item = resolved_roles.get(role)
        if not isinstance(item, dict):
            return refuse_session("bundle-invalid")
        expected_digest = row.get("callsites_sha256")
        actual_digest = (item.get("sites") or {}).get("callsites_sha256")
        if expected_digest is not None and expected_digest != actual_digest:
            return refuse_session("callsite-set-mismatch")
        observed = item.get("observed_points")
        required = _required_observation_points(item.get("sites") or {})
        if observed is not None and not required.issubset(set(observed)):
            return refuse_session("callsite-unobserved")
    single_build = build if isinstance(build, dict) else {}
    before = _snapshot_inputs(checklist, roots)
    session_dir.mkdir(parents=True)
    runs_dir = session_dir / "runs"
    runs_dir.mkdir()
    atomic_write_json(session_dir / "admission.json", admission)
    context = {
        "project_base_sha": project_base_sha,
        "experiment_commit": experiment_commit,
        "environment_digest": environment_digest,
        "session_id": session_id,
    }
    rows = sorted(matrix["rows"], key=lambda row: row["row_id"])
    runs = []
    rows_index = {}
    stop_reason = None
    exit_code = EXIT_OK
    for ordinal, row in enumerate(rows, start=1):
        bundle = {**bundles[row["bundle_role"]], "role": row["bundle_role"]}
        resolved = resolved_roles[row["bundle_role"]]
        rules = resolved["rules"]
        abi = resolved["abi"]
        sites = resolved["sites"]
        build_ctx = {**single_build, "cache_container": resolved["container"]}
        run_id = str(uuid.uuid4())
        started_at = utc_now()
        record = _base_run_record(
            run_id,
            session_id,
            ordinal,
            row,
            matrix,
            bundle,
            build_ctx,
            context,
            started_at,
        )
        started_record = {
            "schema_version": SCHEMA_VERSION,
            "kind": "boot_run_started",
            "run_id": run_id,
            "session_id": session_id,
            "ordinal": ordinal,
            "row_id": row["row_id"],
            "started_at": started_at,
            "matrix": True,
            "matrix_sha256": matrix["matrix_sha256"],
            "row_spec_sha256": row["row_spec_sha256"],
        }
        atomic_write_json(runs_dir / f"{run_id}.started.json", started_record)
        try:
            evidence = launcher(row, bundle)
        except Exception as exc:  # noqa: BLE001 - interruption must keep evidence
            _mark_interrupted(record, "interrupted")
            record["finished_at"] = utc_now()
            record["private"] = {
                "process_launch_id": None,
                "seed_sha256": None,
                "trace_sha256": None,
                "trace_ref": f"trace-{run_id}",
            }
            record["launch_error"] = type(exc).__name__
            record["callsites_sha256"] = sites.get("callsites_sha256")
            atomic_write_json(runs_dir / f"{run_id}.json", record)
            runs.append(record)
            rows_index[row["row_id"]] = {
                "run_id": run_id,
                "row_spec_sha256": row["row_spec_sha256"],
                "actual_spec": record["actual_spec"],
            }
            exit_code = EXIT_INCOMPLETE
            stop_reason = "interrupted"
            break
        _finalise_run(record, evidence, build_ctx, rules, row, abi, sites)
        record["finished_at"] = utc_now()
        atomic_write_json(runs_dir / f"{run_id}.json", record)
        runs.append(record)
        rows_index[row["row_id"]] = {
            "run_id": run_id,
            "row_spec_sha256": row["row_spec_sha256"],
            "actual_spec": record["actual_spec"],
        }
        if record["row_complete"] is not True:
            exit_code = EXIT_INCOMPLETE
        if record["action"] == "stop" and stop_reason is None:
            stop_reason = record["incomplete_reason"] or "caller-conflict"
        if _snapshot_inputs(checklist, roots) != before:
            exit_code = EXIT_INCOMPLETE
            stop_reason = stop_reason or "input-changed"
            break
        if stop_reason is not None:
            break
    categories = set()
    sources = set()
    for run in runs:
        categories.update(run.get("coverage") or [])
        sources.update(run.get("coverage_sources") or [])
    unfinished = len(runs) < len(rows) or any(
        run["row_complete"] is not True for run in runs
    )
    if unfinished and exit_code == EXIT_OK:
        exit_code = EXIT_INCOMPLETE
    ordered = [name for name in COVERAGE_FIELDS if name in categories]
    session = {
        "schema_version": SCHEMA_VERSION,
        "kind": "session",
        "session_id": session_id,
        "matrix_id": matrix["matrix_id"],
        "matrix_sha256": matrix["matrix_sha256"],
        "started_at": runs[0]["started_at"] if runs else None,
        "finished_at": utc_now(),
        "completed": sum(1 for run in runs if run["row_complete"] is True),
        "coverage": ordered,
        "coverage_missing": be.coverage_missing(ordered),
        "coverage_sources": sorted(sources),
        "tc_return": "observed" if "tc-return" in sources else "not-observed",
        "exit_code": exit_code,
        "stop_reason": stop_reason,
        "rows": rows_index,
        "run_ids": [run["run_id"] for run in runs],
    }
    atomic_write_json(session_dir / "session.json", session)
    session["runs"] = runs
    return session


def load_session(directory):
    """Load a session directory and re-check its bindings."""
    directory = Path(directory)
    session_file = directory / "session.json"
    if not session_file.is_file():
        raise RefusedError("receipt-invalid", "session.json missing")
    session = read_json(session_file)
    require(session.get("kind") == "session", "not a session record")
    runs = []
    for row_id, entry in sorted((session.get("rows") or {}).items()):
        require(isinstance(entry, dict), "session row entry invalid")
        run_id = entry.get("run_id")
        require(isinstance(run_id, str) and run_id, "session row run id invalid")
        run_file = directory / "runs" / f"{run_id}.json"
        if not run_file.is_file():
            raise RefusedError("receipt-invalid", f"run record missing: {run_id}")
        run = read_json(run_file)
        if (
            run.get("run_id") != run_id
            or run.get("session_id") != session.get("session_id")
            or run.get("row_id") != row_id
            or run.get("matrix_sha256") != session.get("matrix_sha256")
            or run.get("row_spec_sha256") != entry.get("row_spec_sha256")
        ):
            raise RefusedError("binding-invalid", "session binding mismatch")
        if run.get("matrix") is not True:
            raise RefusedError("binding-invalid", "non-matrix run in session")
        runs.append(run)
    session = {k: v for k, v in session.items() if k != "run_ids"}
    return {
        "session_id": session["session_id"],
        "matrix_sha256": session["matrix_sha256"],
        "runs": runs,
        "record": session,
    }


def repeat_sessions(session_a, session_b, matrix, superseded=()):
    """Compare two independent sessions and attach superseded history."""
    left = load_session(session_a) if not isinstance(session_a, dict) else session_a
    right = load_session(session_b) if not isinstance(session_b, dict) else session_b
    report = be.compare(matrix, left, right)
    report["superseded_sessions"] = list(superseded)
    report["kind"] = "repeat_report"
    return report


# ------------------------------------------------------------------ aux


def aux_launch_record(
    purpose, planned, ordinal, entry, exit_code, started_at, finished_at
):
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "aux_launch",
        "purpose": purpose,
        "planned_launches": planned,
        "ordinal": ordinal,
        "started_at": started_at,
        "finished_at": finished_at,
        "entry": entry,
        "exit_code": exit_code,
        "matrix": False,
    }


def aux(
    purpose,
    entry,
    args,
    out_dir,
    roots,
    receipt,
    checklist,
    launcher,
    *,
    planned_launches=None,
):
    """Run a named auxiliary entry through the same admission gate."""
    if purpose not in AUX_PURPOSES:
        raise UsageError("unsupported aux purpose")
    if entry not in AUX_ENTRIES:
        raise UsageError("entry not allowed for aux")
    planned = AUX_PLANNED[purpose] if planned_launches is None else planned_launches
    require(isinstance(planned, int) and planned >= 0, "invalid planned launches")
    if purpose in AUX_MAX_PER_PURPOSE and planned > AUX_MAX_PER_PURPOSE[purpose]:
        raise UsageError("planned launches exceed the purpose limit")
    admission = preflight(roots, receipt, checklist)
    out_dir = Path(out_dir)
    if out_dir.exists():
        raise UsageError("aux output already exists")
    if admission["decision"] != "admitted":
        out_dir.mkdir(parents=True)
        record = {
            "schema_version": SCHEMA_VERSION,
            "kind": "aux",
            "purpose": purpose,
            "entry": entry,
            "args": list(args),
            "status": "not-run",
            "reason": admission["reason"],
            "exit_code": EXIT_NOT_RUN,
            "planned_launches": planned,
            "actual_launches": 0,
            "matrix": False,
            "launches": [],
        }
        atomic_write_json(out_dir / "admission.json", admission)
        atomic_write_json(out_dir / "aux.json", record)
        return record
    before = _snapshot_inputs(checklist, roots)
    out_dir.mkdir(parents=True)
    runs_dir = out_dir / "runs"
    runs_dir.mkdir()
    starts = []
    exit_code = EXIT_OK
    reason = None
    for ordinal in range(1, planned + 1):
        run_id = str(uuid.uuid4())
        started_at = utc_now()
        started = {
            "schema_version": SCHEMA_VERSION,
            "kind": "aux_launch_started",
            "run_id": run_id,
            "purpose": purpose,
            "ordinal": ordinal,
            "entry": entry,
            "started_at": started_at,
            "matrix": False,
        }
        atomic_write_json(runs_dir / f"{run_id}.started.json", started)
        try:
            result = launcher(
                {
                    "purpose": purpose,
                    "ordinal": ordinal,
                    "entry": entry,
                    "args": list(args),
                    "out_dir": out_dir,
                    "run_id": run_id,
                }
            )
        except Exception as exc:  # noqa: BLE001 - keep started evidence
            exit_code = EXIT_INCOMPLETE
            reason = "launch-error"
            record = aux_launch_record(
                purpose, planned, ordinal, entry, None, started_at, None
            )
            record["run_id"] = run_id
            record["error"] = type(exc).__name__
            atomic_write_json(runs_dir / f"{run_id}.json", record)
            starts.append(record)
            break
        finished_at = utc_now()
        step_exit = int((result or {}).get("exit_code", 0))
        record = aux_launch_record(
            purpose, planned, ordinal, entry, step_exit, started_at, finished_at
        )
        record["run_id"] = run_id
        atomic_write_json(runs_dir / f"{run_id}.json", record)
        starts.append(record)
        if _snapshot_inputs(checklist, roots) != before:
            exit_code = EXIT_INCOMPLETE
            reason = "input-changed"
            break
        if purpose == "legacy-smoke" and step_exit != 0:
            exit_code = EXIT_INCOMPLETE
            reason = "smoke-mismatch"
            break
        if purpose in ("calibration", "diagnostic") and step_exit not in (0, 4):
            exit_code = EXIT_INCOMPLETE
            reason = "unexpected-exit"
            break
    record = {
        "schema_version": SCHEMA_VERSION,
        "kind": "aux",
        "purpose": purpose,
        "entry": entry,
        "args": list(args),
        "status": "ok" if exit_code == EXIT_OK else "incomplete",
        "reason": reason,
        "exit_code": exit_code,
        "planned_launches": planned,
        "actual_launches": len(starts),
        "started_at": starts[0]["started_at"] if starts else None,
        "finished_at": utc_now(),
        "matrix": False,
        "launches": starts,
    }
    atomic_write_json(out_dir / "aux.json", record)
    return record


# -------------------------------------------------------------- publish


def _public_stop(stop):
    out = {}
    for key in PUBLIC_STOP_KEYS:
        out[key] = stop.get(key)
    return out


def _public_call(call):
    out = {}
    for key in PUBLIC_CALL_KEYS:
        if key == "decoded":
            decoded = call.get("decoded")
            if isinstance(decoded, dict):
                out["decoded"] = {
                    "component": decoded.get("component"),
                    "error": decoded.get("error"),
                    "uniqueError": decoded.get("uniqueError"),
                    "name": decoded.get("name"),
                }
            else:
                out["decoded"] = None
        else:
            out[key] = call.get(key)
    return out


def public_run(run):
    """Allowlisted projection of one run record for reports."""
    row = {
        "run_id": run["run_id"],
        "row_id": run["row_id"],
        "ordinal": run.get("ordinal"),
        "row_spec_sha256": run["row_spec_sha256"],
        "actual_spec": run.get("actual_spec"),
        "bundle": {key: run["bundle"].get(key) for key in PUBLIC_BUNDLE_KEYS},
        "stage": run.get("stage"),
        "observer": run.get("observer"),
        "limits": run.get("limits"),
        "phase": run.get("phase"),
        "load_state": run.get("load_state"),
        "outer_status": run.get("outer_status"),
        "stop": _public_stop(run.get("stop") or {}),
        "calls": [_public_call(call) for call in run.get("calls") or []],
        "checkpoints": [
            {
                "seq": item.get("seq"),
                "name": item.get("name"),
                "offset_rel": item.get("offset_rel"),
            }
            for item in run.get("checkpoints") or []
        ],
        "cache_container": {
            key: (run.get("cache_container") or {}).get(key)
            for key in PUBLIC_CONTAINER_KEYS
        },
        "location_status": run.get("location_status"),
        "evidence_status": run.get("evidence_status"),
        "row_complete": run.get("row_complete"),
        "incomplete_reason": run.get("incomplete_reason"),
        "unknown_reason": run.get("unknown_reason"),
        "handled_faults": [
            {
                "fault_class": item.get("fault_class"),
                "access": item.get("access"),
                "function": item.get("function"),
            }
            for item in run.get("handled_faults") or []
            if isinstance(item, dict)
        ],
        "coverage": run.get("coverage") or [],
        "coverage_sources": run.get("coverage_sources") or [],
        "trust_verified": False,
        "stable_sha256": run.get("stable_sha256"),
        "input_fingerprint": run.get("input_fingerprint"),
    }
    for key in PRIVATE_PROJECTION_KEYS:
        if key in row:
            raise RefusedError("binding-invalid", f"private key in projection: {key}")
    return row


PUBLIC_REPEAT_SCHEMA = {
    "schema_version": None,
    "kind": None,
    "matrix_id": None,
    "matrix_sha256": None,
    "sessions": None,
    "superseded_sessions": None,
    "integrity": None,
    "independent": bool,
    "fingerprints": None,
    "items": None,
    "coverage": None,
    "coverage_missing": None,
    "excluded": None,
    "differences": None,
    "verdict": None,
    "exit_code": int,
}


def public_session(session_record, runs):
    rows = {}
    by_id = {run["run_id"]: run for run in runs}
    for row_id, entry in sorted((session_record.get("rows") or {}).items()):
        run = by_id.get(entry.get("run_id"))
        if run is None:
            raise RefusedError("binding-invalid", "session row without run")
        rows[row_id] = public_run(run)
    out = {}
    for key in PUBLIC_SESSION_KEYS:
        if key == "rows":
            out["rows"] = rows
        else:
            if key not in session_record:
                raise RefusedError("binding-invalid", "session field missing: " + key)
            out[key] = session_record[key]
    return out


def _validate_public_leaf(value, label):
    if isinstance(value, dict):
        for key, item in value.items():
            if key in PRIVATE_PROJECTION_KEYS:
                raise RefusedError("binding-invalid", f"private key at {label}.{key}")
            _validate_public_leaf(item, label + "." + key)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _validate_public_leaf(item, f"{label}[{index}]")
    elif isinstance(value, float):
        raise RefusedError("binding-invalid", f"float at {label}")
    elif isinstance(value, (str, int, bool)) or value is None:
        return
    else:
        raise RefusedError("binding-invalid", f"bad type at {label}")


def publish(session_a, session_b, repeat_path, out_dir, *, superseded=()):
    """Export the allowlisted public projection into a new directory."""
    left = load_session(session_a)
    right = load_session(session_b)
    repeat_record = (
        read_json(repeat_path) if not isinstance(repeat_path, dict) else repeat_path
    )
    require(repeat_record.get("kind") == "repeat_report", "repeat record required")
    left_record = left["record"]
    right_record = right["record"]
    if repeat_record.get("sessions") != [
        left_record["session_id"],
        right_record["session_id"],
    ]:
        raise RefusedError("binding-invalid", "repeat sessions do not match")
    if (
        repeat_record.get("matrix_sha256") != left_record["matrix_sha256"]
        or repeat_record.get("matrix_sha256") != right_record["matrix_sha256"]
    ):
        raise RefusedError("binding-invalid", "repeat matrix digest mismatch")
    known_ids = {entry["run_id"] for entry in left_record["rows"].values()} | {
        entry["run_id"] for entry in right_record["rows"].values()
    }
    for item in repeat_record.get("items") or []:
        for side in ("a", "b"):
            side_item = item.get(side)
            if isinstance(side_item, dict) and side_item.get("run_id") not in known_ids:
                raise RefusedError("binding-invalid", "repeat item run id unknown")
    out_dir = Path(out_dir)
    if out_dir.exists():
        raise UsageError("publish output already exists")
    projected_sessions = [
        public_session(left_record, left["runs"]),
        public_session(right_record, right["runs"]),
    ]
    public_repeat = {}
    for key in PUBLIC_REPEAT_KEYS:
        if key not in repeat_record:
            raise RefusedError("binding-invalid", "repeat field missing: " + key)
        public_repeat[key] = repeat_record[key]
    public_repeat["superseded_sessions"] = list(
        repeat_record.get("superseded_sessions") or superseded
    )
    status = {
        "schema_version": SCHEMA_VERSION,
        "kind": "status",
        "matrix_id": left_record.get("matrix_id"),
        "matrix_sha256": left_record.get("matrix_sha256"),
        "sessions": list(public_repeat["sessions"]),
        "superseded_sessions": list(public_repeat["superseded_sessions"]),
        "verdict": public_repeat["verdict"],
        "coverage": public_repeat["coverage"],
        "coverage_missing": public_repeat["coverage_missing"],
        "exit_code": public_repeat["exit_code"],
        "limitations": [
            "two sessions do not make a stability claim",
            "no content trust is verified; trust_verified stays false",
        ],
    }
    for payload in (status, *projected_sessions, public_repeat):
        _validate_public_leaf(payload, "public")
    out_dir.mkdir(parents=True)
    atomic_write_json(out_dir / "status.json", status)
    atomic_write_json(out_dir / "session-1.json", projected_sessions[0])
    atomic_write_json(out_dir / "session-2.json", projected_sessions[1])
    atomic_write_json(out_dir / "repeat.json", public_repeat)
    return {
        "out_dir": str(out_dir),
        "status": status,
        "files": ["status.json", "session-1.json", "session-2.json", "repeat.json"],
    }


# ------------------------------------------------------------ private host

REPO_ROOT = Path(__file__).resolve().parent
PROBE_SOURCE = "tools/xnu/trustcache_return_abi.c"
DEFAULT_RECEIPT = "results/p1/env/receipt.json"
DEFAULT_CONTROLS = "results/p1/controls"
FAULT_ANCHORS = (
    {
        "name": "null-iokit-node",
        "site_rel": 0x12CFF20,
        "esr": "0x96000005",
        "access": "read",
        "far_rule": "null",
        "requires_events": [],
    },
    {
        "name": "static-cache-search-fault",
        "site_rel": 0x14675FC,
        "esr": "0x96000005",
        "access": "read",
        "far_rule": "effective",
        "requires_events": ["amfi.return", "_load_static_trust_cache"],
    },
)
PUBLISHED = {
    "cache_sha256": "9fcf2b2caaf39798f49929139013242b41256abc8b6960bd07ce999497833e73",
    "attachment_length": 56,
    "attachment_sha256": "fa827722272f3e031ae12046836b744973774ecb665dcaada4d8d61ff5c00cf5",
    "loader_sha256": "020a2daede77b0875a8e3ac21b36fdf6f21bb1d6a0a3d8abd3bcd9b67f49b778",
    "efi_sha256": "86493b7dc94bb917347116c600e7e94c12ee9b295aef990bed00a101237e0d69",
    "baseline_sha256": "95d2e377cf2f4cda53fe0ea0a813b1bae9da0ab0deb913bac25682ed53cbe9bf",
    "xnu": "12377.121.6",
    "qemu": "10.0.13",
    "toolchain": "LLVM 19.1.7",
    "loader": "25F71",
    "prelink": {
        "kc_image.py": "fb7a8bab0ed57a1c74ebe44476b518017d1d040031241e85abdb198c851f59dc",
        "fileset_names.py": "6c6bd6cdf8f4029c13afb8c116d8069fbd8ed8f408ef66dec0b90b51fdc3da80",
        "fileset_layout.py": "3cb3a835d28fd2a345d5f5e1e1a60feb6c8cdddf63206690eeb2999b40d41de1",
    },
    "controls_member": "64ce9ba9018d2749e98e7fae408d9e9b644e649bdb9f7d27e64e9ecca3fa7585",
    "controls_collection": "ddaa497e2a8cb933bcf490817d6c27e6d86b84d8ebbc8b9f2f4df9f25ba844f1",
}
GIT_HEAD = None


def _git_head():
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=REPO_ROOT,
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=20,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    value = out.strip()
    if len(value) == 40 and all(ch in "0123456789abcdef" for ch in value):
        return value
    return None


def _git_controlled_changed():
    try:
        out = subprocess.check_output(
            ["git", "status", "--porcelain", "--untracked-files=no"],
            cwd=REPO_ROOT,
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return True
    return bool(out.strip())


def _unescape_ir(text):
    out = bytearray()
    index = 0
    while index < len(text):
        char = text[index]
        if char == "\\" and index + 1 < len(text):
            nxt = text[index + 1]
            if nxt in '\\"':
                out.append(ord(nxt))
                index += 2
                continue
            pair = text[index + 1 : index + 3]
            if len(pair) == 2 and all(ch in "0123456789abcdefABCDEF" for ch in pair):
                out.append(int(pair, 16))
                index += 3
                continue
        out.append(ord(char))
        index += 1
    return bytes(out)


def _ir_i32(ir, name):
    match = re.search(
        r"@" + re.escape(name) + r"\s*=[^\n]*?constant \[(\d+) x i32\] \[([^\]]*)\]",
        ir,
        re.DOTALL,
    )
    require(match is not None, "abi-invalid: probe global " + name)
    values = [int(item) for item in re.findall(r"i32 (-?\d+)", match.group(2))]
    require(len(values) == int(match.group(1)), "abi-invalid: probe length " + name)
    return values


def _ir_bytes(ir, name):
    match = re.search(
        r"@" + re.escape(name) + r'\s*=[^\n]*?constant \[(\d+) x i8\] c"(.*?)"',
        ir,
        re.DOTALL,
    )
    require(match is not None, "abi-invalid: probe literal " + name)
    data = _unescape_ir(match.group(2))
    require(len(data) == int(match.group(1)), "abi-invalid: literal length " + name)
    return data


def compile_return_probe(work, instruction_at):
    """Compile the fixed probe with the kern_trustcache flags and parse constants."""
    from tools.xnu import verify_provider

    work = Path(work).resolve()
    record_path = (
        work
        / "ios-obj-kernel/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/kern_trustcache.o.json"
    )
    if not record_path.is_file():
        raise RefusedError("input-missing", "kern_trustcache compile record missing")
    try:
        text = record_path.read_text(encoding="utf-8").strip()
        text = text.removesuffix(",")
        record = be.load_json_strict(text)
    except (OSError, ValueError):
        raise RefusedError("receipt-invalid", "compile record invalid") from None
    if not isinstance(record, dict):
        raise RefusedError("receipt-invalid", "compile record invalid")
    args = list(record.get("arguments") or [])
    directory = record.get("directory")
    source = record.get("file")
    if (
        not args
        or not isinstance(directory, str)
        or not Path(directory).is_dir()
        or not isinstance(source, str)
    ):
        raise RefusedError("abi-invalid", "compile record incomplete")
    probe_source = REPO_ROOT / PROBE_SOURCE
    if not probe_source.is_file():
        raise RefusedError("input-missing", "probe source missing")
    header_digests = {}
    with tempfile.TemporaryDirectory(prefix="t970-probe-") as td:
        out_ir = Path(td) / "probe.ll"
        deps = Path(td) / "probe.d"
        command = [args[0]]
        index = 1
        replaced = False
        dropped_output = False
        while index < len(args):
            token = args[index]
            if token == source:
                command.append(str(probe_source))
                replaced = True
            elif token == "-o":
                if index + 1 >= len(args):
                    raise RefusedError("abi-invalid", "compile record output missing")
                dropped_output = True
                index += 1
            elif token == "-c":
                command.extend(["-S", "-emit-llvm"])
            else:
                command.append(token)
            index += 1
        if not replaced or not dropped_output:
            raise RefusedError("abi-invalid", "compile record layout")
        command.extend(["-o", str(out_ir), "-MD", "-MF", str(deps), "-MT", "probe"])
        env = verify_provider.environment(work)
        try:
            completed = subprocess.run(
                command,
                cwd=directory,
                env=env,
                capture_output=True,
                text=True,
                timeout=300,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            raise RefusedError("abi-invalid", "probe compiler unavailable") from None
        if completed.returncode != 0 or not out_ir.is_file():
            raise RefusedError("abi-invalid", "probe compile failed")
        ir = out_ir.read_text()
        if deps.is_file():
            text = deps.read_text().replace("\\\n", " ")
            _, _, tail = text.partition(":")
            for token in tail.split():
                path = Path(token)
                if not path.is_file() or path.resolve() == probe_source.resolve():
                    continue
                try:
                    name = str(path.resolve().relative_to(work))
                except ValueError:
                    name = path.name
                header_digests[name] = file_sha256(path)
    layout_values = _ir_i32(ir, "t970_return_probe")
    require(len(layout_values) == 14, "abi-invalid: probe layout length")
    (
        return_header,
        types_header,
        api_header,
        _uchar,
        _u32,
        tcreturn_size,
        tcreturn_align,
        component_off,
        error_off,
        unique_off,
        codes_size,
        _names_size,
        sizes_size,
        versions_size,
    ) = layout_values
    require(
        return_header == 1 and types_header == 1 and api_header == 1,
        "abi-invalid: trust cache headers missing",
    )
    require(
        tcreturn_size == 4
        and tcreturn_align in (1, 2, 4)
        and (component_off, error_off, unique_off) == (0, 1, 2),
        "abi-invalid: TCReturn_t layout",
    )
    codes = list(_ir_bytes(ir, "t970_return_error_codes"))
    raw_names = _ir_bytes(ir, "t970_return_error_names").split(b"\0")
    if raw_names and raw_names[-1] == b"":
        raw_names.pop()
    names = [part.decode("ascii") for part in raw_names]
    require(len(codes) == codes_size == len(names), "abi-invalid: error table length")
    require(
        codes
        == [
            0x00,
            0x01,
            0x20,
            0x21,
            0x22,
            0x23,
            0x24,
            0x25,
            0x26,
            0x27,
            0x28,
            0xA0,
            0xA1,
            0xA2,
            0xA3,
            0xA4,
            0xA5,
            0xA6,
            0xA7,
            0xA8,
            0xA9,
            0xAA,
            0xAF,
        ],
        "abi-invalid: unexpected error codes",
    )
    sizes = _ir_i32(ir, "t970_cache_entry_sizes")
    versions = list(_ir_bytes(ir, "t970_cache_versions"))
    require(
        sizes == [20, 22, 24] and versions == [0, 1, 2],
        "abi-invalid: cache type table",
    )
    require(
        len(sizes) * 4 == sizes_size and len(versions) == versions_size,
        "abi-invalid: cache table size",
    )
    probe = {
        "schema": "trustcache-return-abi-1",
        "layout": {
            "component": {"shift": component_off * 8, "bits": 8},
            "error": {"shift": error_off * 8, "bits": 8},
            "uniqueError": {"shift": unique_off * 8, "bits": 16},
        },
        "error_table": {
            f"{code:02x}": name for code, name in zip(codes, names, strict=True)
        },
        "cache_types": [str(value) for value in versions],
        "cache_entry_sizes": sizes,
        "fault_sites": [],
        "headers": dict(sorted(header_digests.items())),
        "probe_source": PROBE_SOURCE,
        "probe_source_sha256": file_sha256(probe_source),
        "compile_record_sha256": file_sha256(record_path),
        "tcreturn_layout": {
            "sizeof": tcreturn_size,
            "alignof": tcreturn_align,
            "component_offset": component_off,
            "error_offset": error_off,
            "unique_error_offset": unique_off,
        },
    }
    for anchor in FAULT_ANCHORS:
        word = instruction_at(anchor["site_rel"])
        probe["fault_sites"].append(
            {
                "name": anchor["name"],
                "symbol": None,
                "site_rel": anchor["site_rel"],
                "instruction": f"{word:08x}",
                "esr": anchor["esr"],
                "access": anchor["access"],
                "far_rule": anchor["far_rule"],
                "requires_events": list(anchor["requires_events"]),
            }
        )
    return probe


def _load_fixed_cache(prelink, cache):
    import extension_audit
    from tools.xnu import macos265
    from tools.xnu.fetch_kc import pinned

    reader = extension_audit.readers(Path(prelink))
    original = pinned(Path(cache), macos265.CACHES["vma2"][-1])
    cache_img = reader.Image(original)
    _, _bundles, images, _apple = extension_audit.components(reader, cache_img)
    return {
        "reader": reader,
        "base": cache_img.base,
        "original": original,
        "images": images,
    }


def _symbol_index(image, base):
    by_rel = {}
    for address, names in image.symbols().items():
        rel = address - base
        by_rel.setdefault(rel, set()).update(names)
    return by_rel


def extension_anchor_ranges(view):
    """Resolve both fault anchors from the fixed cache mapped into the collection."""
    base = view["base"]
    result = {}
    for anchor in FAULT_ANCHORS:
        target = base + anchor["site_rel"]
        found = None
        for name, image in view["images"].items():
            try:
                section = image.section(target)
            except (KeyError, ValueError):
                section = None
            if section:
                found = (name, image, section)
                break
        if found is None:
            raise ValueError("symbol-missing: anchor outside components")
        name, image, section = found
        index = _symbol_index(image, base)
        starts = sorted(index)
        lower = [entry for entry in starts if entry <= anchor["site_rel"]]
        if not lower:
            raise ValueError("symbol-missing: no function start before anchor")
        start = max(lower)
        names = sorted(index[start])
        if len(names) > 1:
            raise ValueError("symbol-ambiguous: shared address for anchor")
        function = names[0]
        section_rel = section["va"] - base
        section_end = section_rel + section["size"]
        later = [
            entry
            for entry in starts
            if section_rel <= entry < section_end and entry > start
        ]
        function_starts = sorted(
            entry - base
            for entry in image.function_starts()
            if section["va"] <= entry < section["va"] + section["size"]
        )
        later_starts = [entry for entry in function_starts if entry > start]
        candidates = []
        if later:
            candidates.append((min(later), "next-symbol"))
        if later_starts:
            candidates.append((min(later_starts), "function-starts"))
        candidates.append((section_end, "section-end"))
        best = min(entry[0] for entry in candidates)
        order = {"next-symbol": 0, "function-starts": 1, "section-end": 2}
        bound = min(
            (entry for entry in candidates if entry[0] == best),
            key=lambda entry: order[entry[1]],
        )[1]
        if best <= start or not (start <= anchor["site_rel"] < best):
            raise ValueError("range-invalid: anchor range empty")
        result[anchor["name"]] = {
            "function": function,
            "start_rel": start,
            "end_rel": best,
            "bound_source": bound,
            "offset_rel": anchor["site_rel"] - start,
            "site_rel": anchor["site_rel"],
            "component": name,
            "section": section["name"],
        }
    return result


def static_load_ranges(member_bytes, collection_bytes, view, amfi_interface_rel):
    """Resolve the outer range and the AMFI loadModule relocation."""
    outer = be.function_range(member_bytes, "_load_static_trust_cache")
    target_symbol = "_trustCacheLoadModule"
    target_rel = None
    for image in view["images"].values():
        for address, names in image.symbols().items():
            if target_symbol in names:
                target_rel = address - view["base"]
                break
        if target_rel is not None:
            break
    if target_rel is None:
        raise ValueError("symbol-missing: module entry symbol")
    reader = view["reader"]
    image = reader.Image(bytes(collection_bytes))
    fixups = image.fixups()
    sites = [
        site - be.BASE
        for site, entry in fixups.items()
        if entry and entry[0] == be.BASE + target_rel
    ]
    if len(sites) != 1:
        raise ValueError("relocation-invalid: module entry relocation")
    site_rel = sites[0]
    interface_sites = sorted(
        site - be.BASE
        for site, entry in fixups.items()
        if entry and entry[0] == be.BASE + amfi_interface_rel
    )
    ranges = {
        "outer": outer,
        "relocations": [
            {"symbol": target_symbol, "site_rel": site_rel, "target_rel": target_rel}
        ],
        "module_symbol": target_symbol,
        "interface_rel": amfi_interface_rel,
        "interface_sites": interface_sites,
        "imports": {
            target_symbol: {
                "offset_rel": target_rel,
                "aliases": [target_symbol],
            }
        },
    }
    return {
        "outer": outer,
        "ranges": ranges,
        "module_site_rel": site_rel,
        "module_entry_rel": target_rel,
        "interface_field_rel": amfi_interface_rel,
    }


def _actual_versions(work):
    work = Path(work)
    versions = {}
    image = (
        work
        / "ios-obj-kernel/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837.unstripped"
    )
    versions["xnu"] = (
        PUBLISHED["xnu"]
        if image.is_file() and file_sha256(image) == PUBLISHED["baseline_sha256"]
        else "unknown"
    )
    qemu = "unknown"
    try:
        out = subprocess.check_output(
            ["qemu-system-aarch64", "--version"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        out = ""
    match = re.search(r"version (\d+\.\d+\.\d+)", out)
    if match:
        qemu = match.group(1)
    versions["qemu"] = qemu
    toolchain = "unknown"
    for compiler in ("/usr/lib/llvm-19/bin/clang-19", "clang-19"):
        try:
            out = subprocess.check_output(
                [compiler, "--version"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=30,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        match = re.search(r"version (\d+\.\d+\.\d+)", out)
        if match:
            toolchain = "LLVM " + match.group(1)
            break
    versions["toolchain"] = toolchain
    loader = work / "running/esp/EFI/UniXNU/Payloads/DarwinBoot.efi"
    versions["loader"] = (
        PUBLISHED["loader"]
        if loader.is_file() and file_sha256(loader) == PUBLISHED["loader_sha256"]
        else "unknown"
    )
    return versions


def build_checklist(work, prelink, cache):
    """Build the private admission checklist from fixed published anchors."""
    work = Path(work)
    prelink = Path(prelink)
    cache = Path(cache)
    items = []

    def add(name, root_name, path, expected, anchor):
        items.append(
            {
                "input": name,
                "root": root_name,
                "path": path,
                "required": True,
                "expected": expected,
                "anchors": {anchor: expected},
                "content_origin": "real",
            }
        )

    add(
        "kernel-image",
        "work",
        "ios-obj-kernel/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837.unstripped",
        PUBLISHED["baseline_sha256"],
        "published-baseline",
    )
    for pin_name, digest in PUBLISHED["prelink"].items():
        add(
            "prelink-" + Path(pin_name).stem,
            "prelink",
            pin_name,
            digest,
            "published-reader",
        )
    if cache.is_file():
        add("cache", "cache", cache.name, PUBLISHED["cache_sha256"], "published-cache")
    else:
        add(
            "cache",
            "cache",
            "vma2/kernelcache.decompressed",
            PUBLISHED["cache_sha256"],
            "published-cache",
        )
    efi_file = work.parent / "firmware/QEMU_EFI.fd"
    if efi_file.is_file():
        add(
            "efi",
            "work",
            "../firmware/QEMU_EFI.fd",
            PUBLISHED["efi_sha256"],
            "published-efi",
        )
    manifest_path = work / "running/manifest.json"
    attachment = {
        "expected_length": PUBLISHED["attachment_length"],
        "actual_length": None,
        "expected_sha256": PUBLISHED["attachment_sha256"],
        "actual_sha256": None,
        "loader_matches": False,
    }
    if manifest_path.is_file():
        manifest = read_json(manifest_path)
        loader = "EFI/UniXNU/Payloads/DarwinBoot.efi"
        trustcache = "EFI/UniXNU/Payloads/kernel.macho.trustcache"
        loader_path = work / "running/esp" / loader
        trust_path = work / "running/esp" / trustcache
        if loader_path.is_file() and trust_path.is_file():
            loader_digest = file_sha256(loader_path)
            trust_digest = file_sha256(trust_path)
            attachment["actual_length"] = trust_path.stat().st_size
            attachment["actual_sha256"] = trust_digest
            attachment["loader_matches"] = loader_digest == manifest.get(
                loader
            ) == PUBLISHED["loader_sha256"] and trust_digest == manifest.get(trustcache)
    versions = _actual_versions(work)
    head = _git_head()
    checklist = {
        "inputs": items,
        "versions": {
            "expected": {
                "xnu": PUBLISHED["xnu"],
                "qemu": PUBLISHED["qemu"],
                "toolchain": PUBLISHED["toolchain"],
                "loader": PUBLISHED["loader"],
            },
            "actual": versions,
        },
        "commit": {"expected": head, "actual": head},
        "attachment": attachment,
        "controlled": {"changed": _git_controlled_changed()},
        "tool_available": None,
    }
    return checklist


def _private_roots(work, prelink, cache):
    cache = Path(cache)
    return {
        "work": Path(work),
        "prelink": Path(prelink),
        "cache": cache.parent if cache.is_file() or not cache.is_dir() else cache,
    }


def _tool_preflight(work):
    env = tool_environment(work)
    return check_linker(work, env)


def private_preflight(work, prelink, cache, checklist, receipt, json_path=None):
    """Read-only admission on the private host; never launches a process."""
    roots = _private_roots(work, prelink, cache)
    tool = _tool_preflight(work)
    checklist = {**checklist, "tool_available": bool(tool["ok"])}
    items, actuals = collect_inputs(checklist, roots)
    checks = admission_checks(checklist, items, receipt)
    checks["tool-command"] = _check(bool(tool["ok"]), "tool-unavailable")
    verdict = evaluate_admission(items, checks)
    record = {
        "schema_version": SCHEMA_VERSION,
        "kind": "admission",
        "decision": verdict["decision"],
        "reason": verdict["reason"],
        "exit_code": verdict["exit_code"],
        "started": False,
        "launches": 0,
        "items": items,
        "checks": checks,
        "actuals": actuals,
        "tool": {
            "ok": bool(tool["ok"]),
            "reason": tool["reason"],
            "version": tool["version"],
        },
    }
    if json_path is not None:
        atomic_write_json(json_path, record)
    return record


def _manifest_digest(manifest):
    return be.canonical_digest(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )


def freeze_controls(work, prelink, cache, bundle_dir):
    """Build the controls bundle once and record its probe, anchors and sites."""
    import image4_collection

    bundle = Path(bundle_dir)
    if bundle.exists():
        raise UsageError("bundle already exists: " + bundle.name)
    work = Path(work).resolve()
    prelink = Path(prelink).resolve()
    cache = Path(cache).resolve()
    started = utc_now()
    with tempfile.TemporaryDirectory(prefix="t970-controls-") as td:
        folder = Path(td) / "private"
        folder.mkdir()
        try:
            member_path, (collection, _points, _interface, meta) = (
                image4_collection.prepare(work, folder, prelink, cache, False)
            )
        except ValueError as exc:
            reason = str(exc).split(":", 1)[0]
            if reason not in ADMISSION_REASONS:
                reason = "bundle-invalid"
            raise RefusedError(reason, "controls build refused") from None
        member_bytes = Path(member_path).read_bytes()
        collection_bytes = bytes(collection)
    member_digest = sha256_hex(member_bytes)
    collection_digest = sha256_hex(collection_bytes)
    probe = compile_return_probe(
        work, lambda rel: int.from_bytes(collection_bytes[rel : rel + 4], "little")
    )
    details = {"probe": probe}
    try:
        view = _load_fixed_cache(prelink, cache)
        anchors = extension_anchor_ranges(view)
        rules = be.resolve_rules_from_anchors(probe, anchors, member_digest)
        details["anchors"] = anchors
        details["rules_ok"] = True
        rules_digest = be.canonical_digest(rules)
        details["rules_sha256"] = rules_digest
        amfi_interface_rel = meta["amfi_interface_rel"]
        ranges = static_load_ranges(
            member_bytes, collection_bytes, view, amfi_interface_rel
        )
        details["static_ranges"] = {
            key: value for key, value in ranges.items() if key != "ranges"
        }
        try:
            sites = be.static_load_sites(
                member_bytes, collection_bytes, ranges["ranges"]
            )
            details["sites"] = {"ok": True, "sites": sites}
        except ValueError as exc:
            reason = str(exc).split(":", 1)[0]
            details["sites"] = {"ok": False, "reason": reason}
    except ValueError as exc:
        reason = str(exc).split(":", 1)[0]
        if reason not in ADMISSION_REASONS:
            reason = "abi-invalid"
        details.setdefault("anchors_error", reason)
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "kind": "p1_bundle",
        "group": "controls",
        "role": "controls",
        "early_amfi": False,
        "base_sha": _git_head(),
        "built_at": started,
        "finished_at": utc_now(),
        "member_sha256": member_digest,
        "member_bytes": len(member_bytes),
        "collection_sha256": collection_digest,
        "collection_bytes": len(collection_bytes),
        "input_sha256": meta["input_sha256"],
        "amfi_interface_rel": meta["amfi_interface_rel"],
        "extensions": meta["extensions"],
        "bundles": meta["bundles"],
        "expected": {
            "member_sha256": PUBLISHED["controls_member"],
            "collection_sha256": PUBLISHED["controls_collection"],
        },
        "matches": {
            "member_sha256": member_digest == PUBLISHED["controls_member"],
            "collection_sha256": collection_digest == PUBLISHED["controls_collection"],
        },
        "inputs": {
            "kernel_image_sha256": PUBLISHED["baseline_sha256"],
            "cache_sha256": PUBLISHED["cache_sha256"],
            "prelink": PUBLISHED["prelink"],
            "probe_source_sha256": file_sha256(REPO_ROOT / PROBE_SOURCE),
        },
        "environment": _actual_versions(work),
        **details,
    }
    manifest["manifest_sha256"] = _manifest_digest(manifest)
    bundle.mkdir(parents=True)
    with (bundle / "member.macho").open("xb") as handle:
        handle.write(member_bytes)
    with (bundle / "collection.macho").open("xb") as handle:
        handle.write(collection_bytes)
    atomic_write_json(bundle / "manifest.json", manifest)
    return manifest


def load_bundle_context(bundle_dir):
    """Load one bundle's member/collection bytes and manifest."""
    bundle = Path(bundle_dir)
    manifest_path = bundle / "manifest.json"
    if not manifest_path.is_file():
        raise RefusedError("input-missing", "bundle manifest missing")
    manifest = read_json(manifest_path)
    if manifest.get("manifest_sha256") != _manifest_digest(manifest):
        raise RefusedError("bundle-invalid", "bundle manifest digest mismatch")
    member_path = bundle / "member.macho"
    collection_path = bundle / "collection.macho"
    if not member_path.is_file() or not collection_path.is_file():
        raise RefusedError("input-missing", "bundle files missing")
    member = member_path.read_bytes()
    collection = collection_path.read_bytes()
    members = (
        manifest.get("members") if isinstance(manifest.get("members"), dict) else {}
    )
    group = (
        manifest.get("collection")
        if isinstance(manifest.get("collection"), dict)
        else {}
    )
    member_expected = manifest.get("member_sha256") or members.get("member_sha256")
    collection_expected = manifest.get("collection_sha256") or group.get("sha256")
    if not (
        isinstance(member_expected, str)
        and isinstance(collection_expected, str)
        and len(member_expected) == 64
        and len(collection_expected) == 64
    ):
        raise RefusedError("bundle-invalid", "bundle digests missing")
    if (
        sha256_hex(member) != member_expected
        or sha256_hex(collection) != collection_expected
    ):
        raise RefusedError("digest-mismatch", "bundle file digest mismatch")
    return {
        "manifest": manifest,
        "member": member,
        "collection": collection,
        "role": manifest.get("role"),
        "member_sha256": member_expected,
        "collection_sha256": collection_expected,
        "manifest_sha256": manifest["manifest_sha256"],
    }


def private_bundles(controls_dir, b0_dir, reserve_dir):
    contexts = {}
    for role, directory in (
        ("controls", controls_dir),
        ("B0", b0_dir),
        ("reserve", reserve_dir),
    ):
        context = load_bundle_context(directory)
        declared = context["role"] or context["manifest"].get("group")
        accepted = {
            "controls": ("controls",),
            "B0": ("B0", "baseline"),
            "reserve": ("reserve",),
        }
        if declared not in accepted[role]:
            raise RefusedError("binding-invalid", "bundle role mismatch")
        contexts[role] = context
    return contexts


def _private_default_inputs(work, prelink, cache):
    receipt_path = Path(DEFAULT_RECEIPT)
    if not receipt_path.is_file():
        raise RefusedError("receipt-invalid", "environment receipt missing")
    receipt = read_json(receipt_path)
    checklist = build_checklist(work, prelink, cache)
    return checklist, receipt


def _refusal_reason(exc):
    reason = str(exc).split(":", 1)[0].strip()
    return reason if reason in ADMISSION_REASONS else "abi-invalid"


def _private_session_refusal(session_dir, admission, reason):
    session_dir = Path(session_dir)
    session_dir.mkdir(parents=True)
    atomic_write_json(session_dir / "admission.json", admission)
    record = {
        "schema_version": SCHEMA_VERSION,
        "kind": "session",
        "session_id": str(uuid.uuid4()),
        "matrix_id": MATRIX_ID,
        "matrix_sha256": None,
        "status": "not-run",
        "reason": reason,
        "exit_code": EXIT_NOT_RUN,
        "launches": 0,
        "rows": {},
        "coverage": [],
        "coverage_missing": list(COVERAGE_FIELDS),
        "completed": 0,
    }
    atomic_write_json(session_dir / "session.json", record)
    return record


def _private_resolve(work, prelink, cache, contexts):
    """Resolve probe, rules and load sites for every bundle role."""
    controls = contexts["controls"]
    probe = compile_return_probe(
        work,
        lambda rel: int.from_bytes(controls["collection"][rel : rel + 4], "little"),
    )
    try:
        view = _load_fixed_cache(prelink, cache)
        anchors = extension_anchor_ranges(view)
    except ValueError as exc:
        raise RefusedError(_refusal_reason(exc), str(exc)) from None
    resolved = {}
    for role, context in contexts.items():
        manifest = context["manifest"]
        interface_rel = manifest.get("amfi_interface_rel")
        if not isinstance(interface_rel, int):
            checkpoints = manifest.get("checkpoints") or {}
            interface_rel = checkpoints.get("__amfi_interface__")
        if not isinstance(interface_rel, int):
            raise RefusedError("abi-invalid", "missing interface source")
        try:
            rules = be.resolve_rules_from_anchors(
                probe, anchors, context["member_sha256"]
            )
            ranges = static_load_ranges(
                context["member"], context["collection"], view, interface_rel
            )
            sites = be.static_load_sites(
                context["member"], context["collection"], ranges["ranges"]
            )
        except ValueError as exc:
            raise RefusedError(_refusal_reason(exc), str(exc)) from None
        resolved[role] = {
            "rules": rules,
            "sites": sites,
            "probe": probe,
            "anchors": anchors,
            "ranges": ranges,
        }
    return resolved


def _private_row_launcher(contexts):
    def launch(row, bundle):
        raise RuntimeError(
            "matrix launcher unavailable: admission was the last executed stage"
        )

    return launch


def _private_decode_evidence(evidence, row, resolved, context):
    """Classify one launched row through the shared evidence model."""
    classification = be.classify_run(
        evidence.get("frames") or [],
        evidence.get("fault"),
        evidence.get("panic"),
        resolved["sites"],
        evidence.get("status") or {},
        rules=resolved["rules"],
        row=row,
    )
    return classification


# ------------------------------------------------------------------ cli


def _load_json_arg(path, what):
    if path is None:
        return None
    path = Path(path)
    if not path.is_file():
        raise RefusedError("input-missing", f"{what} missing")
    return read_json(path)


def _build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    pre = sub.add_parser("preflight")
    for name in ("work", "prelink", "cache", "json"):
        pre.add_argument("--" + name, type=Path, required=True)
    pre.add_argument("--checklist", type=Path)
    pre.add_argument("--receipt", type=Path)

    freeze = sub.add_parser("freeze")
    freeze.add_argument("--group", choices=("controls", "matrix"), required=True)
    freeze.add_argument("--after-entry-short", type=float)
    freeze.add_argument("--out", type=Path)
    freeze.add_argument("--work", type=Path)
    freeze.add_argument("--prelink", type=Path)
    freeze.add_argument("--cache", type=Path)
    freeze.add_argument("--bundle", type=Path)

    run = sub.add_parser("run")
    for name in ("matrix", "work", "prelink", "cache", "session"):
        run.add_argument("--" + name, type=Path, required=True)
    run.add_argument("--controls", type=Path, required=True)
    run.add_argument("--b0", type=Path, required=True)
    run.add_argument("--reserve", type=Path, required=True)
    run.add_argument("--checklist", type=Path)
    run.add_argument("--receipt", type=Path)
    run.add_argument("--project-base-sha")
    run.add_argument("--experiment-commit")

    aux_parser = sub.add_parser("aux")
    aux_parser.add_argument("--purpose", required=True)
    aux_parser.add_argument("--out", type=Path, required=True)
    aux_parser.add_argument("--checklist", type=Path)
    aux_parser.add_argument("--receipt", type=Path)
    aux_parser.add_argument("--planned-launches", type=int)
    aux_parser.add_argument("target", nargs=argparse.REMAINDER)

    rep = sub.add_parser("repeat")
    rep.add_argument("session_a", type=Path)
    rep.add_argument("session_b", type=Path)
    rep.add_argument("--matrix", type=Path, required=True)
    rep.add_argument("--json", type=Path, required=True)

    pub = sub.add_parser("publish")
    pub.add_argument("--session", action="append", type=Path, required=True)
    pub.add_argument("--repeat", type=Path, required=True)
    pub.add_argument("--out", type=Path, required=True)
    return parser


def main(argv=None):
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return EXIT_USAGE if exc.code else EXIT_OK
    try:
        return _dispatch(args)
    except UsageError as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_USAGE
    except RefusedError as exc:
        print(f"{exc.reason}: {exc}", file=sys.stderr)
        if exc.record is not None:
            print(json.dumps(exc.record, ensure_ascii=False))
        return EXIT_NOT_RUN
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_INTERNAL


def _dispatch(args):
    if args.command == "preflight":
        require(args.json.parent.is_dir(), "output directory missing")
        require(not args.json.exists(), "output already exists")
        if args.checklist is None:
            checklist, receipt = _private_default_inputs(
                args.work, args.prelink, args.cache
            )
            record = private_preflight(
                args.work, args.prelink, args.cache, checklist, receipt, args.json
            )
            return record["exit_code"]
        checklist = _load_json_arg(args.checklist, "checklist")
        if checklist is None:
            raise RefusedError("input-missing", "checklist required")
        receipt = (
            _load_json_arg(args.receipt, "environment receipt")
            if args.receipt
            else None
        )
        record = preflight(
            {"work": args.work, "prelink": args.prelink, "cache": args.cache},
            receipt,
            checklist,
        )
        atomic_write_json(args.json, record)
        return record["exit_code"]
    if args.command == "freeze":
        if args.group == "matrix":
            require(args.out is not None, "--out required for matrix freeze")
            require(args.out.parent.is_dir(), "output directory missing")
            ms = None
            if args.after_entry_short is not None:
                ms = round(args.after_entry_short * 1000)
            matrix = freeze_matrix(ms)
            atomic_write_json(args.out, matrix)
            return EXIT_OK
        if args.work is None or args.prelink is None or args.cache is None:
            raise UsageError("controls build requires work, prelink and cache")
        if args.bundle is None:
            raise UsageError("controls build requires a bundle directory")
        manifest = freeze_controls(args.work, args.prelink, args.cache, args.bundle)
        record = {
            "schema_version": SCHEMA_VERSION,
            "kind": "bundle_build",
            "group": "controls",
            "bundle": args.bundle.name,
            "manifest_sha256": manifest["manifest_sha256"],
            "member_sha256": manifest["member_sha256"],
            "collection_sha256": manifest["collection_sha256"],
            "matches": manifest["matches"],
            "exit_code": EXIT_OK,
        }
        print(json.dumps(record, ensure_ascii=False))
        return EXIT_OK
    if args.command == "aux":
        target = list(args.target)
        if target and target[0] == "--":
            target = target[1:]
        require(target, "aux requires an entry")
        if args.checklist is None:
            return _private_aux(args, target)
        checklist = _load_json_arg(args.checklist, "checklist")
        if checklist is None:
            raise RefusedError("input-missing", "checklist required")
        receipt = (
            _load_json_arg(args.receipt, "environment receipt")
            if args.receipt
            else None
        )
        record = aux(
            args.purpose,
            target[0],
            target[1:],
            args.out,
            {"work": Path("."), "prelink": Path("."), "cache": Path(".")},
            receipt,
            checklist,
            launcher=_missing_launcher,
            planned_launches=args.planned_launches,
        )
        return record["exit_code"]
    if args.command == "repeat":
        require(args.json.parent.is_dir(), "output directory missing")
        matrix = _load_json_arg(args.matrix, "matrix")
        report = repeat_sessions(args.session_a, args.session_b, matrix)
        atomic_write_json(args.json, report)
        return report["exit_code"]
    if args.command == "publish":
        require(len(args.session) == 2, "two sessions required")
        require(args.out.parent.is_dir(), "output directory missing")
        result = publish(args.session[0], args.session[1], args.repeat, args.out)
        return EXIT_OK if result["status"]["exit_code"] == 0 else EXIT_INCOMPLETE
    if args.command == "run":
        if args.checklist is not None:
            raise RefusedError(
                "tool-unavailable", "matrix launch requires the private experiment host"
            )
        return _private_run(args)
    raise UsageError("unknown command")


def _argument_value(target, flag):
    if flag in target:
        index = target.index(flag)
        if index + 1 < len(target):
            return target[index + 1]
    return None


def _private_run(args):
    checklist, receipt = _private_default_inputs(args.work, args.prelink, args.cache)
    admission = private_preflight(
        args.work, args.prelink, args.cache, checklist, receipt, None
    )
    if admission["decision"] != "admitted":
        _private_session_refusal(args.session, admission, admission["reason"])
        return EXIT_NOT_RUN
    try:
        contexts = private_bundles(args.controls, args.b0, args.reserve)
        resolved = _private_resolve(args.work, args.prelink, args.cache, contexts)
    except RefusedError as exc:
        refusal = {
            "schema_version": SCHEMA_VERSION,
            "kind": "admission",
            "decision": "refused",
            "reason": exc.reason,
            "exit_code": EXIT_NOT_RUN,
            "started": False,
            "launches": 0,
            "items": admission.get("items", []),
            "checks": {
                **admission.get("checks", {}),
                "resolve": _check(False, exc.reason),
            },
        }
        _private_session_refusal(args.session, refusal, exc.reason)
        return EXIT_NOT_RUN
    matrix = _load_json_arg(args.matrix, "matrix")
    bundles = {
        role: {
            "member_sha256": context["member_sha256"],
            "collection_sha256": context["collection_sha256"],
            "manifest_sha256": context["manifest_sha256"],
        }
        for role, context in contexts.items()
    }
    record = run_session(
        matrix,
        bundles,
        _private_roots(args.work, args.prelink, args.cache),
        args.session,
        receipt,
        checklist,
        None,
        _private_row_launcher(contexts),
        project_base_sha=args.project_base_sha or _git_head() or "0" * 40,
        experiment_commit=args.experiment_commit or _git_head() or "0" * 40,
    )
    del resolved
    return record["exit_code"]


def _private_aux(args, target):
    purpose = args.purpose
    if purpose not in AUX_PURPOSES:
        raise UsageError("unsupported aux purpose")
    entry = target[0]
    if entry not in AUX_ENTRIES:
        raise UsageError("entry not allowed for aux")
    planned = (
        AUX_PLANNED[purpose] if args.planned_launches is None else args.planned_launches
    )
    require(isinstance(planned, int) and planned >= 0, "invalid planned launches")
    if purpose in AUX_MAX_PER_PURPOSE and planned > AUX_MAX_PER_PURPOSE[purpose]:
        raise UsageError("planned launches exceed the purpose limit")
    out_dir = Path(args.out)
    require(out_dir.parent.is_dir(), "output directory missing")
    if out_dir.exists():
        raise UsageError("aux output already exists")
    work = _argument_value(target, "--work") or "out/xnu"
    prelink = _argument_value(target, "--prelink") or "out/extension-review/prelink"
    cache = (
        _argument_value(target, "--cache")
        or "out/pairing-0.21/verify/vma2/kernelcache.decompressed"
    )
    checklist, receipt = _private_default_inputs(work, prelink, cache)
    admission = private_preflight(work, prelink, cache, checklist, receipt, None)
    reason = None
    if admission["decision"] != "admitted":
        reason = admission["reason"]
    else:
        controls = _argument_value(target, "--controls") or DEFAULT_CONTROLS
        b0 = _argument_value(target, "--bundle") or "results/p1/B0"
        reserve = _argument_value(target, "--reserve") or "results/p1/reserve"
        try:
            contexts = private_bundles(controls, b0, reserve)
            _private_resolve(work, prelink, cache, contexts)
        except RefusedError as exc:
            reason = exc.reason
            admission = {
                **admission,
                "decision": "refused",
                "reason": exc.reason,
                "exit_code": EXIT_NOT_RUN,
                "checks": {
                    **admission.get("checks", {}),
                    "resolve": _check(False, exc.reason),
                },
            }
    if reason is not None:
        out_dir.mkdir(parents=True)
        record = {
            "schema_version": SCHEMA_VERSION,
            "kind": "aux",
            "purpose": purpose,
            "entry": entry,
            "args": list(target[1:]),
            "status": "not-run",
            "reason": reason,
            "exit_code": EXIT_NOT_RUN,
            "planned_launches": planned,
            "actual_launches": 0,
            "matrix": False,
            "launches": [],
        }
        atomic_write_json(out_dir / "admission.json", admission)
        atomic_write_json(out_dir / "aux.json", record)
        return EXIT_NOT_RUN
    raise RuntimeError(
        "aux launcher unavailable: admission was the last executed stage"
    )


def _missing_launcher(request):
    raise RuntimeError("aux launcher unavailable: " + str(request.get("purpose")))


if __name__ == "__main__":
    sys.exit(main())
