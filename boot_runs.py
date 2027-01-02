"""Run records, input admission, session execution and public projection.

This module owns the P1 matrix templates, admission (``preflight`` and
``admit_suite`` share the same decision logic), immediate on-disk recording,
the fixed ten-row session, ``aux`` launches, ``repeat`` and ``publish``.
Rejected inputs never create a run and never reach ``started``.
"""

import argparse
import contextlib
import glob
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path

import boot_evidence as be
import image4_boot
import linked_boot as boot
import trustcache_boot as tc
from native import FRAME, PA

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

AUX_PURPOSES = (
    "legacy-smoke",
    "rebuild",
    "calibration",
    "diagnostic",
    "observation-check",
)
AUX_PLANNED = {
    "legacy-smoke": 3,
    "calibration": 3,
    "diagnostic": 2,
    "rebuild": 0,
    "observation-check": 6,
}
AUX_MAX_PER_PURPOSE = {
    "legacy-smoke": 3,
    "calibration": 3,
    "diagnostic": 2,
    "observation-check": 6,
}
AUX_ENTRIES = ("image4_boot.py", "trustcache_boot.py")

OBSERVATION_ARMS = ("A", "B", "C")
OBSERVATION_CHECK_LAUNCHES = 6
OBSERVATION_CHECK_ORDER = ("A", "B", "C", "C", "B", "A")
OBSERVATION_VERDICTS = (
    "incomplete",
    "baseline-unstable",
    "probe-point-hit",
    "observer-interference",
    "cause-unconfirmed",
    "neutral",
)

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
    "callsite-unresolved",
    "callsite-unobserved",
    "callsite-set-mismatch",
    "observation-incomplete",
    "observation-unverified",
    "observation-set-mismatch",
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
    "callsite_id",
    "callsite_status",
    "activation",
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


def _reject(ok, why):
    """ValueError refusal for the pre-launch observation builders."""
    if not ok:
        raise ValueError(why)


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


def freeze_row(
    row, after_entry_short_ms, callsites_sha256=None, observation_sha256=None
):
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
        "observation_sha256": observation_sha256,
        "required": template["required"],
        "expected_stop": template["expected_stop"],
        "location": template["location"],
    }
    spec["row_spec_sha256"] = be.row_spec_digest(spec)
    return spec


def freeze_matrix(
    after_entry_short_ms=None,
    rows=None,
    matrix_id=MATRIX_ID,
    callsites=None,
    observations=None,
    observation_check=None,
):
    """Freeze the matrix templates (default or short limits) into a record."""
    source = list(P1_MATRIX_ROWS if rows is None else rows)
    callsites = callsites if isinstance(callsites, dict) else {}
    observations = observations if isinstance(observations, dict) else {}
    frozen = sorted(
        (
            freeze_row(
                row,
                after_entry_short_ms,
                callsites.get(row.get("bundle_role")),
                observations.get(row.get("bundle_role")),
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
    if observation_check is not None:
        matrix["observation_check"] = observation_check
    matrix["matrix_sha256"] = be.matrix_digest(matrix)
    return matrix


def validate_observation_binding(binding):
    """Problems of one matrix observation_check binding (empty if well formed)."""
    problems = []
    if not isinstance(binding, dict):
        return ["observation-binding"]
    digest = binding.get("check_record_sha256")
    if not (isinstance(digest, str) and len(digest) == 64):
        problems.append("observation-record")
    arms = binding.get("arm_digests")
    if not isinstance(arms, dict) or sorted(arms) != list(OBSERVATION_ARMS):
        problems.append("observation-arms")
    else:
        for arm in OBSERVATION_ARMS:
            if not (isinstance(arms.get(arm), str) and len(arms[arm]) == 64):
                problems.append("observation-arm:" + arm)
    return problems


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
        observation = row.get("observation_sha256")
        if observation is not None and not (
            isinstance(observation, str) and len(observation) == 64
        ):
            problems.append("matrix-row-observation")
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
    if "observation_check" in matrix:
        problems.extend(validate_observation_binding(matrix["observation_check"]))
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
            "observation_sha256",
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
        "observation_sha256": row.get("observation_sha256"),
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
            "handled_faults": (
                classification.get("handled_faults")
                or status.get("handled_faults")
                or []
            ),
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
        observation = row.get("observation_sha256")
        if observation is not None and observation != item.get("observation_sha256"):
            return refuse_session("observation-set-mismatch")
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
    """Run a named auxiliary entry through the same admission gate.

    Calibration, diagnostic and observation-check invoke ``launcher`` once per
    planned experiment launch.  The legacy entry purposes (``legacy-smoke`` and
    ``rebuild``) invoke the old entry once per command: their planned launches
    come from the profile stages and the actual count comes only from the
    launch callback the entry reports.  A refusal before the first launch
    records ``not-run`` with zero actual launches and exit 3.
    """
    if purpose not in AUX_PURPOSES:
        raise UsageError("unsupported aux purpose")
    if entry not in AUX_ENTRIES:
        raise UsageError("entry not allowed for aux")
    planned = AUX_PLANNED[purpose] if planned_launches is None else planned_launches
    require(isinstance(planned, int) and planned >= 0, "invalid planned launches")
    if purpose in AUX_MAX_PER_PURPOSE and planned > AUX_MAX_PER_PURPOSE[purpose]:
        raise UsageError("planned launches exceed the purpose limit")
    single = purpose in ("legacy-smoke", "rebuild")
    admission = preflight(roots, receipt, checklist)
    out_dir = Path(out_dir)
    if out_dir.exists():
        raise UsageError("aux output already exists")

    def refuse(reason, record_admission):
        out_dir.mkdir(parents=True, exist_ok=True)
        runs = out_dir / "runs"
        if runs.is_dir() and not any(runs.iterdir()):
            runs.rmdir()
        record = {
            "schema_version": SCHEMA_VERSION,
            "kind": "aux",
            "purpose": purpose,
            "entry": entry,
            "args": list(args),
            "status": "not-run",
            "reason": reason,
            "exit_code": EXIT_NOT_RUN,
            "planned_launches": planned,
            "actual_launches": 0,
            "matrix": False,
            "launches": [],
        }
        atomic_write_json(out_dir / "admission.json", record_admission)
        atomic_write_json(out_dir / "aux.json", record)
        return record

    if admission["decision"] != "admitted":
        return refuse(admission["reason"], admission)
    before = _snapshot_inputs(checklist, roots)
    out_dir.mkdir(parents=True)
    runs_dir = out_dir / "runs"
    runs_dir.mkdir()
    starts = []
    exit_code = EXIT_OK
    reason = None
    attempts = 1 if single else planned
    for ordinal in range(1, attempts + 1):
        run_id = str(uuid.uuid4())
        started_at = utc_now()
        if not single:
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
        except RefusedError as exc:
            if ordinal == 1 and not starts:
                refusal = {
                    **admission,
                    "decision": "refused",
                    "reason": exc.reason,
                    "exit_code": EXIT_NOT_RUN,
                    "started": False,
                    "launches": 0,
                    "checks": {
                        **admission.get("checks", {}),
                        "entry": _check(False, exc.reason),
                    },
                }
                return refuse(exc.reason, refusal)
            exit_code = EXIT_INCOMPLETE
            reason = "launch-error"
            record = aux_launch_record(
                purpose, planned, ordinal, entry, None, started_at, None
            )
            record["run_id"] = run_id
            record["error"] = exc.reason
            atomic_write_json(runs_dir / f"{run_id}.json", record)
            starts.append(record)
            break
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
        result = result if isinstance(result, dict) else {}
        step_exit = int(result.get("exit_code", 0))
        if single:
            reported = result.get("launches")
            if not isinstance(reported, list) or not reported:
                reported = [
                    {
                        "run_id": run_id,
                        "started_at": started_at,
                        "finished_at": utc_now(),
                    }
                ]
            for index, item in enumerate(reported, start=1):
                item = item if isinstance(item, dict) else {}
                record = aux_launch_record(
                    purpose,
                    planned,
                    index,
                    entry,
                    step_exit if index == len(reported) else None,
                    item.get("started_at"),
                    item.get("finished_at"),
                )
                record["run_id"] = item.get("run_id") or run_id
                if item.get("run_id"):
                    atomic_write_json(runs_dir / f"{item['run_id']}.json", record)
                starts.append(record)
            actual = len(reported)
        else:
            finished_at = utc_now()
            record = aux_launch_record(
                purpose, planned, ordinal, entry, step_exit, started_at, finished_at
            )
            record["run_id"] = run_id
            atomic_write_json(runs_dir / f"{run_id}.json", record)
            starts.append(record)
            actual = len(starts)
        if _snapshot_inputs(checklist, roots) != before:
            exit_code = EXIT_INCOMPLETE
            reason = "input-changed"
            break
        if purpose in ("legacy-smoke", "rebuild") and step_exit != 0:
            exit_code = EXIT_INCOMPLETE
            reason = (
                "smoke-mismatch" if purpose == "legacy-smoke" else "unexpected-exit"
            )
            break
        if single and actual != planned:
            exit_code = EXIT_INCOMPLETE
            reason = "launch-count"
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
                "vector": item.get("vector"),
                "offset_rel": item.get("offset_rel"),
                "fault_class": item.get("fault_class"),
                "access": item.get("access"),
                "function": item.get("function"),
                "function_offset": item.get("function_offset"),
                "category": item.get("category"),
                "known_site": item.get("known_site"),
            }
            for item in run.get("handled_faults") or []
            if isinstance(item, dict)
        ],
        "coverage": run.get("coverage") or [],
        "coverage_sources": run.get("coverage_sources") or [],
        "trust_verified": False,
        "observation_sha256": run.get("observation_sha256"),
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
        "owner": "extension",
        "site_rel": 0x12CFF20,
        "esr": "0x96000005",
        "access": "read",
        "far_rule": "null",
        "requires_events": [],
    },
    {
        "name": "static-cache-search-fault",
        "owner": "extension",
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
    import image4_collection
    from tools.xnu import macos265
    from tools.xnu.fetch_kc import pinned

    reader = extension_audit.readers(Path(prelink))
    original = pinned(Path(cache), macos265.CACHES["vma2"][-1])
    return image4_collection.fixed_view(reader, original)


def _interface_pointer_rel(member_bytes):
    """Relative address of the AMFI interface pointer global, when unique.

    The kernel keeps the registered interface in a read-only-late pointer that
    starts as NULL, so the loadModule field is reached through that global.
    Only a single defined symbol supplies the anchor; anything else adds none.
    """
    parsed = be._image_layout(member_bytes)
    if parsed is None:
        return None
    values = sorted(
        {
            item["value"] - be.BASE
            for item in be._defined_symbols(parsed)
            if item["name"] in ("_amfi", "amfi")
        }
    )
    if len(values) != 1 or values[0] < 0:
        return None
    return values[0]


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
        "interface_pointer_rel": _interface_pointer_rel(member_bytes),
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
        anchors = meta.get("fault_anchors")
        if not isinstance(anchors, dict) or not anchors:
            anchors = image4_collection.anchor_ranges(
                view, FAULT_ANCHORS, collection_bytes, member_bytes
            )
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
        "member_path": str(member_path),
        "collection_path": str(collection_path),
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
    if reason in ("observation-conflict", "observation-invalid"):
        return "observation-incomplete"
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


def _private_resolve(work, prelink, cache, contexts, *, probe_context=None):
    """Resolve probe, rules, load sites and extension points per bundle role."""
    import image4_collection

    source = probe_context
    if not isinstance(source, dict):
        source = contexts.get("controls")
    if not isinstance(source, dict):
        raise RefusedError("bundle-invalid", "controls probe source missing")
    probe = compile_return_probe(
        work,
        lambda rel: int.from_bytes(source["collection"][rel : rel + 4], "little"),
    )
    try:
        view = _load_fixed_cache(prelink, cache)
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
            anchors = image4_collection.anchor_ranges(
                view, FAULT_ANCHORS, context["collection"], context["member"]
            )
            points = image4_collection.extension_points(view, context["collection"])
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
            "abi": rules["abi"],
            "sites": sites,
            "container": _attachment_container(context),
            "probe": probe,
            "anchors": anchors,
            "extension_points": points,
            "ranges": ranges,
            "observed_points": None,
        }
    return resolved


# ------------------------------------------------------- private launches

LLVM_BIN_GLOBS = ("/usr/lib/llvm-*/bin",)
FRAME_KEYS = ("X00", "X01", "X19", "X30", "SP")


def _attachment_container(context):
    """Describe the attached cache container without trusting its contents."""
    return be.parse_cache_container(b"", "unknown")


def _launch_path(work):
    """PATH for launch subprocesses: the build tree first, then the host."""
    derived = tool_environment(work)
    parts = [item for item in derived.get("PATH", "").split(os.pathsep) if item]
    for pattern in LLVM_BIN_GLOBS:
        for directory in sorted(glob.glob(pattern)):
            if Path(directory).is_dir() and directory not in parts:
                parts.append(directory)
    for item in os.environ.get("PATH", "").split(os.pathsep):
        if item and item not in parts:
            parts.append(item)
    return os.pathsep.join(parts)


@contextlib.contextmanager
def _launch_environment(work):
    """Derive PATH and LD_LIBRARY_PATH for the launch subprocesses.

    The build tree always comes first so the linker and LLVM tools of this
    round are the ones actually executed; the host directories stay available
    for QEMU itself.
    """
    derived = tool_environment(work)
    previous = {
        key: os.environ.get(key) for key in ("PATH", "LD_LIBRARY_PATH", "T970_EFI")
    }
    os.environ["PATH"] = _launch_path(work)
    firmware = Path(work).resolve().parent / "firmware/QEMU_EFI.fd"
    if (
        previous["T970_EFI"] is None
        and firmware.is_file()
        and file_sha256(firmware) == PUBLISHED["efi_sha256"]
    ):
        os.environ["T970_EFI"] = str(firmware)
    libraries = derived.get("LD_LIBRARY_PATH") or ""
    current = previous.get("LD_LIBRARY_PATH") or ""
    combined = os.pathsep.join(item for item in (libraries, current) if item)
    if combined:
        os.environ["LD_LIBRARY_PATH"] = combined
    try:
        yield
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


OSKEXT_START_RETURN = "oskext.start.return"
KERNEL_OWNER = "com.apple.kernel"
AMFI_OWNER = "com.apple.driver.AppleMobileFileIntegrity"
# The cold-boot checkpoints run before the MMU is on and are watched at their
# physical address; their relative position is the same kernel offset.
COLD_BASE = PA


def observation_offset(address):
    """Non-negative relative position of one watch address (BR-12)."""
    if address >= be.BASE:
        return address - be.BASE
    return address - COLD_BASE


def canonical_offset(offset_rel):
    """Canonical relative position of one recorded checkpoint offset."""
    if (
        isinstance(offset_rel, int)
        and not isinstance(offset_rel, bool)
        and offset_rel < 0
    ):
        return offset_rel + (be.BASE - COLD_BASE)
    return offset_rel


def observation_set(sy, collection, points, sites):
    """Build the production observation list and its set digest (BR-12).

    (成员符号, 集合镜像, 扩展观察点, 调用点集合) -> {watch, observation_set,
    observation_sha256}.  The kernel class is the v0.28 checkpoint and vector
    set plus every loader checkpoint; the extension classes come from the
    shared fixed-cache builder ``image4_collection.extension_points``; the
    p1-call class is the loadModule probe, every candidate return, the outer
    entry and every outer return point.  ``_panic`` is a guard-panic point.
    A missing class, a conflicting address or a missing manifest checkpoint
    refuses the group with ``observation-incomplete``; a missing p1-call point
    is ``callsite-unobserved``.
    """
    _reject(
        isinstance(points, (list, tuple)),
        "observation-incomplete: extension points missing",
    )
    watch = {}
    entries = []

    def put(address, name, point_class, owner):
        _reject(
            isinstance(address, int)
            and not isinstance(address, bool)
            and address > 0
            and isinstance(name, str)
            and name
            and point_class in be.OBSERVATION_CLASSES
            and isinstance(owner, str)
            and owner,
            "observation-incomplete: observation point",
        )
        existing = watch.get(address)
        _reject(
            existing is None or existing == name,
            "observation-incomplete: address conflict",
        )
        offset = observation_offset(address)
        if existing is not None:
            # one watch point seen by a more specific class keeps one entry;
            # the classes are added in order kernel, extension, p1-call
            for entry in entries:
                if entry["offset_rel"] == offset:
                    entry["class"] = point_class
                    entry["owner"] = owner
                    return
        watch[address] = name
        entries.append(
            {
                "class": point_class,
                "name": name,
                "offset_rel": offset,
                "owner": owner,
            }
        )

    try:
        legacy = image4_boot.checkpoints(sy, collection, {})
    except (KeyError, ValueError) as exc:
        raise ValueError("observation-incomplete: kernel checkpoints") from exc
    for address, name in legacy.items():
        if name == "module.return":
            put(address, OSKEXT_START_RETURN, "extension-return", KERNEL_OWNER)
        elif name == "_panic":
            put(address, name, "guard-panic", KERNEL_OWNER)
        else:
            put(address, name, "kernel", KERNEL_OWNER)
    for point in points:
        _reject(isinstance(point, dict), "observation-incomplete: extension point")
        put(
            point.get("address"),
            point.get("name"),
            point.get("class"),
            point.get("owner"),
        )
    module_entry = sites.get("module_entry")
    outer_entry = sites.get("outer_entry")
    _reject(
        isinstance(module_entry, int) and isinstance(outer_entry, int),
        "callsite-unobserved: module or outer entry missing",
    )
    put(be.BASE + module_entry, be.MODULE_ENTRY_NAME, "p1-call", AMFI_OWNER)
    put(be.BASE + outer_entry, be.OUTER_SYMBOL, "p1-call", KERNEL_OWNER)
    for item in sites.get("callsites") or []:
        _reject(isinstance(item, dict), "callsite-unobserved: invalid candidate")
        put(
            be.BASE + item["return_rel"], be.MODULE_RETURN_NAME, "p1-call", KERNEL_OWNER
        )
    for rel in sites.get("outer_returns") or []:
        put(be.BASE + rel, be.OUTER_RETURN_NAME, "p1-call", KERNEL_OWNER)
    required = _required_observation_points(sites)
    observed = {address - be.BASE for address in watch}
    if not required.issubset(observed):
        raise ValueError("callsite-unobserved: observation list incomplete")
    entries = be.observation_points(entries)
    return {
        "watch": watch,
        "observation_set": entries,
        "observation_sha256": be.observation_digest(entries),
        "addresses": {observation_offset(address): address for address in watch},
    }


def check_manifest_points(manifest, entries):
    """Named manifest checkpoints must fall inside the derived observation set."""
    by_name = {}
    for entry in entries:
        by_name.setdefault(entry["name"], set()).add(entry["offset_rel"])
    checkpoints = manifest.get("checkpoints")
    if not isinstance(checkpoints, dict):
        return
    for name, offset in checkpoints.items():
        if name.startswith("__"):
            continue
        _reject(
            isinstance(offset, int)
            and not isinstance(offset, bool)
            and offset in by_name.get(name, ()),
            "observation-incomplete: cross-check " + name,
        )


def watch_for_arm(arms, arm, addresses):
    """Address -> name watch list of one observation arm."""
    points = arms[arm]["points"]
    return {addresses[entry["offset_rel"]]: entry["name"] for entry in points}


def observation_set_from_watch(watch, prepared_role):
    """Rebuild the watched observation list from the launch-boundary mapping.

    The mapping actually handed to ``boot.launch`` is the only proof of what
    was watched, so the arm's observation set is reconstructed from it
    (address -> name) and the role's frozen point catalogue, never from a
    planned arm list.  A mapping entry that cannot be resolved to one point
    of the catalogue returns ``None``.
    """
    if not isinstance(watch, dict) or not watch:
        return None
    if not isinstance(prepared_role, dict):
        return None
    addresses = prepared_role.get("addresses")
    points = prepared_role.get("observation_set")
    if not isinstance(addresses, dict) or not isinstance(points, list):
        return None
    catalogue = {}
    for entry in points:
        if not isinstance(entry, dict):
            return None
        address = addresses.get(entry.get("offset_rel"))
        if not isinstance(address, int) or isinstance(address, bool):
            return None
        catalogue[(address, entry.get("name"))] = entry
    entries = []
    for address, name in watch.items():
        if not (
            isinstance(address, int)
            and not isinstance(address, bool)
            and isinstance(name, str)
        ):
            return None
        entry = catalogue.get((address, name))
        if entry is None:
            return None
        entries.append(entry)
    return entries


def _prepare_roles(contexts, resolved, work):
    """Resolve symbols, the observation set and the three arms per bundle role."""
    del work
    prepared = {}
    for role, context in contexts.items():
        member_path = context.get("member_path")
        if not isinstance(member_path, str) or not Path(member_path).is_file():
            raise RefusedError("input-missing", "bundle member missing")
        try:
            sy, info = boot.identify(Path(member_path), "chained")
        except ValueError as exc:
            raise RefusedError("bundle-invalid", str(exc)) from None
        if info.get("sha256") != context["member_sha256"]:
            raise RefusedError("digest-mismatch", "bundle member digest mismatch")
        try:
            built = observation_set(
                sy,
                context["collection"],
                resolved[role].get("extension_points"),
                resolved[role]["sites"],
            )
            check_manifest_points(context["manifest"], built["observation_set"])
            arms = be.observation_arms(built["observation_set"])
        except ValueError as exc:
            raise RefusedError(_refusal_reason(exc), str(exc)) from None
        prepared[role] = {
            "sy": sy,
            "watch": built["watch"],
            "addresses": built["addresses"],
            "observation_set": built["observation_set"],
            "observation_sha256": built["observation_sha256"],
            "arms": arms,
            "observed_points": sorted(
                entry["offset_rel"] for entry in built["observation_set"]
            ),
            "mapping": _member_mapping(context["collection"]),
        }
    return prepared


class _PointObserver(tc.GdbStubObserver):
    """Read-only gdbstub observer recording position, X30, X0 and SP.

    Used only as the documented B-4 fallback; it never writes a register or a
    memory byte.  Each observation point yields one frame with the program
    counter position and the recorded registers; a register the stub did not
    return stays ``None`` and is never fabricated.
    """

    def __init__(self, manifest, *, binary=None, sy=None, watch=None, meta=None):
        super().__init__(manifest, binary=binary, sy=sy, watch=watch, meta=meta)
        self.frames = []

    def read_registers(self):
        regs = super().read_registers()
        self._last_regs = regs
        return regs

    def _record_sample(self, sample):
        pc = sample.get("pc")
        if not isinstance(pc, int) or isinstance(pc, bool):
            return
        name = self.breakpoint_names.get(pc) or sample.get("symbol")
        if not isinstance(name, str) or not name:
            return
        regs = getattr(self, "_last_regs", None)
        regs = regs if isinstance(regs, dict) else {}
        self.frames.append(
            {
                "name": name,
                "offset_rel": pc - be.BASE,
                "regs": {key: regs.get(key) for key in FRAME_KEYS},
            }
        )

    def _handle_stop(self, packet, deadline):
        before = len(self.samples)
        outcome = super()._handle_stop(packet, deadline)
        for sample in self.samples[before:]:
            if sample.get("kind") in ("breakpoint", "load-static", "panic"):
                self._record_sample(sample)
        return outcome

    def _step_over(self, pc, watch_address=None):
        before = len(self.frames)
        finished = super()._step_over(pc, watch_address)
        if finished and len(self.frames) == before:
            sample = self.samples[-1] if self.samples else None
            if isinstance(sample, dict) and sample.get("kind") == "panic":
                self._record_sample(sample)
        return finished


def _seed_digest(tree_bytes):
    """Digest the launch-specific random seed carried by the ADT tree."""
    name = b"random-seed".ljust(32, b"\0")
    index = tree_bytes.find(name)
    if index >= 0 and index + 36 <= len(tree_bytes):
        length = int.from_bytes(tree_bytes[index + 32 : index + 36], "little")
        value = tree_bytes[index + 36 : index + 36 + length]
        if 0 < length and len(value) == length:
            return sha256_hex(value)
    return sha256_hex(tree_bytes)


def _fault_regs(rows):
    return next(
        (regs for name, regs, _pos in reversed(rows) if name.startswith("vector-")), {}
    )


def _member_mapping(image):
    """(va, pa) the loader reports for this member: its own __TEXT base."""
    data = bytes(image)
    if len(data) < 32 or struct.unpack_from("<I", data, 0)[0] != 0xFEEDFACF:
        raise RefusedError("bundle-invalid", "member is not a 64-bit Mach-O image")
    ncmds, sizeofcmds = struct.unpack_from("<II", data, 16)
    cursor = 32
    limit = 32 + sizeofcmds
    if limit > len(data):
        raise RefusedError("bundle-invalid", "truncated load commands")
    for _ in range(ncmds):
        if cursor + 8 > limit:
            raise RefusedError("bundle-invalid", "truncated load command")
        cmd, size = struct.unpack_from("<II", data, cursor)
        if size < 8 or cursor + size > limit:
            raise RefusedError("bundle-invalid", "invalid load command size")
        if cmd == 0x19 and size >= 72:
            name = data[cursor + 8 : cursor + 24].split(b"\0", 1)[0]
            if name == b"__TEXT":
                vmaddr = struct.unpack_from("<Q", data, cursor + 24)[0]
                return vmaddr, vmaddr - (boot.VA - boot.PA)
        cursor += size
    raise RefusedError("bundle-invalid", "member has no __TEXT segment")


def _image_slice(binary, parsed, relative, length):
    """Bytes of the member at a BASE-relative address, or None when outside."""
    if not isinstance(relative, int) or isinstance(relative, bool) or relative < 0:
        return None
    offset = be._rel_to_offset(parsed, relative) if parsed is not None else relative
    if offset < 0 or offset + length > len(binary):
        return None
    return binary[offset : offset + length]


def _opcode_at(binary, parsed, address):
    if not isinstance(address, int) or isinstance(address, bool):
        return None
    chunk = _image_slice(binary, parsed, address - be.BASE, 4)
    if chunk is None or len(chunk) != 4:
        return None
    return int.from_bytes(chunk, "little")


def _panic_record(binary, parsed, frames):
    """Classify the textual panic that stopped the guest, if any."""
    for frame in frames:
        if frame.get("name") not in ("_panic", "panic_npx"):
            continue
        pointer = (frame.get("regs") or {}).get("X00")
        relative = pointer - be.BASE if isinstance(pointer, int) else None
        chunk = _image_slice(binary, parsed, relative, 160)
        inside = chunk is not None
        text = chunk.split(b"\0")[0] if inside else None
        category = image4_boot.PANIC_CATEGORIES.get(text) if text else None
        return {
            "category": category,
            "format_ok": category is not None,
            "entry_ok": inside,
            "frame": frame.get("name"),
        }
    return None


def _point_frames(rows, addresses):
    frames = []
    for (name, regs, _pos), address in zip(rows, addresses):
        frames.append(
            {
                "name": name,
                "offset_rel": address - be.BASE,
                "regs": dict(regs),
            }
        )
    return frames


def _read_point_frames(serial, trace, watch, sy, mapping):
    """Read observation frames using the member's own kernel mapping.

    Same checks as ``linked_boot.read_frames`` except that the expected
    mapping comes from the member's ``__TEXT`` segment, so a relocated bundle
    member is accepted while a mismatched one is still refused.
    """
    matches = boot.LOADER.findall(serial)
    if not (len(matches) == 1 and "inputs validated; exiting boot services" in serial):
        raise ValueError("unconfirmed handoff")
    va, pa = mapping
    bva, bpa, args, entry, window = (int(item, 16) for item in matches[0])
    if (bva, bpa) != (va, pa) or window != boot.WINDOW:
        raise ValueError("wrong kernel mapping")
    if entry != sy["__start"] - va + pa or not (pa <= args <= pa + boot.WINDOW - 0x480):
        raise ValueError("wrong kernel mapping")
    rows = []
    for match in FRAME.finditer(trace):
        pc = int(match[1], 16)
        if pc not in watch:
            raise ValueError("unexpected trace point")
        regs = {
            key: int(value, 16)
            for key, value in re.findall(r"(X\d\d|SP)=([0-9a-f]{16})", match[0])
        }
        if len(regs) != 32:
            raise ValueError("incomplete CPU frame")
        rows.append((watch[pc], regs, match.start()))
    return rows


def _launch_evidence(
    run_id,
    binary,
    sy,
    watch,
    observed,
    serial,
    trace,
    launch_status,
    seed_sha256,
    mapping,
    observer=None,
):
    """Turn one real launch into the evidence record the model consumes."""
    parsed = be._image_layout(binary)
    started = bool(launch_status.get("started"))
    trace_limit = bool(launch_status.get("trace_limit"))
    timed_out = bool(
        launch_status.get("timed_out") or launch_status.get("entry_timed_out")
    )
    early_exit = bool(launch_status.get("early_exit"))
    frames = []
    rows = []
    addresses = []
    parsed_ok = True
    if observer is not None:
        frames = list(getattr(observer, "frames", []) or [])
        parsed_ok = bool(observer.stopped_cleanly) or bool(frames)
    elif serial and trace:
        try:
            rows = _read_point_frames(serial, trace, watch, sy, mapping)
        except ValueError:
            rows, parsed_ok = [], False
        addresses = [int(match[1], 16) for match in FRAME.finditer(trace)]
        if len(addresses) != len(rows):
            rows, addresses, parsed_ok = [], [], False
    elif started:
        parsed_ok = False
    full_rows = list(rows)
    full_addresses = list(addresses)
    panic_index = next(
        (index for index, row in enumerate(rows) if row[0] in ("_panic", "panic_npx")),
        None,
    )
    cut = panic_index + 1 if panic_index is not None else len(rows)
    rows = rows[:cut]
    addresses = addresses[:cut]
    if rows:
        frames = _point_frames(rows, addresses)
    panic = _panic_record(binary, parsed, frames) if frames else None
    registered_panic = bool(
        isinstance(panic, dict)
        and panic.get("format_ok") is True
        and panic.get("entry_ok") is True
        and panic.get("category") in be.GUARD_PANICS
    )
    fault = None
    if rows and trace and not registered_panic:
        if panic_index is None:
            window = rows
        elif panic_index == 0:
            window = []
        else:
            window = [
                *rows[:panic_index],
                ("_panic", {}, rows[panic_index][2]),
            ]
        details = image4_boot.fault_details(trace, window) if window else None
        if isinstance(details, dict):
            fault = {
                **details,
                "opcode": _opcode_at(binary, parsed, details.get("elr")),
                "regs": _fault_regs(window or rows),
            }
    if observer is not None and panic is None:
        for sample in getattr(observer, "samples", []) or []:
            if sample.get("kind") == "panic":
                panic = _panic_record(
                    binary,
                    parsed,
                    [
                        {
                            "name": sample.get("symbol") or "_panic",
                            "regs": (frames[-1].get("regs") if frames else {}),
                        }
                    ],
                )
    terminal = fault is not None or panic is not None or timed_out or early_exit
    status = {
        "run_id": run_id,
        "entered_kernel": started,
        "finished": bool(terminal and not trace_limit),
        "trace_complete": bool(parsed_ok and not trace_limit),
        "terminal_record": bool(terminal),
        "timed_out": timed_out,
        "before_entry_timeout": bool(timed_out and not started),
        "early_exit": early_exit,
        "trace_limit": trace_limit,
        "interrupted": False,
        "observed_points": list(observed),
    }
    trace_sha = sha256_hex(trace.encode("ascii", "replace")) if trace else None
    private = {
        "process_launch_id": sha256_hex(os.urandom(16)),
        "seed_sha256": (
            seed_sha256 if isinstance(seed_sha256, str) and seed_sha256 else None
        ),
        "trace_sha256": trace_sha,
        "trace_ref": f"trace-{run_id}" + (f"-{trace_sha[:12]}" if trace_sha else ""),
    }
    hits = {}
    for (name, _regs, _pos), address in zip(full_rows, full_addresses, strict=True):
        key = (name, address - be.BASE)
        hits[key] = hits.get(key, 0) + 1
    full_frames = [
        {"name": name, "offset_rel": address - be.BASE}
        for (name, _regs, _pos), address in zip(full_rows, full_addresses, strict=True)
    ]
    return {
        "frames": frames,
        "fault": fault,
        "panic": panic,
        "status": status,
        "private": private,
        "full_frames": full_frames,
        "hits": [
            {"name": name, "offset_rel": offset, "count": count}
            for (name, offset), count in sorted(hits.items())
        ],
        "trace_parsed": bool(parsed_ok and not trace_limit),
    }


def _private_row_launcher(contexts, resolved, observation, work):
    """Launch one frozen matrix row through ``linked_boot.launch``."""
    work = Path(work)

    def launch(row, bundle):
        role = bundle["role"]
        context = contexts.get(role)
        resolution = resolved.get(role)
        seen = observation.get(role)
        if (
            not isinstance(context, dict)
            or not isinstance(resolution, dict)
            or not isinstance(seen, dict)
        ):
            raise RefusedError("bundle-invalid", "bundle role missing: " + str(role))
        binary = context["collection"]
        limits = row["limits"]
        seconds = limits["total_ms"] / 1000.0
        after_seconds = limits["after_entry_ms"] / 1000.0
        stage = row["stage"]
        props = image4_boot.bank(work)
        captured = {}

        def adt_extra(data):
            captured["seed"] = _seed_digest(data)
            return image4_boot.extend_tree(data, stage, props)

        observer = None
        if row.get("observer") == "gdbstub":
            observer = _PointObserver(
                context["manifest"],
                binary=binary,
                sy=seen["sy"],
                watch=seen["watch"],
                meta={
                    "extensions": (
                        (context["manifest"].get("collection") or {}).get("extensions")
                        or []
                    )
                },
            )
        run_id = str(uuid.uuid4())
        launch_status = {
            "total_limit_seconds": seconds,
            "after_entry_limit_seconds": after_seconds,
            "mode": "observe" if observer is not None else "normal",
        }
        serial, trace, _env = boot.launch(
            work,
            "scaled",
            binary,
            seen["watch"],
            seconds,
            adt_extra=adt_extra,
            through_faults=True,
            observe=observer,
            tolerant=True,
            status=launch_status,
            after_entry_seconds=after_seconds,
        )
        return _launch_evidence(
            run_id,
            binary,
            seen["sy"],
            seen["watch"],
            seen["observed_points"],
            serial,
            trace,
            launch_status,
            captured.get("seed"),
            seen["mapping"],
            observer=observer,
        )

    return launch


def _private_decode_evidence(evidence, row, resolved, context):
    """Classify one launched row through the shared evidence model."""
    del context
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


def _callsites_record(contexts, resolved, prepared=None):
    """Read-only candidate set and observation sets per build, no launch."""
    roles = {}
    prepared = prepared if isinstance(prepared, dict) else {}
    for role in ("controls", "B0", "reserve"):
        context = contexts.get(role)
        item = resolved.get(role)
        if not isinstance(context, dict) or not isinstance(item, dict):
            raise RefusedError("bundle-invalid", "bundle role missing: " + role)
        sites = item["sites"]
        roles[role] = {
            "member_sha256": context["member_sha256"],
            "collection_sha256": context["collection_sha256"],
            "manifest_sha256": context["manifest_sha256"],
            "callsites_sha256": sites["callsites_sha256"],
            "outer_entry": sites["outer_entry"],
            "module_entry": sites["module_entry"],
            "field_offset": sites["field_offset"],
            "outer_returns": list(sites["outer_returns"]),
            "callsites": [dict(candidate) for candidate in sites["callsites"]],
        }
        prepared_role = prepared.get(role)
        if isinstance(prepared_role, dict):
            roles[role]["observation_sha256"] = prepared_role.get("observation_sha256")
            roles[role]["observation_arms"] = {
                arm: {
                    "observation_sha256": prepared_role["arms"][arm][
                        "observation_sha256"
                    ],
                    "added_points": list(prepared_role["arms"][arm]["added_points"]),
                }
                for arm in OBSERVATION_ARMS
            }
            roles[role]["observation_set"] = [
                dict(entry) for entry in prepared_role.get("observation_set") or []
            ]
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "callsites",
        "matrix_id": MATRIX_ID,
        "launches": 0,
        "controls_matches_published": {
            "member_sha256": roles["controls"]["member_sha256"]
            == PUBLISHED["controls_member"],
            "collection_sha256": roles["controls"]["collection_sha256"]
            == PUBLISHED["controls_collection"],
        },
        "roles": roles,
    }


# ------------------------------------------------- observation neutrality


def projection_sequence(frames, points):
    """Names and relative positions of one arm, until the first panic frame."""
    names = {
        entry["offset_rel"]: entry["name"] for entry in be.observation_points(points)
    }
    sequence = []
    for frame in frames or []:
        if not isinstance(frame, dict):
            continue
        if frame.get("name") in be.PANIC_FRAMES:
            break
        offset = canonical_offset(frame.get("offset_rel"))
        if offset not in names:
            continue
        sequence.append([names[offset], offset])
    return sequence


def _r4_projection_points(points):
    """C arm points that the implementation r4 list already contained.

    Implementation r4 watched the kernel and p1-call classes plus the OSKext
    startup return (from the legacy checkpoint builder), but none of the
    extension points the shared builder adds.
    """
    return [
        entry
        for entry in points
        if entry.get("class") in ("kernel", "p1-call")
        or entry.get("name") in ("_panic", OSKEXT_START_RETURN)
    ]


def r4_reference_sequences(directories):
    """ctl-base sequences of the implementation r4 sessions, before the panic."""
    sequences = []
    for directory in directories:
        session = load_session(directory)
        run = next(
            (item for item in session["runs"] if item.get("row_id") == "ctl-base"),
            None,
        )
        if run is None:
            raise RefusedError("receipt-invalid", "reference session has no ctl-base")
        sequence = []
        for checkpoint in run.get("checkpoints") or []:
            if not isinstance(checkpoint, dict):
                continue
            if checkpoint.get("name") in be.PANIC_FRAMES:
                break
            sequence.append(
                [
                    checkpoint.get("name"),
                    canonical_offset(checkpoint.get("offset_rel")),
                ]
            )
        sequences.append(
            {
                "session_id": session["session_id"],
                "run_id": run.get("run_id"),
                "sequence_sha256": be.canonical_digest(sequence),
                "sequence": sequence,
            }
        )
    return sequences


def r4_matches(reference, arm_c_sequences):
    """Every r4 ctl-base sequence equals the C arm projection before the panic."""
    if not reference:
        return False
    for item in reference:
        expected = item.get("sequence")
        for sequence in arm_c_sequences:
            if sequence != expected:
                return False
    return True


def observation_verdict(launches, matches):
    """Verdict, concurrent reasons and exit code of one observation check."""
    if not isinstance(launches, list):
        launches = []
    reasons = []

    def add(reason):
        if reason not in reasons:
            reasons.append(reason)

    complete = len(launches) == OBSERVATION_CHECK_LAUNCHES and all(
        isinstance(launch, dict) and launch.get("complete") is True
        for launch in launches
    )
    if not complete:
        add("incomplete")
    for item in launches:
        if not isinstance(item, dict) or item.get("arm") not in ("B", "C"):
            continue
        value = item.get("probe_hits")
        if not (isinstance(value, int) and not isinstance(value, bool)):
            add("incomplete")
    by_arm = {
        arm: [
            item
            for item in launches
            if isinstance(item, dict) and item.get("arm") == arm
        ]
        for arm in OBSERVATION_ARMS
    }
    baseline = by_arm["A"]
    stable = (
        len(baseline) == 2
        and all(item.get("complete") is True for item in baseline)
        and all(item.get("expected_stop") is True for item in baseline)
        and baseline[0].get("stop") == baseline[1].get("stop")
        and baseline[0].get("projection_sha256") == baseline[1].get("projection_sha256")
    )
    if not stable:
        add("baseline-unstable")
    probes = [item.get("probe_hits") for arm in ("B", "C") for item in by_arm[arm]]
    hit = any(
        isinstance(value, int) and not isinstance(value, bool) and value > 0
        for value in probes
    )
    if hit:
        add("probe-point-hit")
    if baseline:
        base_stop = baseline[0].get("stop")
        base_projection = baseline[0].get("projection_sha256")
    else:
        base_stop = base_projection = None
    interfered = any(
        item.get("stop") != base_stop
        or item.get("projection_sha256") != base_projection
        for arm in ("B", "C")
        for item in by_arm[arm]
    )
    if stable and interfered:
        add("observer-interference")
    if stable and not interfered and not hit and matches is not True:
        add("cause-unconfirmed")
    if not reasons:
        return {"verdict": "neutral", "concurrent_reasons": [], "exit_code": EXIT_OK}
    primary = next(
        (name for name in OBSERVATION_VERDICTS if name in reasons), "incomplete"
    )
    return {
        "verdict": primary,
        "concurrent_reasons": [name for name in reasons if name != primary],
        "exit_code": EXIT_INCOMPLETE,
    }


def _is_hex_digest(value):
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdef" for ch in value)
    )


def _is_count(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _projection_over(sequence, offsets):
    """Sub-sequence of one projected name/offset list on the given offsets."""
    if not isinstance(sequence, list):
        return None
    result = []
    for item in sequence:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            return None
        name, offset = item
        if not (isinstance(name, str) and name):
            return None
        if not isinstance(offset, int) or isinstance(offset, bool):
            return None
        if offset in offsets:
            result.append([name, offset])
    return result


def _arm_digest(arms, arm):
    source = arms.get(arm) if isinstance(arms, dict) else None
    return source.get("observation_sha256") if isinstance(source, dict) else None


def observation_check_problems(record, binding, arms, expected):
    """Problems of one observation-neutrality record and its bindings (BR-13).

    Every pass condition is rechecked from the record itself: structure and
    order, each arm's actual list and digests, the six stops, each launch's
    per-point hit list against its arm's list (name, offset and count one to
    one, no duplicates), the probe summary, the common projection and the two
    C-arm historical projections recomputed and compared with both
    implementation r4 references.  Malformed input or any raised exception is
    reported as ``observation-unverified`` instead of propagating.
    """
    try:
        return _observation_check_problems(record, binding, arms, expected)
    except Exception:  # noqa: BLE001 - refuse as observation-unverified
        return ["observation-unverified: malformed"]


def _observation_check_problems(record, binding, arms, expected):
    """Problems of one observation-neutrality record and its bindings."""
    problems = []

    def bad(why):
        item = "observation-unverified: " + why
        if item not in problems:
            problems.append(item)

    if not isinstance(record, dict) or record.get("kind") != "observation_check":
        bad("record")
        return problems
    if record.get("schema_version") != SCHEMA_VERSION:
        bad("schema")
    digest = record.get("check_record_sha256")
    body = {key: value for key, value in record.items() if key != "check_record_sha256"}
    try:
        recomputed = be.canonical_digest(body)
    except ValueError:
        return ["observation-unverified: record-canonical"]
    if not _is_hex_digest(digest) or digest != recomputed:
        bad("record-digest")
    expected = expected if isinstance(expected, dict) else {}
    for key in ("experiment_commit", "qemu_version"):
        if not isinstance(expected.get(key), str) or record.get(key) != expected[key]:
            bad(key)
    record_bundle = (
        record.get("bundle") if isinstance(record.get("bundle"), dict) else {}
    )
    expected_bundle = (
        expected.get("bundle") if isinstance(expected.get("bundle"), dict) else {}
    )
    for key in ("role", "member_sha256", "collection_sha256", "manifest_sha256"):
        if record_bundle.get(key) != expected_bundle.get(key):
            bad("bundle:" + key)
            break
    recomputed_arms = arms if isinstance(arms, dict) else {}
    arm_digests = (
        record.get("arm_digests") if isinstance(record.get("arm_digests"), dict) else {}
    )
    if set(arm_digests) != set(OBSERVATION_ARMS):
        bad("arm-digests")
    arm_entries = record.get("arms")
    if not isinstance(arm_entries, list) or len(arm_entries) != len(OBSERVATION_ARMS):
        bad("arms")
        arm_entries = []
    arm_records = {}
    for index, item in enumerate(arm_entries):
        if not isinstance(item, dict) or item.get("arm") != OBSERVATION_ARMS[index]:
            bad("arm-order")
            continue
        arm_records[OBSERVATION_ARMS[index]] = item
    arm_points = {}
    for arm in OBSERVATION_ARMS:
        source = recomputed_arms.get(arm)
        if not isinstance(source, dict):
            bad("recomputed-arm:" + arm)
            continue
        expected_digest = source.get("observation_sha256")
        try:
            source_points = be.observation_points(source.get("points"))
            source_digest = be.observation_digest(source_points)
        except (TypeError, ValueError):
            bad("recomputed-set:" + arm)
            continue
        arm_points[arm] = source_points
        if not _is_hex_digest(expected_digest) or expected_digest != source_digest:
            bad("recomputed-digest:" + arm)
        if arm_digests.get(arm) != expected_digest:
            bad("arm-digest:" + arm)
        entry = arm_records.get(arm)
        if not isinstance(entry, dict):
            bad("arm-record:" + arm)
            continue
        if entry.get("observation_sha256") != expected_digest:
            bad("arm:" + arm)
        added = source.get("added_points")
        if not isinstance(added, list) or list(entry.get("added_points") or []) != list(
            added
        ):
            bad("arm-points:" + arm)
        try:
            recorded_points = be.observation_points(entry.get("observation_set"))
        except (TypeError, ValueError):
            bad("arm-set:" + arm)
            continue
        if recorded_points != source_points:
            bad("arm-set:" + arm)
        elif be.observation_digest(recorded_points) != expected_digest:
            bad("arm-set-digest:" + arm)
    probe_offset = None
    b_source = recomputed_arms.get("B")
    b_added = b_source.get("added_points") if isinstance(b_source, dict) else None
    if (
        isinstance(b_added, list)
        and len(b_added) == 1
        and isinstance(b_added[0], int)
        and not isinstance(b_added[0], bool)
    ):
        probe_offset = b_added[0]
    shared_r4_offsets = None
    a_points = arm_points.get("A")
    c_points = arm_points.get("C")
    if a_points is not None and c_points is not None:
        # Offsets the common (A) projection and the r4 historical (C) projection
        # both keep: the two projections must agree on them frame by frame.
        shared_r4_offsets = {entry["offset_rel"] for entry in a_points} & {
            entry["offset_rel"] for entry in _r4_projection_points(c_points)
        }
    launches = record.get("launches")
    if not isinstance(launches, list) or len(launches) != OBSERVATION_CHECK_LAUNCHES:
        bad("launches")
        launches = []
    verdict = observation_verdict(launches, record.get("r4_matches"))
    if record.get("verdict") != "neutral" or verdict["verdict"] != "neutral":
        bad("verdict")
    if record.get("exit_code") != EXIT_OK:
        bad("exit-code")
    if (
        record.get("planned_launches") != OBSERVATION_CHECK_LAUNCHES
        or record.get("actual_launches") != OBSERVATION_CHECK_LAUNCHES
    ):
        bad("launch-count")
    projection_digests = set()
    projection_lists = []
    c_projections = []
    for index, launch in enumerate(launches):
        where = "launch:" + str(index + 1)
        if not isinstance(launch, dict):
            bad(where)
            continue
        if launch.get("ordinal") != index + 1:
            bad(where + ":ordinal")
        arm = launch.get("arm")
        if arm != OBSERVATION_CHECK_ORDER[index]:
            bad(where + ":arm")
        if launch.get("observation_sha256") != _arm_digest(recomputed_arms, arm):
            bad(where + ":summary")
        if launch.get("complete") is not True:
            bad(where + ":complete")
        reasons = launch.get("incomplete_reasons")
        if not isinstance(reasons, list) or reasons:
            bad(where + ":incomplete-reasons")
        if launch.get("expected_stop") is not True:
            bad(where + ":expected-stop")
        if launch.get("panic_frame") != "panic_npx":
            bad(where + ":panic-frame")
        stop = launch.get("stop")
        if not (
            isinstance(stop, dict)
            and stop.get("outcome") == "rejected"
            and stop.get("category") == "missing-product"
        ):
            bad(where + ":stop")
        sequence = launch.get("sequence_sha256")
        projection = launch.get("projection_sha256")
        if not _is_hex_digest(sequence) or not _is_hex_digest(projection):
            bad(where + ":projection-digest")
        elif sequence != projection:
            bad(where + ":projection-sequence")
        else:
            projection_digests.add(projection)
        projection_list = launch.get("projection")
        if not isinstance(projection_list, list) or not projection_list:
            bad(where + ":projection")
        else:
            projection_lists.append(projection_list)
            try:
                if be.canonical_digest(projection_list) != projection:
                    bad(where + ":projection-list")
            except (TypeError, ValueError):
                bad(where + ":projection-list")
        if arm == "C":
            r4_sequence = launch.get("r4_projection")
            r4_digest = launch.get("r4_projection_sha256")
            if not isinstance(r4_sequence, list) or not r4_sequence:
                bad(where + ":r4-projection")
            else:
                try:
                    recomputed_r4 = be.canonical_digest(r4_sequence)
                except (TypeError, ValueError):
                    bad(where + ":r4-projection")
                else:
                    if not _is_hex_digest(r4_digest) or r4_digest != recomputed_r4:
                        bad(where + ":r4-projection-digest")
                    else:
                        c_projections.append(
                            {
                                "sequence": r4_sequence,
                                "sequence_sha256": r4_digest,
                            }
                        )
                        if shared_r4_offsets is not None:
                            common_kept = _projection_over(
                                projection_list, shared_r4_offsets
                            )
                            historical_kept = _projection_over(
                                r4_sequence, shared_r4_offsets
                            )
                            if (
                                common_kept is None
                                or historical_kept is None
                                or common_kept != historical_kept
                            ):
                                bad(where + ":r4-projection-common")
        hits = launch.get("hits")
        if not isinstance(hits, list):
            bad(where + ":hits")
            hits = []
        counts = {}
        points = arm_points.get(arm)
        if not isinstance(points, list):
            bad(where + ":hit-list")
        else:
            for item in hits:
                if not (
                    isinstance(item, dict)
                    and isinstance(item.get("name"), str)
                    and item.get("name")
                    and isinstance(item.get("offset_rel"), int)
                    and not isinstance(item.get("offset_rel"), bool)
                    and _is_count(item.get("count"))
                ):
                    bad(where + ":hit-count")
                    continue
                offset = item["offset_rel"]
                if offset in counts:
                    bad(where + ":hit-duplicate")
                    continue
                counts[offset] = (item["name"], item["count"])
            expected_names = {entry["offset_rel"]: entry["name"] for entry in points}
            for offset, name in expected_names.items():
                got = counts.get(offset)
                if got is None:
                    bad(where + ":hit-missing")
                elif got[0] != name:
                    bad(where + ":hit-name")
            for offset in counts:
                if offset not in expected_names:
                    bad(where + ":hit-extra")
            counts = {offset: value[1] for offset, value in counts.items()}
        probe = launch.get("probe_hits")
        if arm == "A":
            if probe != "not-observed":
                bad(where + ":probe-hits")
        elif not _is_count(probe):
            bad(where + ":probe-hits")
        elif probe_offset is None or counts.get(probe_offset) != probe:
            bad(where + ":probe-count")
    if len(projection_digests) > 1:
        bad("projection-common")
    if any(item != projection_lists[0] for item in projection_lists):
        bad("projection-common")
    if record.get("r4_matches") is not True:
        bad("r4-matches")
    comparison = (
        record.get("r4_comparison")
        if isinstance(record.get("r4_comparison"), dict)
        else {}
    )
    if comparison.get("matches") is not True:
        bad("r4-comparison-matches")
    references = comparison.get("references")
    if not isinstance(references, list) or len(references) != 2:
        bad("r4-references")
        references = []
    sessions = []
    reference_digests = []
    for index, item in enumerate(references):
        where = "r4-reference:" + str(index + 1)
        if not isinstance(item, dict):
            bad(where)
            continue
        session_id = item.get("session_id")
        if not (isinstance(session_id, str) and session_id):
            bad(where + ":session")
        else:
            sessions.append(session_id)
        if not (isinstance(item.get("run_id"), str) and item.get("run_id")):
            bad(where + ":run")
        sequence = item.get("sequence")
        sequence_digest = item.get("sequence_sha256")
        if not isinstance(sequence, list) or not sequence:
            bad(where + ":sequence")
            continue
        try:
            recomputed_sequence = be.canonical_digest(sequence)
        except (TypeError, ValueError):
            bad(where + ":sequence")
            continue
        if (
            not _is_hex_digest(sequence_digest)
            or sequence_digest != recomputed_sequence
        ):
            bad(where + ":sequence-digest")
        reference_digests.append(sequence_digest)
    if len(sessions) != 2 or len(set(sessions)) != 2:
        bad("r4-sessions")
    if len(reference_digests) == 2 and reference_digests[0] != reference_digests[1]:
        bad("r4-reference-match")
    if len(c_projections) != 2:
        bad("r4-c-projections")
    for item in references:
        sequence = item.get("sequence")
        if not isinstance(sequence, list) or not sequence:
            continue
        for c_item in c_projections:
            if c_item["sequence"] != sequence or c_item["sequence_sha256"] != item.get(
                "sequence_sha256"
            ):
                bad("r4-reference-match")
                break
    recomputed_matches = False
    if (
        isinstance(references, list)
        and len(references) == 2
        and len(c_projections) == 2
    ):
        try:
            recomputed_matches = r4_matches(
                references, [item["sequence"] for item in c_projections]
            )
        except (TypeError, ValueError):
            recomputed_matches = False
    if recomputed_matches is not True:
        bad("r4-matches-recomputed")
    if binding is not None:
        if (
            not isinstance(binding, dict)
            or binding.get("check_record_sha256") != digest
        ):
            bad("binding-record")
        binds = (
            binding.get("arm_digests")
            if isinstance(binding, dict)
            and isinstance(binding.get("arm_digests"), dict)
            else {}
        )
        if set(binds) != set(OBSERVATION_ARMS):
            bad("binding-arms")
        for arm in OBSERVATION_ARMS:
            if binds.get(arm) != _arm_digest(recomputed_arms, arm):
                bad("binding-arm:" + arm)
    return problems


def _observation_problems(record, binding, arms, expected):
    """Run observation_check_problems with any failure refused as unverified."""
    try:
        return observation_check_problems(record, binding, arms, expected)
    except Exception:  # noqa: BLE001 - refuse as observation-unverified
        return ["observation-unverified: malformed"]


def build_observation_check(
    arms,
    launches,
    reference,
    matches,
    *,
    experiment_commit,
    bundle,
    qemu_version,
):
    """Assemble the observation-neutrality record with its own digest."""
    verdict = observation_verdict(launches, matches)
    record = {
        "schema_version": SCHEMA_VERSION,
        "kind": "observation_check",
        "verdict": verdict["verdict"],
        "concurrent_reasons": verdict["concurrent_reasons"],
        "experiment_commit": experiment_commit,
        "bundle": bundle,
        "qemu_version": qemu_version,
        "arm_digests": {
            arm: arms[arm]["observation_sha256"] for arm in OBSERVATION_ARMS
        },
        "arms": [
            {
                "arm": arm,
                "observation_sha256": arms[arm]["observation_sha256"],
                "added_points": list(arms[arm]["added_points"]),
                "observation_set": [dict(entry) for entry in arms[arm]["points"]],
            }
            for arm in OBSERVATION_ARMS
        ],
        "launches": list(launches),
        "r4_comparison": {"references": list(reference), "matches": bool(matches)},
        "r4_matches": bool(matches),
        "planned_launches": OBSERVATION_CHECK_LAUNCHES,
        "actual_launches": len(launches),
        "exit_code": verdict["exit_code"],
    }
    record["check_record_sha256"] = be.canonical_digest(record)
    return record


def load_observation_check(path):
    """Load the observation check record from its output directory or file."""
    target = Path(path)
    if target.is_dir():
        target = target / "observation_check.json"
    if not target.is_file():
        raise RefusedError("observation-unverified", "observation check missing")
    try:
        record = be.load_json_strict(target.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RefusedError("observation-unverified", str(exc)) from None
    if not isinstance(record, dict):
        raise RefusedError("observation-unverified", "observation check invalid")
    return record


def _require_published_controls(context):
    """The controls bundle must still be the one published for v0.28."""
    if (
        context["member_sha256"] != PUBLISHED["controls_member"]
        or context["collection_sha256"] != PUBLISHED["controls_collection"]
    ):
        raise RefusedError(
            "digest-mismatch", "controls bundle differs from the published digest"
        )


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
    freeze.add_argument(
        "--group", choices=("controls", "callsites", "matrix"), required=True
    )
    freeze.add_argument("--after-entry-short", type=float)
    freeze.add_argument("--out", type=Path)
    freeze.add_argument("--work", type=Path)
    freeze.add_argument("--prelink", type=Path)
    freeze.add_argument("--cache", type=Path)
    freeze.add_argument("--bundle", type=Path)
    freeze.add_argument("--controls", type=Path)
    freeze.add_argument("--b0", type=Path)
    freeze.add_argument("--reserve", type=Path)
    freeze.add_argument("--observation-check", type=Path)

    run = sub.add_parser("run")
    for name in ("matrix", "work", "prelink", "cache", "session"):
        run.add_argument("--" + name, type=Path, required=True)
    run.add_argument("--controls", type=Path, required=True)
    run.add_argument("--b0", type=Path, required=True)
    run.add_argument("--reserve", type=Path, required=True)
    run.add_argument("--observation-check", type=Path)
    run.add_argument("--checklist", type=Path)
    run.add_argument("--receipt", type=Path)
    run.add_argument("--project-base-sha")
    run.add_argument("--experiment-commit")

    aux_parser = sub.add_parser("aux")
    aux_parser.add_argument("--purpose", required=True)
    aux_parser.add_argument("--out", type=Path, required=True)
    aux_parser.add_argument("--controls", type=Path)
    aux_parser.add_argument("--bundle", type=Path)
    aux_parser.add_argument("--reserve", type=Path)
    aux_parser.add_argument("--work", type=Path)
    aux_parser.add_argument("--prelink", type=Path)
    aux_parser.add_argument("--cache", type=Path)
    aux_parser.add_argument("--reference-session", action="append", type=Path)
    aux_parser.add_argument("--stage", action="append")
    aux_parser.add_argument("--after-entry")
    aux_parser.add_argument("--row")
    aux_parser.add_argument("--early-amfi", action="store_true")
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
        if args.group == "callsites":
            require(args.out is not None, "--out required for callsites freeze")
            require(args.out.parent.is_dir(), "output directory missing")
            for name in ("work", "prelink", "cache", "controls", "b0", "reserve"):
                require(
                    getattr(args, name) is not None,
                    f"callsites evaluation requires --{name}",
                )
            contexts = private_bundles(args.controls, args.b0, args.reserve)
            resolved = _private_resolve(args.work, args.prelink, args.cache, contexts)
            with _launch_environment(args.work):
                prepared = _prepare_roles(contexts, resolved, args.work)
            record = _callsites_record(contexts, resolved, prepared)
            atomic_write_json(args.out, record)
            return EXIT_OK
        if args.group == "matrix":
            if args.observation_check is None:
                raise RefusedError(
                    "observation-unverified",
                    "matrix freeze requires --observation-check",
                )
            require(args.out is not None, "--out required for matrix freeze")
            require(args.out.parent.is_dir(), "output directory missing")
            require(not args.out.exists(), "output already exists")
            require(
                args.after_entry_short is not None,
                "--after-entry-short required for the matrix",
            )
            ms = round(args.after_entry_short * 1000)
            require(
                SHORT_MS_MIN <= ms <= SHORT_MS_MAX,
                "short limit must be 1 to 1000 milliseconds",
            )
            record = load_observation_check(args.observation_check)
            for name in ("work", "prelink", "cache", "controls", "b0", "reserve"):
                require(
                    getattr(args, name) is not None,
                    f"matrix binding requires --{name}",
                )
            contexts = private_bundles(args.controls, args.b0, args.reserve)
            _require_published_controls(contexts["controls"])
            resolved = _private_resolve(args.work, args.prelink, args.cache, contexts)
            with _launch_environment(args.work):
                prepared = _prepare_roles(contexts, resolved, args.work)
            callsites = {
                role: item["sites"]["callsites_sha256"]
                for role, item in resolved.items()
            }
            observations = {
                role: item["observation_sha256"] for role, item in prepared.items()
            }
            controls = prepared.get("controls")
            if not isinstance(controls, dict):
                raise RefusedError(
                    "observation-incomplete", "controls observation set missing"
                )
            expected = {
                "experiment_commit": _git_head(),
                "qemu_version": PUBLISHED["qemu"],
                "bundle": {
                    "role": "controls",
                    "member_sha256": contexts["controls"]["member_sha256"],
                    "collection_sha256": contexts["controls"]["collection_sha256"],
                    "manifest_sha256": contexts["controls"]["manifest_sha256"],
                },
            }
            problems = _observation_problems(
                record, None, controls.get("arms"), expected
            )
            if problems:
                raise RefusedError("observation-unverified", problems[0])
            binding = {
                "check_record_sha256": record["check_record_sha256"],
                "arm_digests": {
                    arm: _arm_digest(controls.get("arms"), arm)
                    for arm in OBSERVATION_ARMS
                },
            }
            matrix = freeze_matrix(
                ms,
                callsites=callsites,
                observations=observations,
                observation_check=binding,
            )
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
        if args.checklist is None:
            return _private_aux(args, target)
        require(target, "aux requires an entry")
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
        if args.observation_check is None:
            raise RefusedError(
                "observation-unverified", "run requires --observation-check"
            )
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
    expected_experiment = args.experiment_commit or _git_head() or "0" * 40
    checklist, receipt = _private_default_inputs(args.work, args.prelink, args.cache)
    admission = private_preflight(
        args.work, args.prelink, args.cache, checklist, receipt, None
    )
    if admission["decision"] != "admitted":
        _private_session_refusal(args.session, admission, admission["reason"])
        return EXIT_NOT_RUN
    contexts = resolved = observation = matrix = None
    try:
        contexts = private_bundles(args.controls, args.b0, args.reserve)
        _require_published_controls(contexts["controls"])
        resolved = _private_resolve(args.work, args.prelink, args.cache, contexts)
        with _launch_environment(args.work):
            observation = _prepare_roles(contexts, resolved, args.work)
        record = load_observation_check(args.observation_check)
        expected = {
            "experiment_commit": expected_experiment,
            "qemu_version": PUBLISHED["qemu"],
            "bundle": {
                "role": "controls",
                "member_sha256": contexts["controls"]["member_sha256"],
                "collection_sha256": contexts["controls"]["collection_sha256"],
                "manifest_sha256": contexts["controls"]["manifest_sha256"],
            },
        }
        matrix = _load_json_arg(args.matrix, "matrix")
        binding = matrix.get("observation_check") if isinstance(matrix, dict) else None
        if binding is None:
            raise RefusedError(
                "observation-unverified", "matrix has no observation binding"
            )
        controls = (
            observation.get("controls") if isinstance(observation, dict) else None
        )
        arms = controls.get("arms") if isinstance(controls, dict) else None
        problems = _observation_problems(record, binding, arms, expected)
        if problems:
            raise RefusedError("observation-unverified", problems[0])
        for row in matrix.get("rows") or []:
            if not isinstance(row, dict):
                raise RefusedError("observation-set-mismatch", "invalid row")
            role = row.get("bundle_role")
            digest = _arm_digest(
                ((observation.get(role) or {}).get("arms") or {})
                if isinstance(observation.get(role), dict)
                else {},
                "C",
            )
            if not isinstance(digest, str) or row.get("observation_sha256") != digest:
                raise RefusedError(
                    "observation-set-mismatch",
                    "row observation digest: " + str(row.get("row_id")),
                )
        for role, prepared in observation.items():
            if not isinstance(prepared, dict) or not isinstance(
                resolved.get(role), dict
            ):
                raise RefusedError("observation-incomplete", "prepared role missing")
            resolved[role]["observed_points"] = list(prepared["observed_points"])
            resolved[role]["observation_sha256"] = prepared["observation_sha256"]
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
    bundles = {
        role: {
            "member_sha256": context["member_sha256"],
            "collection_sha256": context["collection_sha256"],
            "manifest_sha256": context["manifest_sha256"],
        }
        for role, context in contexts.items()
    }
    with _launch_environment(args.work):
        record = run_session(
            matrix,
            bundles,
            _private_roots(args.work, args.prelink, args.cache),
            args.session,
            receipt,
            checklist,
            {"resolved_roles": resolved},
            _private_row_launcher(contexts, resolved, observation, args.work),
            project_base_sha=args.project_base_sha or _git_head() or "0" * 40,
            experiment_commit=expected_experiment,
        )
    return record["exit_code"]


def _aux_entry_main(entry, arguments, on_launch=None):
    """Call one allowlisted legacy entry in-process with its own arguments."""
    import inspect

    if entry == "image4_boot.py":
        import image4_boot as module
    elif entry == "trustcache_boot.py":
        import trustcache_boot as module
    else:
        raise UsageError("entry not allowed for aux")
    parameters = inspect.signature(module.main).parameters
    accepts = "on_launch" in parameters or any(
        item.kind is inspect.Parameter.VAR_KEYWORD for item in parameters.values()
    )
    if on_launch is not None and accepts:
        code = module.main(list(arguments), on_launch=on_launch)
    else:
        code = module.main(list(arguments))
    return EXIT_OK if code is None else int(code)


def _aux_entry_planned(arguments):
    """Planned launches for a legacy entry: one per profile stage it boots."""
    stages = [
        arguments[index + 1]
        for index, item in enumerate(arguments[:-1])
        if item == "--stage"
    ]
    if stages:
        return len(stages)
    return 2 if "--early-amfi" in arguments else 6


def _aux_short_ms(arguments):
    value = _argument_value(arguments, "--after-entry")
    if value is None:
        return SHORT_MS_MIN
    try:
        seconds = float(value)
    except ValueError:
        raise UsageError("invalid after-entry limit") from None
    return round(seconds * 1000)


def _aux_row(row_id, role, stage, after_ms, observer):
    template = next(item for item in P1_MATRIX_ROWS if item["row_id"] == row_id)
    return {
        **template,
        "bundle_role": role,
        "stage": stage,
        "observer": observer,
        "limits": {"total_ms": DEFAULT_TOTAL_MS, "after_entry_ms": after_ms},
    }


def _aux_launcher(purpose, target, work, contexts, resolved, observation):
    """Build the aux launcher for the private host.

    ``legacy-smoke`` and ``rebuild`` call the allowlisted legacy entry in
    process exactly once and count the real experiment launches through the
    launch callback the entry installs.  ``calibration`` and ``diagnostic``
    launch one frozen bundle row through the same ``linked_boot.launch`` path
    as the matrix.
    """
    if purpose in ("legacy-smoke", "rebuild"):
        arguments = list(target[1:])

        def entry_launcher(request):
            runs_dir = Path(request["out_dir"]) / "runs"
            reported = []

            def on_launch(event, info):
                del info
                if event == "about-to-launch":
                    run_id = str(uuid.uuid4())
                    stamp = utc_now()
                    reported.append(
                        {
                            "run_id": run_id,
                            "started_at": stamp,
                            "finished_at": None,
                        }
                    )
                    atomic_write_json(
                        runs_dir / f"{run_id}.started.json",
                        {
                            "schema_version": SCHEMA_VERSION,
                            "kind": "aux_launch_started",
                            "run_id": run_id,
                            "purpose": purpose,
                            "ordinal": len(reported),
                            "entry": target[0],
                            "started_at": stamp,
                            "matrix": False,
                        },
                    )
                elif (
                    event == "finished"
                    and reported
                    and reported[-1]["finished_at"] is None
                ):
                    reported[-1]["finished_at"] = utc_now()

            try:
                code = _aux_entry_main(target[0], arguments, on_launch=on_launch)
            except ValueError as exc:
                reason = str(exc).split(":", 1)[0].strip()
                if not reported and reason in ADMISSION_REASONS:
                    raise RefusedError(reason, str(exc)) from None
                raise
            return {
                "exit_code": code,
                "actual_launches": len(reported),
                "launches": reported,
            }

        return entry_launcher
    if purpose == "calibration":
        stage = _argument_value(target, "--stage") or "model"
        after_ms = _aux_short_ms(target)
        row = _aux_row("b0-model-short", "B0", stage, after_ms, "trace")
    elif purpose == "diagnostic":
        name = _argument_value(target, "--row") or "b0-model"
        after_ms = _aux_short_ms(target) if "--after-entry" in target else 0
        if after_ms <= 0:
            after_ms = DEFAULT_AFTER_ENTRY_MS
        if name == "rsv-model":
            row = _aux_row("rsv-model", "reserve", "model", after_ms, "gdbstub")
        else:
            row = _aux_row("b0-model", "B0", "model", after_ms, "gdbstub")
    else:
        raise UsageError("unsupported aux purpose")
    role = row["bundle_role"]
    if not isinstance(contexts, dict) or not isinstance(resolved, dict):
        raise RefusedError("bundle-invalid", "aux launch requires the frozen bundles")
    launch_row = _private_row_launcher(contexts, resolved, observation, work)

    def row_launcher(request):
        evidence = launch_row(row, {"role": role})
        classification = be.classify_run(
            evidence["frames"],
            evidence["fault"],
            evidence["panic"],
            resolved[role]["sites"],
            evidence["status"],
            rules=resolved[role]["rules"],
            abi=resolved[role]["abi"],
            row=row,
        )
        observation_record = {
            "schema_version": SCHEMA_VERSION,
            "kind": "aux_observation",
            "purpose": purpose,
            "ordinal": request["ordinal"],
            "run_id": request["run_id"],
            "row_id": row["row_id"],
            "bundle_role": role,
            "stage": row["stage"],
            "observer": row["observer"],
            "limits": row["limits"],
            "phase": classification["phase"],
            "load_state": classification["load_state"],
            "stop": classification["stop"],
            "calls": classification["calls"],
            "row_complete": classification["row_complete"],
            "incomplete_reason": classification["incomplete_reason"],
            "coverage": be.run_coverage(
                {
                    "matrix": True,
                    "evidence_status": classification["evidence_status"],
                    "row_complete": classification["row_complete"],
                    "conflict_reasons": classification.get("conflict_reasons") or [],
                    "calls": classification["calls"],
                    "stop": classification["stop"],
                    "phase": classification["phase"],
                }
            ),
            "private": evidence["private"],
        }
        folder = Path(request["out_dir"]) / "observations"
        folder.mkdir(exist_ok=True)
        atomic_write_json(folder / f"{request['run_id']}.json", observation_record)
        entered = bool(evidence["status"].get("entered_kernel"))
        after_entry = classification["phase"] == "after-entry"
        if purpose == "calibration":
            good = (
                entered
                and after_entry
                and (
                    classification["stop"]["outcome"] == "timeout"
                    or classification["row_complete"] is True
                )
            )
        else:
            good = entered and after_entry
        return {"exit_code": EXIT_OK if good else EXIT_INCOMPLETE}

    return row_launcher


def _aux_option(args, target, name, default=None):
    value = getattr(args, name, None)
    if value is not None:
        return value
    found = _argument_value(target, "--" + name)
    return found if found is not None else default


def _aux_target(args, target):
    """The legacy entry argv, rebuilt from the parsed options when omitted."""
    if target:
        return list(target)
    built = ["image4_boot.py"]
    for stage in getattr(args, "stage", None) or []:
        built += ["--stage", stage]
    after = getattr(args, "after_entry", None)
    if after is not None:
        built += ["--after-entry", after]
    row = getattr(args, "row", None)
    if row is not None:
        built += ["--row", row]
    if getattr(args, "early_amfi", False):
        built += ["--early-amfi"]
    return built


def _private_aux(args, target):
    purpose = args.purpose
    if purpose not in AUX_PURPOSES:
        raise UsageError("unsupported aux purpose")
    if purpose == "observation-check":
        return _private_observation_check(args)
    target = _aux_target(args, target)
    entry = target[0]
    if entry not in AUX_ENTRIES:
        raise UsageError("entry not allowed for aux")
    arguments = list(target[1:])
    if args.planned_launches is not None:
        planned = args.planned_launches
    elif purpose == "legacy-smoke":
        planned = _aux_entry_planned(arguments)
    else:
        planned = AUX_PLANNED[purpose]
    if purpose == "legacy-smoke":
        derived = _aux_entry_planned(arguments)
        if planned != derived:
            raise UsageError("planned launches differ from the profile stages")
    require(isinstance(planned, int) and planned >= 0, "invalid planned launches")
    if purpose in AUX_MAX_PER_PURPOSE and planned > AUX_MAX_PER_PURPOSE[purpose]:
        raise UsageError("planned launches exceed the purpose limit")
    out_dir = Path(args.out)
    require(out_dir.parent.is_dir(), "output directory missing")
    if out_dir.exists():
        raise UsageError("aux output already exists")
    work = _aux_option(args, target, "work", "out/xnu")
    prelink = _aux_option(args, target, "prelink", "out/extension-review/prelink")
    cache = _aux_option(
        args, target, "cache", "out/pairing-0.21/verify/vma2/kernelcache.decompressed"
    )
    checklist, receipt = _private_default_inputs(work, prelink, cache)
    admission = private_preflight(work, prelink, cache, checklist, receipt, None)
    reason = None
    contexts = resolved = observation = None
    if admission["decision"] != "admitted":
        reason = admission["reason"]
    elif purpose in ("calibration", "diagnostic"):
        controls = _aux_option(args, target, "controls", DEFAULT_CONTROLS)
        if purpose == "calibration":
            role = "B0"
        else:
            role = (
                "reserve" if _argument_value(target, "--row") == "rsv-model" else "B0"
            )
        bundle = _aux_option(
            args,
            target,
            "bundle" if role == "B0" else "reserve",
            "results/p1/" + role,
        )
        try:
            probe_source = load_bundle_context(controls)
            contexts = {role: load_bundle_context(bundle)}
            resolved = _private_resolve(
                work, prelink, cache, contexts, probe_context=probe_source
            )
            with _launch_environment(work):
                observation = _prepare_roles(contexts, resolved, work)
            for role_name, prepared in observation.items():
                resolved[role_name]["observed_points"] = list(
                    prepared["observed_points"]
                )
                resolved[role_name]["observation_sha256"] = prepared[
                    "observation_sha256"
                ]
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
            "args": arguments,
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
    launcher = _aux_launcher(purpose, target, work, contexts, resolved, observation)
    with _launch_environment(work):
        record = aux(
            purpose,
            entry,
            arguments,
            out_dir,
            _private_roots(work, prelink, cache),
            receipt,
            checklist,
            launcher,
            planned_launches=planned,
        )
    return record["exit_code"]


def _private_observation_check(args):
    """Fixed six-launch observation-neutrality control (BR-13)."""
    out_dir = Path(args.out)
    require(out_dir.parent.is_dir(), "output directory missing")
    if out_dir.exists():
        raise UsageError("aux output already exists")
    reference = list(getattr(args, "reference_session", None) or [])
    if len(reference) != 2:
        raise UsageError("observation-check requires two --reference-session")
    work = _aux_option(args, [], "work", "out/xnu")
    prelink = _aux_option(args, [], "prelink", "out/extension-review/prelink")
    cache = _aux_option(
        args, [], "cache", "out/pairing-0.21/verify/vma2/kernelcache.decompressed"
    )
    controls = _aux_option(args, [], "controls", DEFAULT_CONTROLS)
    checklist, receipt = _private_default_inputs(work, prelink, cache)
    admission = private_preflight(work, prelink, cache, checklist, receipt, None)
    reason = None
    contexts = resolved = prepared = None
    if admission["decision"] != "admitted":
        reason = admission["reason"]
    else:
        try:
            contexts = {"controls": load_bundle_context(controls)}
            resolved = _private_resolve(work, prelink, cache, contexts)
            with _launch_environment(work):
                prepared = _prepare_roles(contexts, resolved, work)
            for role, item in prepared.items():
                resolved[role]["observed_points"] = list(item["observed_points"])
                resolved[role]["observation_sha256"] = item["observation_sha256"]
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
            "purpose": "observation-check",
            "entry": "image4_boot.py",
            "args": [],
            "status": "not-run",
            "reason": reason,
            "exit_code": EXIT_NOT_RUN,
            "planned_launches": OBSERVATION_CHECK_LAUNCHES,
            "actual_launches": 0,
            "matrix": False,
            "launches": [],
        }
        atomic_write_json(out_dir / "admission.json", admission)
        atomic_write_json(out_dir / "aux.json", record)
        return EXIT_NOT_RUN
    arms = prepared["controls"]["arms"]
    template = next(item for item in P1_MATRIX_ROWS if item["row_id"] == "ctl-base")
    row_spec = freeze_row(
        template,
        None,
        resolved["controls"]["sites"].get("callsites_sha256"),
        prepared["controls"]["observation_sha256"],
    )
    reference_sequences = r4_reference_sequences(reference)
    keep = _r4_projection_points(arms["C"]["points"])
    c_sequences = []
    launches = []
    starts = []
    out_dir.mkdir(parents=True)
    runs_dir = out_dir / "runs"
    runs_dir.mkdir()
    atomic_write_json(out_dir / "admission.json", admission)
    with _launch_environment(work):
        for ordinal, arm in enumerate(OBSERVATION_CHECK_ORDER, start=1):
            run_id = str(uuid.uuid4())
            started_at = utc_now()
            started = {
                "schema_version": SCHEMA_VERSION,
                "kind": "aux_launch_started",
                "run_id": run_id,
                "purpose": "observation-check",
                "ordinal": ordinal,
                "entry": "ctl-base",
                "arm": arm,
                "started_at": started_at,
                "matrix": False,
            }
            atomic_write_json(runs_dir / f"{run_id}.started.json", started)
            watch = watch_for_arm(arms, arm, prepared["controls"]["addresses"])
            observation = {
                "controls": {
                    "sy": prepared["controls"]["sy"],
                    "mapping": prepared["controls"]["mapping"],
                    "watch": watch,
                    "observed_points": sorted(
                        entry["offset_rel"] for entry in arms[arm]["points"]
                    ),
                }
            }
            launcher = _private_row_launcher(contexts, resolved, observation, work)
            evidence = launcher(row_spec, {"role": "controls"})
            classification = be.classify_run(
                evidence["frames"],
                evidence["fault"],
                evidence["panic"],
                resolved["controls"]["sites"],
                evidence["status"],
                rules=resolved["controls"]["rules"],
                abi=resolved["controls"]["abi"],
                row=row_spec,
            )
            sequence = projection_sequence(evidence.get("full_frames"), keep)
            if arm == "C":
                c_sequences.append(sequence)
            projection = projection_sequence(
                evidence.get("full_frames"), arms["A"]["points"]
            )
            parsed_trace = evidence.get("trace_parsed") is True
            hits = [
                {
                    "name": entry["name"],
                    "offset_rel": entry["offset_rel"],
                    "count": (
                        next(
                            (
                                item["count"]
                                for item in evidence.get("hits") or []
                                if item["offset_rel"] == entry["offset_rel"]
                                and item["name"] == entry["name"]
                            ),
                            0,
                        )
                        if parsed_trace
                        else "not-observed"
                    ),
                }
                for entry in arms[arm]["points"]
            ]
            probe_entries = [
                entry
                for entry in arms[arm]["points"]
                if entry["name"] == be.PROBE_POINT_NAME
            ]
            if arm == "A" or not probe_entries:
                probe_hits = "not-observed" if arm == "A" else None
            elif parsed_trace:
                probe_hits = next(
                    (
                        item["count"]
                        for item in hits
                        if item["offset_rel"] == probe_entries[0]["offset_rel"]
                        and isinstance(item["count"], int)
                    ),
                    0,
                )
            else:
                probe_hits = None
            actual_points = observation_set_from_watch(watch, prepared["controls"])
            actual_digest = None
            if actual_points is not None:
                try:
                    actual_digest = be.observation_digest(actual_points)
                except (TypeError, ValueError):
                    actual_digest = None
            arm_digest = arms[arm]["observation_sha256"]
            panic = (
                evidence.get("panic") if isinstance(evidence.get("panic"), dict) else {}
            )
            stop = classification["stop"]
            private = evidence.get("private") or {}
            missing = [
                key
                for key in ("process_launch_id", "seed_sha256", "trace_sha256")
                if not (isinstance(private.get(key), str) and private.get(key))
            ]
            reasons = []
            if evidence.get("trace_parsed") is not True:
                reasons.append("trace-truncated")
            if evidence["status"].get("finished") is not True:
                reasons.append("terminal-record-missing")
            if missing:
                reasons.append("private-id-missing")
            if arm != "A" and not isinstance(probe_hits, int):
                reasons.append("probe-count-missing")
            if actual_digest != arm_digest:
                reasons.append("observation-digest-mismatch")
            record = {
                "ordinal": ordinal,
                "arm": arm,
                "run_id": run_id,
                "started_at": started_at,
                "finished_at": utc_now(),
                "observation_sha256": actual_digest,
                "stop": _public_stop(stop),
                "panic_frame": panic.get("frame"),
                "expected_stop": bool(
                    panic.get("frame") == "panic_npx"
                    and stop.get("outcome") == "rejected"
                    and stop.get("category") == "missing-product"
                ),
                "sequence_sha256": be.canonical_digest(projection),
                "projection_sha256": be.canonical_digest(projection),
                "own_sequence_sha256": be.canonical_digest(
                    projection_sequence(
                        evidence.get("full_frames"), arms[arm]["points"]
                    )
                ),
                "projection": projection,
                "probe_hits": probe_hits,
                "hits": hits,
                "private_id_missing": missing,
                "incomplete_reasons": reasons,
                "complete": not reasons,
                "row_complete": bool(classification["row_complete"]),
            }
            if arm == "C":
                # BR-13: the historical-caliber projection evidence of one C
                # launch, kept so the shared verifier can recompute it and
                # compare it with each implementation r4 reference.
                record["r4_projection"] = [list(item) for item in sequence]
                record["r4_projection_sha256"] = be.canonical_digest(sequence)
            launches.append(record)
            folder = out_dir / "observations"
            folder.mkdir(exist_ok=True)
            atomic_write_json(folder / f"{run_id}.json", record)
            aux_record = aux_launch_record(
                "observation-check",
                OBSERVATION_CHECK_LAUNCHES,
                ordinal,
                "ctl-base",
                0 if not reasons else EXIT_INCOMPLETE,
                started_at,
                record["finished_at"],
            )
            aux_record["run_id"] = run_id
            aux_record["arm"] = arm
            atomic_write_json(runs_dir / f"{run_id}.json", aux_record)
            starts.append(aux_record)
    matches = r4_matches(reference_sequences, c_sequences)
    bundle = {
        "role": "controls",
        "member_sha256": contexts["controls"]["member_sha256"],
        "collection_sha256": contexts["controls"]["collection_sha256"],
        "manifest_sha256": contexts["controls"]["manifest_sha256"],
    }
    check = build_observation_check(
        arms,
        launches,
        reference_sequences,
        matches,
        experiment_commit=_git_head() or "0" * 40,
        bundle=bundle,
        qemu_version=PUBLISHED["qemu"],
    )
    atomic_write_json(out_dir / "observation_check.json", check)
    record = {
        "schema_version": SCHEMA_VERSION,
        "kind": "aux",
        "purpose": "observation-check",
        "entry": "ctl-base",
        "args": [],
        "status": "ok" if check["exit_code"] == EXIT_OK else "incomplete",
        "reason": None if check["verdict"] == "neutral" else check["verdict"],
        "exit_code": check["exit_code"],
        "planned_launches": OBSERVATION_CHECK_LAUNCHES,
        "actual_launches": len(launches),
        "started_at": starts[0]["started_at"] if starts else None,
        "finished_at": utc_now(),
        "matrix": False,
        "launches": starts,
        "verdict": check["verdict"],
        "concurrent_reasons": check["concurrent_reasons"],
        "check_record_sha256": check["check_record_sha256"],
    }
    atomic_write_json(out_dir / "aux.json", record)
    return record["exit_code"]


def _missing_launcher(request):
    raise RuntimeError("aux launcher unavailable: " + str(request.get("purpose")))


if __name__ == "__main__":
    sys.exit(main())
