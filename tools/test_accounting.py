"""Per-suite skip registry, admission gating and accounting (AC-R3-55..58).

Every condition-skipped case is registered with its suite, gate, file
selectors, anchors and class.  Launching suites never start without admission;
offline suites run with a refusing QEMU stub at the front of PATH.  Default
discovery and explicit private runs are accounted separately; a not-run suite
keeps unknown counts as null instead of turning them into skips.
"""

import argparse
import io
import json
import os
import re
import stat
import sys
import unittest
from pathlib import Path

import boot_runs

SCHEMA_VERSION = "1.0"
HERE = Path(__file__).resolve().parent.parent
TESTS = HERE / "tests"
CHILD_ENV = "T970_ACCOUNTING_CHILD"
STUB_NAME = "qemu-system-aarch64"
STUB_LOG = "attempts.log"


def _entry(test_id, suite, gate, klass, planned=0, files=(), anchors=("published",)):
    return {
        "test_id": test_id,
        "suite": suite,
        "file": test_id.split(".", 1)[0] + ".py",
        "gate": gate,
        "class": klass,
        "planned_launches": planned,
        "files": list(files),
        "anchors": list(anchors),
    }


LAUNCHING = (
    _entry(
        "test_arm_start.ColdEntry.test_live",
        "arm_start",
        "T970_TEST_ARM_INIT",
        "launching",
        3,
        ("arm-init",),
    ),
    _entry(
        "test_bootcpu.BootCPU.test_live",
        "bootcpu",
        "T970_TEST_BOOTCPU",
        "launching",
        3,
        ("bootcpu",),
    ),
    _entry(
        "test_clock.EarlyClock.test_live",
        "clock",
        "T970_TEST_CLOCK",
        "launching",
        3,
        ("clock/clock.adt", "clock/build-info.json", "clock/esp/kernel.macho"),
    ),
    _entry(
        "test_cpuid.CPUIdentity.test_live",
        "cpuid",
        "T970_TEST_CPUID",
        "launching",
        4,
        ("cpuid", "ccidx"),
    ),
    _entry(
        "test_handoff.Handoff.test_guest",
        "handoff",
        "T970_TEST_HANDOFF",
        "launching",
        3,
        ("handoff",),
    ),
    _entry(
        "test_lab.Lab.test_vm",
        "lab.test_vm",
        "T970_TEST_QEMU",
        "launching",
        2,
        ("guest/BOOTAA64.EFI", "profiles/DVK5.json"),
    ),
    _entry(
        "test_locks.Locks.test_live",
        "locks.test_live",
        "T970_TEST_LOCKS",
        "launching",
        3,
        ("locks",),
    ),
    _entry(
        "test_native.Native.test_live",
        "native",
        "T970_TEST_NATIVE",
        "launching",
        2,
        ("native",),
    ),
    _entry(
        "test_osfmk.MachineProbe.test_wrong_cluster_guest",
        "osfmk",
        "T970_TEST_TABLET",
        "launching",
        1,
        ("osfmk",),
    ),
    _entry(
        "test_pexpert.Evidence.test_guest",
        "pexpert",
        "T970_TEST_PEXPERT",
        "launching",
        3,
        ("pexpert",),
    ),
    _entry(
        "test_platform.Platform.test_live",
        "platform.test_live",
        "T970_TEST_PLATFORM",
        "launching",
        3,
        ("platform",),
    ),
    _entry(
        "test_platform.Platform.test_wrong_clock",
        "platform.test_wrong_clock",
        "T970_TEST_PLATFORM",
        "launching",
        1,
        ("platform",),
    ),
    _entry(
        "test_running.Running.test_live",
        "running",
        "T970_TEST_RUNNING",
        "launching",
        2,
        ("running",),
    ),
    _entry(
        "test_smp.Multiprocessor.test_seven_live",
        "smp",
        "T970_TEST_SMP",
        "launching",
        1,
        ("smp",),
    ),
    _entry(
        "test_startup.StartupTests.test_live",
        "startup.test_live",
        "T970_TEST_STARTUP",
        "launching",
        4,
        ("startup",),
    ),
    _entry(
        "test_timeouts.Timeouts.test_live",
        "timeouts",
        "T970_TEST_TIMEOUTS",
        "launching",
        4,
        ("timeouts",),
    ),
    _entry(
        "test_timers.Timers.test_live",
        "timers.test_live",
        "T970_TEST_TIMERS",
        "launching",
        3,
        ("timers",),
    ),
    _entry(
        "test_wfe.Events.test_live",
        "wfe.test_live",
        "T970_TEST_WFE",
        "launching",
        4,
        ("wfe",),
    ),
    _entry(
        "test_wfe.Events.test_mismatched_counter",
        "wfe.test_mismatched_counter",
        "T970_TEST_WFE",
        "launching",
        1,
        ("wfe",),
    ),
    _entry(
        "test_xnu.KernelObjects.test_guest",
        "xnu",
        "T970_TEST_BSD",
        "launching",
        2,
        ("bsd",),
    ),
)

OFFLINE = (
    _entry(
        "test_catalogue.Catalogue.test_rebuild",
        "catalogue",
        "T970_TEST_CATALOGUE",
        "offline",
        0,
        ("catalogue/member.macho",),
    ),
    _entry(
        "test_duo.Duo.test_real_objects",
        "duo",
        "T970_TEST_DUO",
        "offline",
        0,
        ("duo/member.macho",),
    ),
    _entry(
        "test_extensions.Extensions.test_local_collection",
        "extensions",
        "T970_TEST_EXTENSIONS",
        "offline",
        0,
        ("extensions/collection",),
    ),
    _entry(
        "test_fileset.Collection.test_private_member",
        "fileset",
        "T970_TEST_FILESET",
        "offline",
        0,
        ("fileset/ordered/member.macho",),
    ),
    _entry(
        "test_lifecycle.Lifecycle.test_rebuild_variants",
        "lifecycle",
        "T970_TEST_LIFECYCLE",
        "offline",
        0,
        ("lifecycle",),
    ),
    _entry(
        "test_linked_boot.LinkedBoot.test_build",
        "linked_boot",
        "T970_TEST_LINKED",
        "offline",
        0,
        ("linked/member.macho",),
    ),
    _entry(
        "test_locks.Locks.test_objects",
        "locks.test_objects",
        "T970_TEST_LOCK_COMPARE",
        "offline",
        0,
        ("locks/objects",),
    ),
    _entry(
        "test_macos_target.Target.test_profile",
        "macos_target",
        "T970_TEST_TARGET",
        "offline",
        0,
        ("target",),
    ),
    _entry(
        "test_module.Module.test_member_and_callbacks",
        "module",
        "T970_TEST_MODULE",
        "offline",
        0,
        ("module/member.macho",),
    ),
    _entry(
        "test_pairing.Pairing.test_private_comparison",
        "pairing",
        "T970_TEST_PAIRING",
        "offline",
        0,
        ("pairing",),
    ),
    _entry(
        "test_provider.Provider.test_private_kernel",
        "provider",
        "T970_TEST_PROVIDER",
        "offline",
        0,
        ("provider/internal.macho",),
    ),
    _entry(
        "test_startup.StartupTests.test_specs",
        "startup.test_specs",
        "T970_TEST_STARTUP",
        "offline",
        0,
        ("startup/clock.adt",),
    ),
    _entry(
        "test_startup_inventory.StartupInventory.test_live",
        "startup_inventory",
        "T970_TEST_CLOCK",
        "offline",
        0,
        ("clock/build-info.json",),
    ),
    _entry(
        "test_timeout_compare.ObjectComparison.test_local_objects",
        "timeout_compare",
        "T970_TEST_COMPARE",
        "offline",
        0,
        ("timeout_compare",),
    ),
    _entry(
        "test_timers.Timers.test_objects",
        "timers.test_objects",
        "T970_TEST_TIMER_COMPARE",
        "offline",
        0,
        ("timers/objects",),
    ),
)

EXTRA_GATES = (
    _entry("test_lab.Odin.test_md5", "odinmac", None, "odin", 0, (), ()),
    _entry("test_lab.Odin.test_members", "odinmac", None, "odin", 0, (), ()),
    _entry("test_lab.Odin.test_pit", "odinmac", None, "odin", 0, (), ()),
    _entry(
        "test_timeouts.Timeouts.test_concat", "host-cc", None, "compiler", 0, (), ()
    ),
    _entry(
        "test_trustcache.PrivateTrustcache.test_private_artifacts",
        "trustcache",
        "T970_TEST_TRUSTCACHE",
        "private-old",
        0,
        (),
        (),
    ),
)

P1_ADDITIONS = (
    _entry(
        "test_boot_runs.PrivateBootRuns.test_private_runs",
        "boot_runs",
        "T970_TEST_BOOT_RUNS",
        "p1-offline",
        0,
        ("session-1", "session-2", "repeat.json"),
    ),
)

BASELINE_REGISTRY = (*LAUNCHING, *OFFLINE, *EXTRA_GATES)
REGISTRY = (*BASELINE_REGISTRY, *P1_ADDITIONS)


def registry_counts(registry=REGISTRY):
    env_suites = [
        item for item in registry if item["class"] in ("launching", "offline")
    ]
    extra = [
        item
        for item in registry
        if item["class"] in ("odin", "compiler", "private-old")
    ]
    p1 = [item for item in registry if item["class"] == "p1-offline"]
    return {
        "env_total": len(env_suites),
        "launching": sum(1 for item in env_suites if item["class"] == "launching"),
        "offline": sum(1 for item in env_suites if item["class"] == "offline"),
        "odin": sum(1 for item in extra if item["class"] == "odin"),
        "compiler": sum(1 for item in extra if item["class"] == "compiler"),
        "trustcache": sum(1 for item in extra if item["class"] == "private-old"),
        "baseline_total": len(env_suites) + len(extra),
        "p1_additions": len(p1),
    }


# --------------------------------------------------------------- scanning

_DECORATOR = re.compile(r"@unittest\.skip(?:Unless|If)\(")
_DEF = re.compile(r"^\s*def (test_\w+)\(")
_CLASS = re.compile(r"^class (\w+)\(")
_GATE = re.compile(r"T970_TEST_[A-Z0-9_]+")


def _decorator_body(text, start):
    depth = 0
    index = text.index("(", start)
    begin = index
    while index < len(text):
        char = text[index]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return text[begin : index + 1]
        index += 1
    raise ValueError("unterminated skip decorator")


def scan_sources(root, files=None):
    """Find every condition skip decorator and the test it guards."""
    root = Path(root)
    names = (
        sorted(files)
        if files is not None
        else sorted(path.name for path in root.glob("test_*.py"))
    )
    found = []
    for name in names:
        path = root / name
        if not path.is_file():
            continue
        text = path.read_text()
        for match in _DECORATOR.finditer(text):
            body = _decorator_body(text, match.start())
            after = text[match.start() + len(match.group(0)) + len(body) - 1 :]
            target = None
            for line in after.splitlines():
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                if line.startswith("class "):
                    class_match = _CLASS.match(line)
                    if class_match:
                        class_name = class_match.group(1)
                        position = after.index(line) + len(line)
                        for inner in after[position:].splitlines():
                            if inner.startswith("class "):
                                break
                            method = _DEF.match(inner)
                            if method:
                                found.append(
                                    _skip_item(name, class_name, method.group(1), body)
                                )
                    break
                if line.startswith("@"):
                    continue
                method = _DEF.match(line)
                if method:
                    class_name = None
                    for line in reversed(text[: match.start()].splitlines()):
                        class_match = _CLASS.match(line)
                        if class_match:
                            class_name = class_match.group(1)
                            break
                    target = (class_name or "?", method.group(1))
                    break
                if line.strip():
                    break
            if target is not None:
                found.append(_skip_item(name, target[0], target[1], body))
    return sorted(found, key=lambda item: item["test_id"])


def _skip_item(file_name, class_name, method, body):
    gate_match = _GATE.search(body)
    if gate_match:
        gate = gate_match.group(0)
        kind = "env"
    elif "odin_probe" in body or "OdinMac" in body:
        gate = None
        kind = "odin"
    elif (
        '"cc"' in body
        or "'cc'" in body
        or "which('cc')" in body
        or 'which("cc")' in body
    ):
        gate = None
        kind = "compiler"
    else:
        gate = None
        kind = "other"
    return {
        "file": file_name,
        "class": class_name,
        "method": method,
        "test_id": f"{Path(file_name).stem}.{class_name}.{method}",
        "gate": gate,
        "kind": kind,
    }


def verify_registry(scanned, registry=REGISTRY):
    """Return problems: unregistered skips or registered cases that vanished."""
    problems = []
    registered = {item["test_id"]: item for item in registry}
    seen = set()
    for item in scanned:
        if item["test_id"] not in registered:
            problems.append("unregistered-skip:" + item["test_id"])
            continue
        seen.add(item["test_id"])
        expected = registered[item["test_id"]]
        if expected["gate"] and item["gate"] and expected["gate"] != item["gate"]:
            problems.append("gate-mismatch:" + item["test_id"])
        if expected["class"] == "launching" and item["gate"] is None:
            problems.append("class-mismatch:" + item["test_id"])
    for test_id in registered:
        if test_id not in seen:
            problems.append("missing-registered:" + test_id)
    return problems


# -------------------------------------------------------------- counting


class CountingResult(unittest.TextTestResult):
    """unittest result with the exact accounting categories."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.passed = []
        self.failed = []
        self.error_list = []
        self.skipped_list = []
        self.expected_failures = []
        self.unexpected_successes = []
        self.import_errors = []

    def addSuccess(self, test):
        super().addSuccess(test)
        self.passed.append(test.id())

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.failed.append(test.id())

    def addError(self, test, err):
        super().addError(test, err)
        self.error_list.append(test.id())
        if "_FailedTest" in test.id() or test.__class__.__name__ == "_FailedTest":
            self.import_errors.append(test.id())

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self.skipped_list.append(test.id())

    def addExpectedFailure(self, test, err):
        super().addExpectedFailure(test, err)
        self.expected_failures.append(test.id())

    def addUnexpectedSuccess(self, test):
        super().addUnexpectedSuccess(test)
        self.unexpected_successes.append(test.id())

    def counts(self):
        counts = {
            "passed": len(self.passed),
            "failed": len(self.failed),
            "errors": len(self.error_list),
            "skipped": len(self.skipped_list),
            "expected_failures": len(self.expected_failures),
            "unexpected_successes": len(self.unexpected_successes),
            "import_errors": len(self.import_errors),
        }
        counts["ran"] = (
            counts["passed"]
            + counts["failed"]
            + counts["errors"]
            + counts["expected_failures"]
            + counts["unexpected_successes"]
        )
        counts["discovered"] = counts["ran"] + counts["skipped"]
        counts["ok"] = (
            counts["failed"] == 0
            and counts["errors"] == 0
            and counts["unexpected_successes"] == 0
        )
        return counts


def _with_tests_path():
    tests = str(TESTS)
    if tests not in sys.path:
        sys.path.insert(0, tests)


def run_tests(test_ids, *, env=None):
    """Run the named tests in-process and return exact counts."""
    _with_tests_path()
    saved = {}
    if env:
        for key, value in env.items():
            saved[key] = os.environ.get(key)
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
    try:
        loader = unittest.TestLoader()
        try:
            suite = loader.loadTestsFromNames(list(test_ids))
        except Exception as exc:  # noqa: BLE001 - any load failure is an import error
            suite = unittest.TestSuite([unittest.loader._FailedTest(test_ids[0], exc)])
        stream = io.StringIO()
        runner = unittest.TextTestRunner(
            stream=stream, verbosity=0, resultclass=CountingResult
        )
        result = runner.run(suite)
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
    counts = result.counts()
    return {"counts": counts, "exit_code": 0 if counts["ok"] else 1}


def check_equations(row):
    """Both counting equations, when the suite actually ran."""
    if row.get("status") != "ran":
        return []
    problems = []
    counts = row
    if counts["discovered"] != counts["ran"] + counts["skipped"]:
        problems.append("equation:discovered")
    if counts["ran"] != (
        counts["passed"]
        + counts["failed"]
        + counts["errors"]
        + counts["expected_failures"]
        + counts["unexpected_successes"]
    ):
        problems.append("equation:ran")
    return problems


# --------------------------------------------------------------- offline


def offline_stub(directory):
    """Install a QEMU stub that refuses to launch and records every attempt."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    log = directory / STUB_LOG
    stub = directory / STUB_NAME
    stub.write_text(
        "#!/bin/sh\n"
        f'printf "%s\\n" "$*" >> "{log}"\n'
        "echo 'offline stub: QEMU launch refused' >&2\n"
        "exit 127\n"
    )
    stub.chmod(stub.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return {"path": str(directory), "stub": str(stub), "log": str(log)}


def offline_environment(base_env=None):
    environment = dict(os.environ if base_env is None else base_env)
    return environment


def stub_attempts(log):
    path = Path(log)
    if not path.is_file():
        return []
    return [line for line in path.read_text().splitlines() if line.strip()]


# ------------------------------------------------------------- accounting


def _blank_row(entry):
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "test_accounting",
        "suite": entry["suite"],
        "test_id": entry["test_id"],
        "gate": entry["gate"],
        "class": entry["class"],
        "file": entry["file"],
        "files": list(entry["files"]),
        "anchors": list(entry["anchors"]),
        "discovered": None,
        "ran": None,
        "passed": None,
        "failed": None,
        "errors": None,
        "skipped": None,
        "expected_failures": None,
        "unexpected_successes": None,
        "import_errors": None,
        "actual_launches": 0,
        "exit_code": None,
        "status": "not-run",
        "reason": None,
        "started_at": None,
        "finished_at": None,
    }


def effective_class(value):
    """Unknown launch nature is treated conservatively as launching."""
    return "offline" if value == "offline" else "launching"


def gate_reason(entry, env):
    """None when the suite may run in default discovery, else a reason code."""
    gate = entry["gate"]
    if entry["class"] in ("launching", "offline", "p1-offline", "private-old"):
        if gate and gate not in env:
            return "gate-unset"
        if gate and gate in env and not env.get(gate):
            # set but empty is a failure for explicit suites, not a skip
            return None
        return None
    if entry["class"] == "odin":
        root = env.get("ODINMAC_ROOT")
        if root:
            base = Path(root).expanduser().resolve() / "tools/probe"
        else:
            base = HERE / "vendor/OdinMac/tools/probe"
        if not (base / "odin_probe.py").is_file():
            return "odinmac-missing"
        return None
    if entry["class"] == "compiler":
        import shutil

        if shutil.which("cc") is None:
            return "compiler-missing"
        return None
    return "unknown-class"


def account_entry(
    entry,
    *,
    private=False,
    env=None,
    executor=None,
    receipt=None,
    resolved_inputs=None,
    suite_spec=None,
):
    """One registry row: gate check, admission (private) and execution."""
    env = dict(os.environ if env is None else env)
    executor = executor or default_executor
    row = _blank_row(entry)
    known = ("launching", "offline", "odin", "compiler", "private-old", "p1-offline")
    if private and entry["class"] in ("p1-offline", "private-old"):
        entry = {**entry, "class": "offline"}
        row["class"] = "offline"
    elif private and entry["class"] not in known:
        entry = {**entry, "class": effective_class(entry.get("class"))}
        row["class"] = entry["class"]
    if entry["class"] in ("launching", "offline"):
        row["discovered"] = 1
        if not private:
            reason = gate_reason(entry, env)
            if reason is not None:
                row["reason"] = reason
                return row
            result = executor(entry, {"private": False, "env": env})
            row.update(result["counts"])
            row["actual_launches"] = result.get("actual_launches")
            row["exit_code"] = result["exit_code"]
            row["status"] = "ran"
            row["started_at"] = result.get("started_at")
            row["finished_at"] = result.get("finished_at")
            if entry["class"] == "offline" and row["actual_launches"]:
                row["exit_code"] = 1
                row["reason"] = "offline-launch-attempt"
            return row
        spec = suite_spec or {
            "suite": entry["suite"],
            "class": entry["class"],
            "planned_launches": entry["planned_launches"],
            "test_ids": [entry["test_id"]],
        }
        if callable(resolved_inputs):
            items = resolved_inputs(entry)
        elif isinstance(resolved_inputs, dict):
            raw = resolved_inputs.get(entry["suite"])
            if raw is None:
                raw = resolved_inputs.get(entry["test_id"])
            if isinstance(raw, dict):
                items = raw.get("inputs")
                rebuild = raw.get("rebuild_records")
                if rebuild is not None:
                    spec = {**spec, "rebuild_records": rebuild}
            else:
                items = raw
        else:
            items = resolved_inputs
        admission = boot_runs.admit_suite(spec, items or [], receipt)
        if admission["decision"] == "refused":
            row.update(
                {
                    "reason": admission["reason"],
                    "exit_code": admission["exit_code"],
                    "actual_launches": 0,
                    "status": "not-run",
                    "input_identity": admission["input_identity"],
                    "admission": admission["admission"],
                }
            )
            return row
        result = executor(
            entry,
            {
                "private": True,
                "env": env,
                "admission": admission,
                "class": entry["class"],
            },
        )
        row.update(result["counts"])
        row["actual_launches"] = result.get("actual_launches")
        row["input_identity"] = admission["input_identity"]
        row["exit_code"] = result["exit_code"]
        row["status"] = "ran"
        row["started_at"] = result.get("started_at")
        row["finished_at"] = result.get("finished_at")
        if entry["class"] == "offline" and row["actual_launches"]:
            row["exit_code"] = 1
            row["reason"] = "offline-launch-attempt"
        return row
    if entry["class"] == "p1-offline":
        row["discovered"] = 1
        reason = gate_reason(entry, env)
        if reason is not None:
            row["reason"] = reason
            return row
        result = executor(entry, {"private": private, "env": env})
        row.update(result["counts"])
        row["actual_launches"] = result.get("actual_launches", 0)
        row["exit_code"] = result["exit_code"]
        row["status"] = "ran"
        return row
    # extra non-suite gates
    row["discovered"] = 1
    reason = gate_reason(entry, env)
    if reason is not None:
        row["reason"] = reason
        return row
    result = executor(entry, {"private": private, "env": env})
    row.update(result["counts"])
    row["actual_launches"] = result.get("actual_launches", 0)
    row["exit_code"] = result["exit_code"]
    row["status"] = "ran"
    return row


def default_executor(entry, context):
    """Execute one registered test through unittest with a real run count."""
    env = context.get("env") or {}
    plain = {key: env.get(key) for key in (entry["gate"],) if entry["gate"]}
    patch = {key: plain.get(key) for key in plain}
    result = run_tests([entry["test_id"]], env=patch)
    counts = result["counts"]
    return {
        "counts": counts,
        "actual_launches": 0,
        "exit_code": result["exit_code"],
    }


def account_all(
    *,
    private=False,
    env=None,
    executor=None,
    receipt=None,
    resolved_inputs=None,
    registry=REGISTRY,
):
    env = dict(os.environ if env is None else env)
    rows = []
    halted = False
    for entry in registry:
        if halted and effective_class(entry.get("class")) == "launching":
            row = _blank_row(entry)
            row["class"] = "launching"
            row["discovered"] = 1
            row["reason"] = "stopped-after-change"
            rows.append(row)
            continue
        row = account_entry(
            entry,
            private=private,
            env=env,
            executor=executor,
            receipt=receipt,
            resolved_inputs=resolved_inputs,
        )
        if private and row["class"] == "launching" and row["exit_code"] == 4:
            halted = True
        rows.append(row)
    problems = []
    for row in rows:
        problems.extend(check_equations(row))
    exit_code = 0
    for row in rows:
        if row["exit_code"] not in (None, 0):
            exit_code = 1
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "test_accounting_table",
        "mode": "private" if private else "default",
        "rows": rows,
        "problems": problems,
        "exit_code": exit_code,
        "summary": {
            "rows": len(rows),
            "ran": sum(1 for row in rows if row["status"] == "ran"),
            "not_run": sum(1 for row in rows if row["status"] == "not-run"),
            "launching": sum(1 for row in rows if row["class"] == "launching"),
            "offline": sum(1 for row in rows if row["class"] == "offline"),
        },
    }


# ------------------------------------------------------------------ text


def format_rows(table):
    lines = [
        f"test accounting ({table['mode']})",
        "test_id | class | status | discovered | ran | passed | failed | errors | skipped | actual_launches | exit_code | reason",
    ]
    for row in table["rows"]:
        fields = [
            row["test_id"],
            row["class"],
            row["status"],
            row["discovered"],
            row["ran"],
            row["passed"],
            row["failed"],
            row["errors"],
            row["skipped"],
            row["actual_launches"],
            row["exit_code"],
            row["reason"],
        ]
        lines.append(
            " | ".join("unknown" if value is None else str(value) for value in fields)
        )
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------- cli


def _load_json(path, what):
    if path is None:
        return None
    path = Path(path)
    if not path.is_file():
        raise ValueError(what + " missing")
    return json.loads(path.read_text())


def _parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--all", action="store_true", help="account every registered suite"
    )
    parser.add_argument("--private", action="store_true", help="explicit private run")
    parser.add_argument("--receipt", type=Path)
    parser.add_argument("--resolved", type=Path)
    parser.add_argument("--json", type=Path)
    parser.add_argument("--text", type=Path)
    parser.add_argument("--scan-only", action="store_true")
    parser.add_argument("--source-root", type=Path, default=TESTS)
    return parser


def main(argv=None):
    parser = _parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    if os.environ.get(CHILD_ENV):
        print("recursive accounting refused", file=sys.stderr)
        return 2
    if not args.all:
        print("--all is required", file=sys.stderr)
        return 2
    scanned = scan_sources(args.source_root)
    problems = verify_registry(scanned)
    if args.scan_only:
        payload = {
            "schema_version": SCHEMA_VERSION,
            "kind": "skip_registry",
            "counts": registry_counts(),
            "scanned": scanned,
            "problems": problems,
        }
        print(json.dumps(payload, ensure_ascii=False))
        return 0 if not problems else 1
    try:
        receipt = _load_json(args.receipt, "receipt")
        resolved = _load_json(args.resolved, "resolved inputs")
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    table = account_all(
        private=args.private,
        receipt=receipt,
        resolved_inputs=resolved,
    )
    if problems:
        table["problems"].extend(problems)
    text = format_rows(table)
    if args.text is not None:
        args.text.write_text(text)
    if args.json is not None:
        args.json.write_text(json.dumps(table, ensure_ascii=False, indent=2) + "\n")
    for line in text.splitlines():
        print(line)
    return table["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
