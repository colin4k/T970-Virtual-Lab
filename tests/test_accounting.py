"""AC-R3-55 to AC-R3-58: skip registry, equations, admission and accounting."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import test_boot_runs as runs_fixture

from inventory import HERE
from tools import test_accounting as ta

BASELINE_FILES = [
    name
    for name in sorted(path.name for path in (HERE / "tests").glob("test_*.py"))
    if name
    not in (
        "test_boot_evidence.py",
        "test_boot_runs.py",
        "test_negative_inputs.py",
        "test_accounting.py",
    )
]

SAMPLE_MODULE = """
import unittest


class Sample(unittest.TestCase):
    def test_pass(self):
        self.assertTrue(True)

    def test_fail(self):
        self.assertTrue(False)

    def test_error(self):
        raise RuntimeError("boom")

    @unittest.skip("not here")
    def test_skip(self):
        pass

    @unittest.expectedFailure
    def test_expected(self):
        self.assertTrue(False)

    @unittest.expectedFailure
    def test_unexpected(self):
        self.assertTrue(True)
"""


class Registry(unittest.TestCase):
    """AC-R3-55: 35 env suites, 3 OdinMac, 1 cc, 1 trustcache, 40 total."""

    def test_registry_counts(self):
        counts = ta.registry_counts()
        self.assertEqual(counts["env_total"], 35)
        self.assertEqual(counts["launching"], 20)
        self.assertEqual(counts["offline"], 15)
        self.assertEqual(counts["odin"], 3)
        self.assertEqual(counts["compiler"], 1)
        self.assertEqual(counts["trustcache"], 1)
        self.assertEqual(counts["baseline_total"], 40)
        self.assertEqual(counts["p1_additions"], 1)

    def test_launching_and_offline_suites_are_separate(self):
        launching = {item["suite"] for item in ta.LAUNCHING}
        offline = {item["suite"] for item in ta.OFFLINE}
        self.assertEqual(len(ta.LAUNCHING), 20)
        self.assertEqual(len(ta.OFFLINE), 15)
        self.assertEqual(launching & offline, set())
        planned = {item["suite"]: item["planned_launches"] for item in ta.LAUNCHING}
        self.assertEqual(planned["arm_start"], 3)
        self.assertEqual(planned["cpuid"], 4)
        self.assertEqual(planned["lab.test_vm"], 2)
        self.assertEqual(planned["platform.test_wrong_clock"], 1)
        self.assertEqual(planned["smp"], 1)
        self.assertEqual(planned["xnu"], 2)
        for item in ta.OFFLINE:
            self.assertEqual(item["planned_launches"], 0, item["suite"])

    def test_baseline_scan_matches_registry(self):
        scanned = ta.scan_sources(HERE / "tests", BASELINE_FILES)
        self.assertEqual(len(scanned), 40)
        self.assertEqual(ta.verify_registry(scanned, ta.BASELINE_REGISTRY), [])
        env = [item for item in scanned if item["kind"] == "env"]
        self.assertEqual(len(env), 36)
        self.assertEqual(
            len([item for item in env if item["gate"] != "T970_TEST_TRUSTCACHE"]), 35
        )
        self.assertEqual(len([item for item in scanned if item["kind"] == "odin"]), 3)
        self.assertEqual(
            len([item for item in scanned if item["kind"] == "compiler"]), 1
        )
        self.assertEqual(
            [
                item["gate"]
                for item in scanned
                if item["gate"] == "T970_TEST_TRUSTCACHE"
            ],
            ["T970_TEST_TRUSTCACHE"],
        )

    def test_candidate_scan_includes_p1_addition(self):
        scanned = ta.scan_sources(HERE / "tests")
        self.assertEqual(len(scanned), 41)
        self.assertEqual(ta.verify_registry(scanned), [])
        additions = [
            item
            for item in scanned
            if item["test_id"] == "test_boot_runs.PrivateBootRuns.test_private_runs"
        ]
        self.assertEqual(len(additions), 1)
        self.assertEqual(additions[0]["gate"], "T970_TEST_BOOT_RUNS")

    def test_unregistered_skip_fails(self):
        with tempfile.TemporaryDirectory() as td:
            source = HERE / "tests/test_clock.py"
            text = source.read_text()
            injected = text + (
                "\n\nclass Injected(unittest.TestCase):\n"
                '    @unittest.skipUnless(os.getenv("T970_TEST_INJECTED"), "injected")\n'
                "    def test_live(self):\n"
                "        pass\n"
            )
            (Path(td) / "test_clock.py").write_text(injected)
            scanned = ta.scan_sources(td)
            problems = ta.verify_registry(scanned)
            self.assertTrue(
                any(
                    "unregistered-skip:test_clock.Injected.test_live" in item
                    for item in problems
                ),
                problems,
            )
            self.assertEqual(ta.registry_counts()["env_total"], 35)

    def test_unknown_class_is_accounted_as_launching(self):
        self.assertEqual(ta.effective_class("offline"), "offline")
        self.assertEqual(ta.effective_class("launching"), "launching")
        self.assertEqual(ta.effective_class(None), "launching")
        self.assertEqual(ta.effective_class("unknown"), "launching")
        counts = ta.registry_counts()
        entry = ta._entry(
            "test_clock.EarlyClock.test_live",
            "unknown-nature",
            "T970_TEST_CLOCK",
            None,
            3,
        )
        self.assertEqual(ta.effective_class(entry["class"]), "launching")
        self.assertEqual(ta.registry_counts()["env_total"], counts["env_total"])


class Counting(unittest.TestCase):
    """AC-R3-56: both counting equations and import errors."""

    def run_sample(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "acct_sample.py").write_text(SAMPLE_MODULE)
            (root / "acct_sample.py")
            sys.path.insert(0, str(root))
            saved = list(sys.modules)
            try:
                result = ta.run_tests(["acct_sample"])
            finally:
                sys.path.remove(str(root))
                for name in list(sys.modules):
                    if name not in saved and name.startswith("acct_sample"):
                        del sys.modules[name]
            return result

    def test_equations_and_categories(self):
        result = self.run_sample()
        counts = result["counts"]
        self.assertEqual(counts["passed"], 1)
        self.assertEqual(counts["failed"], 1)
        self.assertEqual(counts["errors"], 1)
        self.assertEqual(counts["skipped"], 1)
        self.assertEqual(counts["expected_failures"], 1)
        self.assertEqual(counts["unexpected_successes"], 1)
        self.assertEqual(counts["import_errors"], 0)
        self.assertEqual(counts["ran"], 5)
        self.assertEqual(counts["discovered"], 6)
        self.assertEqual(counts["discovered"], counts["ran"] + counts["skipped"])
        self.assertEqual(
            counts["ran"],
            counts["passed"]
            + counts["failed"]
            + counts["errors"]
            + counts["expected_failures"]
            + counts["unexpected_successes"],
        )
        self.assertEqual(result["exit_code"], 1)
        row = {"status": "ran", **counts}
        self.assertEqual(ta.check_equations(row), [])
        self.assertEqual(
            ta.check_equations({**row, "discovered": 5}), ["equation:discovered"]
        )
        self.assertEqual(
            ta.check_equations({**row, "ran": 4, "discovered": 5}), ["equation:ran"]
        )

    def test_import_error_is_counted_once(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "acct_broken.py").write_text("def broken(:\n")
            sys.path.insert(0, str(root))
            try:
                result = ta.run_tests(["acct_broken"])
            finally:
                sys.path.remove(str(root))
                sys.modules.pop("acct_broken", None)
            counts = result["counts"]
            self.assertEqual(counts["import_errors"], 1)
            self.assertEqual(counts["errors"], 1)
            self.assertEqual(counts["ran"], 1)
            self.assertEqual(counts["discovered"], 1)
            self.assertEqual(result["exit_code"], 1)

    def test_error_is_not_turned_into_skip(self):
        result = self.run_sample()
        counts = result["counts"]
        self.assertEqual(counts["errors"], 1)
        self.assertEqual(counts["skipped"], 1)
        self.assertEqual(counts["discovered"], 6)

    def test_nonzero_summary_is_not_zeroed(self):
        entry = ta._entry("acct.fake", "fake", None, "compiler", 0)
        table = ta.account_all(
            registry=(entry,),
            env={},
            executor=lambda item, ctx: {
                "counts": {
                    "discovered": 1,
                    "ran": 1,
                    "passed": 0,
                    "failed": 1,
                    "errors": 0,
                    "skipped": 0,
                    "expected_failures": 0,
                    "unexpected_successes": 0,
                    "import_errors": 0,
                },
                "actual_launches": 0,
                "exit_code": 1,
            },
        )
        self.assertEqual(table["exit_code"], 1)
        self.assertEqual(table["rows"][0]["failed"], 1)


class DefaultAccounting(unittest.TestCase):
    """AC-R3-55/56: default discovery accounting without private gates."""

    def test_gate_unset_is_not_run_and_not_skipped(self):
        row = ta.account_entry(
            ta.LAUNCHING[0],
            private=False,
            env={},
            executor=lambda entry, ctx: self.fail("must not execute"),
        )
        self.assertEqual(row["status"], "not-run")
        self.assertEqual(row["reason"], "gate-unset")
        self.assertEqual(row["discovered"], 1)
        for field in (
            "ran",
            "passed",
            "failed",
            "errors",
            "skipped",
            "expected_failures",
            "unexpected_successes",
            "import_errors",
            "exit_code",
        ):
            self.assertIsNone(row[field], field)
        self.assertEqual(row["actual_launches"], 0)

    def test_not_run_is_not_merged_into_skipped(self):
        def executor(entry, ctx):
            self.assertEqual(entry["class"], "compiler")
            return {
                "counts": {
                    "discovered": 1,
                    "ran": 1,
                    "passed": 1,
                    "failed": 0,
                    "errors": 0,
                    "skipped": 0,
                    "expected_failures": 0,
                    "unexpected_successes": 0,
                    "import_errors": 0,
                },
                "actual_launches": 0,
                "exit_code": 0,
            }

        table = ta.account_all(env={}, executor=executor)
        rows = {row["test_id"]: row for row in table["rows"]}
        self.assertEqual(len(rows), 41)
        for row in table["rows"]:
            if row["class"] == "compiler":
                continue
            self.assertEqual(row["status"], "not-run", row["test_id"])
            self.assertIsNone(row["skipped"], row["test_id"])
        self.assertEqual(table["summary"]["not_run"], 40)
        self.assertEqual(table["exit_code"], 0)

    def test_set_gate_executes_and_counts(self):
        entry = ta.LAUNCHING[2]
        calls = []

        def executor(item, context):
            calls.append((item["test_id"], context["private"]))
            return {
                "counts": {
                    "discovered": 1,
                    "ran": 1,
                    "passed": 1,
                    "failed": 0,
                    "errors": 0,
                    "skipped": 0,
                    "expected_failures": 0,
                    "unexpected_successes": 0,
                    "import_errors": 0,
                },
                "actual_launches": 3,
                "exit_code": 0,
            }

        row = ta.account_entry(
            entry,
            private=False,
            env={"T970_TEST_CLOCK": "/prepared"},
            executor=executor,
        )
        self.assertEqual(calls, [(entry["test_id"], False)])
        self.assertEqual(row["status"], "ran")
        self.assertEqual(row["skipped"], 0)
        self.assertEqual(row["actual_launches"], 3)
        self.assertEqual(row["exit_code"], 0)
        self.assertIsNone(row["reason"])

    def test_compiler_gate_runs_real_suite(self):
        entry = next(item for item in ta.EXTRA_GATES if item["class"] == "compiler")
        row = ta.account_entry(entry, private=False, env=dict(os.environ))
        if row["status"] == "ran":
            self.assertEqual(row["passed"], 1, row)
            self.assertEqual(row["skipped"], 0)
            self.assertEqual(ta.check_equations(row), [])
            self.assertEqual(row["exit_code"], 0)

    def test_empty_gate_value_is_not_a_skip(self):
        entry = ta.LAUNCHING[2]
        called = []

        def executor(item, context):
            called.append(context["env"].get(item["gate"]))
            return {
                "counts": {
                    "discovered": 1,
                    "ran": 1,
                    "passed": 0,
                    "failed": 0,
                    "errors": 1,
                    "skipped": 0,
                    "expected_failures": 0,
                    "unexpected_successes": 0,
                    "import_errors": 0,
                },
                "actual_launches": 0,
                "exit_code": 1,
            }

        row = ta.account_entry(
            entry, private=False, env={"T970_TEST_CLOCK": ""}, executor=executor
        )
        self.assertEqual(called, [""])
        self.assertEqual(row["status"], "ran")
        self.assertEqual(row["skipped"], 0)
        self.assertEqual(row["errors"], 1)
        self.assertEqual(row["exit_code"], 1)


class PrivateAccounting(unittest.TestCase):
    """AC-R3-57/58: launching suites need verified sources; offline is explicit."""

    def suite(self, klass, planned=3):
        return {"suite": "clock", "class": klass, "planned_launches": planned}

    def inputs(self, verified):
        digest = "a" * 64
        return [
            {
                "input": name,
                "required": True,
                "expected": digest if verified else None,
                "actual": digest,
                "anchors": {"published": digest} if verified else None,
                "content_origin": "placeholder",
            }
            for name in ("clock.adt", "kernel.macho")
        ]

    def entry(self, klass="launching"):
        return ta._entry(
            "test_clock.EarlyClock.test_live", "clock", "T970_TEST_CLOCK", klass, 3
        )

    def test_launching_refused_when_source_unverified(self):
        calls = []

        def executor(entry, context):
            calls.append(entry["test_id"])
            return {
                "counts": {
                    "discovered": 1,
                    "ran": 1,
                    "passed": 1,
                    "failed": 0,
                    "errors": 0,
                    "skipped": 0,
                    "expected_failures": 0,
                    "unexpected_successes": 0,
                    "import_errors": 0,
                },
                "actual_launches": 3,
                "exit_code": 0,
            }

        row = ta.account_entry(
            self.entry(),
            private=True,
            env={},
            executor=executor,
            receipt=runs_fixture.make_receipt(),
            resolved_inputs=self.inputs(verified=False),
        )
        self.assertEqual(calls, [])
        self.assertEqual(row["status"], "not-run")
        self.assertEqual(row["reason"], "source-unverified")
        self.assertEqual(row["exit_code"], 3)
        self.assertEqual(row["actual_launches"], 0)
        self.assertEqual(row["discovered"], 1)
        self.assertIsNone(row["ran"])
        self.assertIsNone(row["skipped"])
        self.assertEqual(row["input_identity"], "unverified")
        self.assertFalse(
            any(item["decision"] == "admitted" for item in row["admission"])
        )

    def test_admitted_launching_control_runs(self):
        calls = []

        def executor(entry, context):
            calls.append(context["class"])
            return {
                "counts": {
                    "discovered": 1,
                    "ran": 1,
                    "passed": 1,
                    "failed": 0,
                    "errors": 0,
                    "skipped": 0,
                    "expected_failures": 0,
                    "unexpected_successes": 0,
                    "import_errors": 0,
                },
                "actual_launches": 3,
                "exit_code": 0,
            }

        row = ta.account_entry(
            self.entry(),
            private=True,
            env={},
            executor=executor,
            receipt=runs_fixture.make_receipt(),
            resolved_inputs=self.inputs(verified=True),
        )
        self.assertEqual(calls, ["launching"])
        self.assertEqual(row["status"], "ran")
        self.assertEqual(row["exit_code"], 0)
        self.assertEqual(row["actual_launches"], 3)
        self.assertEqual(row["input_identity"], "verified")
        self.assertIsNone(row["reason"])

    def test_refusal_isolates_other_suites(self):
        good = ta._entry(
            "test_smp.Multiprocessor.test_seven_live",
            "smp",
            "T970_TEST_SMP",
            "launching",
            1,
        )

        def executor(entry, context):
            return {
                "counts": {
                    "discovered": 1,
                    "ran": 1,
                    "passed": 1,
                    "failed": 0,
                    "errors": 0,
                    "skipped": 0,
                    "expected_failures": 0,
                    "unexpected_successes": 0,
                    "import_errors": 0,
                },
                "actual_launches": 1,
                "exit_code": 0,
            }

        receipt = runs_fixture.make_receipt()
        table = ta.account_all(
            private=True,
            env={},
            executor=lambda entry, context: (
                executor(entry, context)
                if entry["test_id"] == good["test_id"]
                else self.fail("refused suite must not execute")
            ),
            receipt=receipt,
            resolved_inputs=lambda entry: self.inputs(
                verified=entry["test_id"] == good["test_id"]
            ),
            registry=(self.entry(), good),
        )
        rows = {row["test_id"]: row for row in table["rows"]}
        self.assertEqual(rows[self.entry()["test_id"]]["reason"], "source-unverified")
        self.assertEqual(rows[self.entry()["test_id"]]["exit_code"], 3)
        self.assertEqual(rows[good["test_id"]]["status"], "ran")
        self.assertEqual(rows[good["test_id"]]["exit_code"], 0)
        self.assertEqual(rows[good["test_id"]]["actual_launches"], 1)
        self.assertEqual(table["exit_code"], 1)

    def test_offline_shares_unverified_fixture_and_never_launches(self):
        calls = []

        def executor(entry, context):
            calls.append(context["class"])
            return {
                "counts": {
                    "discovered": 1,
                    "ran": 1,
                    "passed": 1,
                    "failed": 0,
                    "errors": 0,
                    "skipped": 0,
                    "expected_failures": 0,
                    "unexpected_successes": 0,
                    "import_errors": 0,
                },
                "actual_launches": 0,
                "exit_code": 0,
            }

        row = ta.account_entry(
            self.entry("offline"),
            private=True,
            env={},
            executor=executor,
            receipt=runs_fixture.make_receipt(),
            resolved_inputs=self.inputs(verified=False),
        )
        self.assertEqual(calls, ["offline"])
        self.assertEqual(row["status"], "ran")
        self.assertEqual(row["exit_code"], 0)
        self.assertEqual(row["actual_launches"], 0)
        self.assertEqual(row["input_identity"], "unverified")
        self.assertIsNone(row["reason"])

    def test_offline_launch_attempt_is_an_error(self):
        def executor(entry, context):
            return {
                "counts": {
                    "discovered": 1,
                    "ran": 1,
                    "passed": 0,
                    "failed": 0,
                    "errors": 1,
                    "skipped": 0,
                    "expected_failures": 0,
                    "unexpected_successes": 0,
                    "import_errors": 0,
                },
                "actual_launches": 1,
                "exit_code": 1,
            }

        row = ta.account_entry(
            self.entry("offline"),
            private=True,
            env={},
            executor=executor,
            receipt=runs_fixture.make_receipt(),
            resolved_inputs=self.inputs(verified=True),
        )
        self.assertEqual(row["exit_code"], 1)
        self.assertEqual(row["reason"], "offline-launch-attempt")
        self.assertEqual(row["actual_launches"], 1)

    def test_after_start_change_stops_remaining_launching(self):
        second = ta._entry(
            "test_smp.Multiprocessor.test_seven_live",
            "smp",
            "T970_TEST_SMP",
            "launching",
            1,
        )
        third = ta._entry(
            "test_clock.EarlyClock.test_live",
            "clock",
            "T970_TEST_CLOCK",
            "launching",
            3,
        )

        def executor(entry, context):
            return {
                "counts": {
                    "discovered": 1,
                    "ran": 1,
                    "passed": 0,
                    "failed": 1,
                    "errors": 0,
                    "skipped": 0,
                    "expected_failures": 0,
                    "unexpected_successes": 0,
                    "import_errors": 0,
                },
                "actual_launches": 1,
                "exit_code": 4,
            }

        table = ta.account_all(
            private=True,
            env={},
            executor=executor,
            receipt=runs_fixture.make_receipt(),
            resolved_inputs=self.inputs(verified=True),
            registry=(second, third),
        )
        rows = {row["test_id"]: row for row in table["rows"]}
        self.assertEqual(rows[second["test_id"]]["exit_code"], 4)
        self.assertEqual(rows[second["test_id"]]["actual_launches"], 1)
        self.assertEqual(rows[third["test_id"]]["status"], "not-run")
        self.assertEqual(rows[third["test_id"]]["reason"], "stopped-after-change")
        self.assertEqual(rows[third["test_id"]]["actual_launches"], 0)
        self.assertEqual(table["exit_code"], 1)

    def test_unknown_class_is_conservatively_launching(self):
        entry = ta._entry(
            "test_clock.EarlyClock.test_live", "clock", "T970_TEST_CLOCK", None, 3
        )
        calls = []

        def executor(item, context):
            calls.append(item["test_id"])
            return {
                "counts": {
                    "discovered": 1,
                    "ran": 1,
                    "passed": 1,
                    "failed": 0,
                    "errors": 0,
                    "skipped": 0,
                    "expected_failures": 0,
                    "unexpected_successes": 0,
                    "import_errors": 0,
                },
                "actual_launches": 1,
                "exit_code": 0,
            }

        row = ta.account_entry(
            entry,
            private=True,
            env={},
            executor=executor,
            receipt=runs_fixture.make_receipt(),
            resolved_inputs=self.inputs(verified=False),
        )
        self.assertEqual(row["class"], "launching")
        self.assertEqual(calls, [])
        self.assertEqual(row["reason"], "source-unverified")
        self.assertEqual(row["status"], "not-run")
        self.assertEqual(row["exit_code"], 3)
        self.assertEqual(row["actual_launches"], 0)

    def test_receipt_invalid_refuses_all(self):
        row = ta.account_entry(
            self.entry(),
            private=True,
            env={},
            executor=lambda *args: self.fail("must not execute"),
            receipt=runs_fixture.make_receipt(
                lambda item: item.update({"status": "blocked"})
            ),
            resolved_inputs=self.inputs(verified=True),
        )
        self.assertEqual(row["reason"], "receipt-invalid")
        self.assertEqual(row["exit_code"], 3)
        self.assertEqual(row["actual_launches"], 0)


class OfflineStub(unittest.TestCase):
    """AC-R3-56/58: offline suites use a refusing QEMU stub at PATH front."""

    def test_stub_records_attempts(self):
        with tempfile.TemporaryDirectory() as td:
            info = ta.offline_stub(td)
            env = dict(os.environ)
            env["PATH"] = info["path"] + os.pathsep + env.get("PATH", "")
            result = subprocess.run(
                [ta.STUB_NAME, "-machine", "virt"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 127)
            self.assertIn("refused", result.stderr)
            attempts = ta.stub_attempts(info["log"])
            self.assertEqual(len(attempts), 1)
            self.assertIn("-machine virt", attempts[0])
            self.assertEqual(ta.stub_attempts(Path(td) / "missing.log"), [])

    def test_stub_shadows_env_launch_paths(self):
        with tempfile.TemporaryDirectory() as td:
            info = ta.offline_stub(td)
            env = dict(os.environ)
            env["PATH"] = info["path"] + os.pathsep + env.get("PATH", "")
            import shutil

            self.assertEqual(shutil.which(ta.STUB_NAME, path=env["PATH"]), info["stub"])


FROZEN_DIGESTS = {
    "reports/tests-0.28.txt": "e3029e1b7065ddc9c73003a7670f69e19eabd7ffb887167d40ed30ee5c0d24e5",
    "tools/xnu/trustcache-reserve.patch": "53aff7c9acc01b2c77407ca16b1f15ca762151c57a365123fc6ffc545543fb6b",
    "tools/xnu/trustcache-shift.patch": "ffba8d9e1e264c73c4d7051a7486964bdc33647f6f2ad38708c5ecd96700c97b",
    "tools/xnu/trustcache_abi.c": "f6d01967452b7b3c809bafa39c9da25ae9d548cd9c643d20094b2ba7eb2a364b",
    "trustcache_layout.py": "5e8395feaf98dd2d0284b260ff569f419932ca3a6efcd95e565a4115db767159",
    "tests/test_image4.py": "9e5afc51789f5f08e7e9624fb1108d9ef26fe43d33145113ff5d758930c8a4d3",
    "docs/T970_Virtual_Lab_Agent_Handoff_2027-01-01.md": (
        "90dbef4900437a2efebafcde9c23a44303beb4eeff4f34530806f9d012842a60"
    ),
}
FROZEN_TREES = {
    "reports/trustcache-0.28": "009f1535b678e7b5c46c40585fe0e0f14980d35b712e028a7d229cb2ddae9f05",
}
HISTORICAL_DOCS_DIGEST = (
    "f547967f6296b8311bc6da3216fdfc76c8ca793c942db6675ced39e6cf75cb3b"
)
V028_DOC_PREFIX = "4ee724110701a2e43d39bff0efa2c1ccd380ddb3cab73733ea64b918f976a74b"
BASELINE = "dc87b310889c89fedc4c38f05d5f412d75d208c7"
ALLOWED_CHANGES = {
    "README.md",
    "boot_evidence.py",
    "boot_runs.py",
    "docs/startup-0.29.md",
    "docs/trustcache-0.28.md",
    "image4_boot.py",
    "image4_collection.py",
    "linked_boot.py",
    "reports/tests-0.29.txt",
    "tests/test_accounting.py",
    "tests/test_boot_evidence.py",
    "tests/test_boot_runs.py",
    "tests/test_negative_inputs.py",
    "tests/test_trustcache.py",
    "tools/test_accounting.py",
    "tools/xnu/trustcache_return_abi.c",
    "trustcache_boot.py",
}


def _git(*args):
    import subprocess

    return subprocess.run(
        ["git", *args],
        cwd=HERE,
        capture_output=True,
        text=True,
        check=False,
    )


def _has_baseline():
    result = _git("cat-file", "-e", BASELINE + "^{commit}")
    return result.returncode == 0


class Documentation(unittest.TestCase):
    """AC-R3-67/68: docs, frozen paths, regression evidence and scope."""

    def test_readme_and_startup_doc(self):
        readme = (HERE / "README.md").read_text()
        v29 = readme.index("## v0.29")
        v28 = readme.index("## v0.28")
        v27 = readme.index("## v0.27")
        self.assertLess(v29, v28)
        self.assertLess(v28, v27)
        section = readme[v29:v28]
        for token in (
            "docs/startup-0.29.md",
            "reports/startup-0.29/status.json",
            "reports/tests-0.29.txt",
            "P1 未完成",
        ):
            self.assertIn(token, section)
        doc = (HERE / "docs/startup-0.29.md").read_text()
        for row_id in (
            "ctl-base",
            "ctl-product",
            "ctl-manifest",
            "ctl-options",
            "ctl-nvram",
            "ctl-sha384",
            "b0-sha384",
            "b0-model",
            "b0-model-short",
            "rsv-model",
        ):
            self.assertIn(row_id, doc)
        for marker in ("B-1", "B-7", "B-8", "B-14", "D1", "D2", "D3", "D4"):
            self.assertIn(marker, doc)
        for token in (
            "unittest discover",
            "ruff check",
            "git diff --check",
            "Q1",
            "重建",
            "限制",
            "未验证",
            "trustcache_return_abi.c",
            "not-run",
            "target_tc_return_scope",
            "coverage-insufficient",
            "invalid-matrix",
            "insufficient",
            "not-independent",
            "not-comparable",
            "divergent",
            "repeatable",
        ):
            self.assertIn(token, doc)
        for index in range(1, 42):
            self.assertIn(f"AC-R2-{index:02d}", doc)
        for name in (
            "status.json",
            "session-1.json",
            "session-2.json",
            "repeat.json",
            "symbols.json",
            "preflight.json",
        ):
            path = HERE / "reports/startup-0.29" / name
            self.assertTrue(path.is_file(), name)
            json.loads(path.read_text())
        log = (HERE / "reports/tests-0.29.txt").read_text()
        for token in (
            "python3.13",
            "unittest",
            "ruff",
            "git diff --check",
            "discovered",
            "exit code",
            "not-run",
            "unknown",
            "test_boot_evidence.py",
            "test_boot_runs.py",
            "test_negative_inputs.py",
            "test_accounting.py",
            "test_trustcache.py",
            "test_image4.py",
        ):
            self.assertIn(token, log)
        self.assertFalse((HERE / ".github/workflows").exists())

    def test_frozen_and_historical_paths_unchanged(self):
        import hashlib

        for path, expected in FROZEN_DIGESTS.items():
            digest = hashlib.sha256((HERE / path).read_bytes()).hexdigest()
            self.assertEqual(digest, expected, path)
        if not _has_baseline():
            self.skipTest("baseline commit not available")
        for prefix, expected in FROZEN_TREES.items():
            names = _git(
                "ls-tree", "-r", "--name-only", BASELINE, prefix
            ).stdout.split()
            digest = hashlib.sha256()
            for name in sorted(names):
                blob = _git("show", f"{BASELINE}:{name}").stdout.encode()
                digest.update(name.encode() + b"\0" + hashlib.sha256(blob).digest())
            self.assertEqual(digest.hexdigest(), expected, prefix)
        docs = [
            name
            for name in _git(
                "ls-tree", "-r", "--name-only", BASELINE, "docs"
            ).stdout.split()
            if name.endswith(".md") and name != "docs/trustcache-0.28.md"
        ]
        digest = hashlib.sha256()
        for name in sorted(docs):
            blob = _git("show", f"{BASELINE}:{name}").stdout.encode()
            digest.update(name.encode() + b"\0" + hashlib.sha256(blob).digest())
        self.assertEqual(digest.hexdigest(), HISTORICAL_DOCS_DIGEST)

    def test_v028_doc_only_appended(self):
        import hashlib

        current = (HERE / "docs/trustcache-0.28.md").read_bytes()
        if not _has_baseline():
            self.skipTest("baseline commit not available")
        baseline = _git("show", f"{BASELINE}:docs/trustcache-0.28.md").stdout.encode()
        self.assertEqual(hashlib.sha256(baseline).hexdigest(), V028_DOC_PREFIX)
        self.assertTrue(current.startswith(baseline), "v0.28 document was rewritten")
        appended = current[len(baseline) :].decode()
        self.assertIn("## 勘误", appended)
        for token in (
            "target_tc_return",
            "static_returned",
            "outer_returned",
            "truncated",
            "PATH",
            "ios-obj-running",
            "base_sha",
            "project_base_sha",
            "E2",
        ):
            self.assertIn(token, appended)
        numbered = [
            line
            for line in appended.splitlines()
            if line[:2] in [f"{n}." for n in range(1, 9)]
        ]
        self.assertEqual(len(numbered), 8)

    def test_historical_regression_tests_preserved(self):
        import re

        current = (HERE / "tests/test_trustcache.py").read_text()
        current_names = re.findall(r"def (test_\w+)\[", current)
        del current_names
        names = re.findall(r"def (test_\w+)\(", current)
        self.assertGreaterEqual(len(names), 94)
        if not _has_baseline():
            self.skipTest("baseline commit not available")
        baseline = _git("show", f"{BASELINE}:tests/test_trustcache.py").stdout
        baseline_names = re.findall(r"def (test_\w+)\(", baseline)
        self.assertEqual(len(baseline_names), 94)
        missing = [name for name in baseline_names if name not in names]
        self.assertEqual(missing, [])
        image4 = (HERE / "tests/test_image4.py").read_text()
        self.assertEqual(len(re.findall(r"def (test_\w+)\(", image4)), 8)

    def test_changed_paths_stay_inside_allowed_set(self):
        if not _has_baseline():
            self.skipTest("baseline commit not available")
        changed = set()
        committed = _git("diff", "--name-only", BASELINE, "HEAD").stdout
        for line in committed.splitlines():
            if line.strip():
                changed.add(line.strip())
        working = _git("diff", "--name-only", BASELINE).stdout
        for line in working.splitlines():
            if line.strip():
                changed.add(line.strip())
        status = _git("status", "--porcelain").stdout
        for line in status.splitlines():
            if not line.strip():
                continue
            name = line[3:].strip().strip('"')
            if " -> " in name:
                name = name.split(" -> ")[1]
            changed.add(name)
        changed = {
            name
            for name in changed
            if name and not name.startswith("reports/startup-0.29/")
        }
        unexpected = sorted(name for name in changed if name not in ALLOWED_CHANGES)
        self.assertEqual(unexpected, [])
        frozen = {
            "reports/tests-0.28.txt",
            "reports/trustcache-0.28",
            "tools/xnu/trustcache-reserve.patch",
            "tools/xnu/trustcache-shift.patch",
            "tools/xnu/trustcache_abi.c",
            "trustcache_layout.py",
            "tests/test_image4.py",
        }
        for name in changed:
            for frozen_name in frozen:
                self.assertFalse(
                    name == frozen_name or name.startswith(frozen_name + "/"),
                    name,
                )


class CliEntry(unittest.TestCase):
    def test_scan_only_json(self):
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "tools.test_accounting",
                "--all",
                "--scan-only",
            ],
            cwd=HERE,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["counts"]["baseline_total"], 40)
        self.assertEqual(payload["counts"]["launching"], 20)
        self.assertEqual(payload["counts"]["offline"], 15)
        self.assertEqual(payload["problems"], [])
        self.assertEqual(len(payload["scanned"]), 41)

    def test_all_default_table(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "accounting.json"
            text = Path(td) / "accounting.txt"
            result = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "tools.test_accounting",
                    "--all",
                    "--json",
                    str(out),
                    "--text",
                    str(text),
                ],
                cwd=HERE,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            table = json.loads(out.read_text())
            self.assertEqual(table["mode"], "default")
            self.assertEqual(len(table["rows"]), 41)
            self.assertEqual(table["problems"], [])
            not_run = [row for row in table["rows"] if row["status"] == "not-run"]
            self.assertEqual(len(not_run), 40)
            for row in not_run:
                self.assertIsNone(row["ran"])
                self.assertEqual(row["actual_launches"], 0)
            rendered = text.read_text()
            self.assertIn("unknown", rendered)
            self.assertIn("test_clock.EarlyClock.test_live", rendered)
            self.assertIn("not-run", rendered)

    def test_all_private_without_receipt_refuses(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "private.json"
            result = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "tools.test_accounting",
                    "--all",
                    "--private",
                    "--json",
                    str(out),
                ],
                cwd=HERE,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            table = json.loads(out.read_text())
            suites = [
                row for row in table["rows"] if row["class"] in ("launching", "offline")
            ]
            self.assertEqual(len(suites), 37)
            for row in suites:
                self.assertEqual(row["status"], "not-run", row["test_id"])
                self.assertEqual(row["reason"], "receipt-invalid", row["test_id"])
                self.assertEqual(row["exit_code"], 3, row["test_id"])
                self.assertEqual(row["actual_launches"], 0, row["test_id"])
            self.assertEqual(len(table["rows"]), 41)


if __name__ == "__main__":
    unittest.main()
