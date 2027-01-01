import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import handoff as h

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools/xnu"))
import entry_link
import providers
import smp_negative


def saved(name):
    return json.loads((ROOT / "reports" / (name + ".json")).read_text())


class Multiprocessor(unittest.TestCase):
    def setUp(self):
        self.ok, self.bad = saved("smp")["bsd"]
        self.log = "\n".join(self.ok["serial_excerpt"])

    def test_eight_cores(self):
        self.assertTrue(h.verdict(self.log, "bsd-970", True, "smp")["passed"])
        self.assertTrue(self.ok["smp_verified"])
        self.assertEqual((self.ok["cpus"], self.ok["memory_mib"]), (8, 8192))
        self.assertFalse(self.ok["xnu_booted"])
        self.assertEqual(len(h.SMP), 9)

    def test_wrong_identity_order_and_release(self):
        first, second = h.SMP[:2]
        for log in (
            self.log.replace(first, second),
            self.log.replace(first, first + "\n" + first),
            self.log.replace(first + "\n" + second, second + "\n" + first),
            self.log.replace(h.SMP[-2], h.SMP[-2].replace("cluster=2", "cluster=1")),
            self.log.replace(h.SMP[-1], ""),
            self.log.replace("released=7", "released=6"),
        ):
            with self.subTest(issues=h.verdict(log, "bsd-970", True, "smp")["errors"]):
                self.assertFalse(h.verdict(log, "bsd-970", True, "smp")["passed"])

    def test_reject_before_cpu_on(self):
        log = "\n".join(self.bad["serial_excerpt"])
        self.assertTrue(h.verdict(log, "bsd-971", True, "smp")["passed"])
        self.assertFalse(self.bad["smp_verified"])
        self.assertFalse(
            h.verdict(log + "\n" + h.SMP[0], "bsd-971", True, "smp")["passed"]
        )

    def test_missing_cpu_is_not_timeout(self):
        negative = saved("smp-negative")
        self.assertEqual(negative["inputs"], self.ok["inputs"])
        self.assertTrue(negative["expected_rejection_observed"])
        self.assertEqual(negative["cpus"], 7)
        run = dict(
            self.ok,
            cpus=7,
            passed=False,
            smp_verified=False,
            parser_pass_marker=False,
            serial_excerpt=negative["serial"],
            stop="timeout",
        )
        with patch.object(smp_negative, "run_case", return_value=run):
            self.assertFalse(
                smp_negative.experiment(None)["expected_rejection_observed"]
            )
            run["stop"] = "guest-error"
            self.assertTrue(
                smp_negative.experiment(None)["expected_rejection_observed"]
            )

    @unittest.skipUnless(os.getenv("T970_TEST_SMP"), "requires SMP guest directory")
    def test_seven_live(self):
        result = smp_negative.experiment(Path(os.environ["T970_TEST_SMP"]))
        self.assertTrue(result["expected_rejection_observed"], result)


class EntryObjects(unittest.TestCase):
    def test_provider_candidates(self):
        paths = ["a.o", "b.o"]
        output = "a.o: _x T 4 0\na.o: _y U 0 0\nb.o: _x T 4 0\nb.o: _other D 8 0\n"
        with patch.object(providers.subprocess, "check_output", return_value=output):
            self.assertEqual(
                providers.candidates(ROOT, paths, {"_x", "_y"}), {"_x": paths}
            )
            with self.assertRaisesRegex(ValueError, "unexpected llvm-nm path"):
                providers.candidates(ROOT, ["a.o"], {"_x"})

    def test_direct_dependencies(self):
        link = saved("entry-link")
        result = providers.direct_references(
            link, {"_early_random": ["x.o"], "_OSAddAtomic": ["y.o"]}
        )
        self.assertEqual(result["arm_init.o"]["with_candidates"], ["_early_random"])
        self.assertEqual(len(result["arm_init.o"]["without_candidates"]), 17)
        self.assertEqual(result["start.o"]["direct_missing_count"], 0)
        link["strict"]["missing"].remove("_early_random")
        self.assertRaises(ValueError, providers.direct_references, link, {})

    def test_incomplete_input(self):
        with self.assertRaisesRegex(ValueError, "incomplete entry build"):
            entry_link.check(ROOT / "tests", "kernel")

    def test_link_inputs(self):
        build = saved("build-entry")
        link = saved("entry-link")
        self.assertEqual(build["entry_objects"], link["inputs"])
        self.assertEqual(set(link["inputs"]), set(map(str, entry_link.selection())))
        self.assertEqual(len(link["inputs"]), 52)
        self.assertEqual(build["arm64e_object_count"], 52)
        self.assertEqual(link["entry_providers"], entry_link.REQUIRED)
        self.assertEqual(link["relocatable"]["exit_code"], 0)
        self.assertFalse(link["kernel_boot_verified"])
        self.assertNotEqual(link["strict"]["exit_code"], 0)
        self.assertEqual(len(set(link["strict"]["missing"])), 598)
        self.assertEqual(link["strict"]["missing_count"], 598)
        start = link["dependencies"]["start.o"]
        for symbol in ("_intstack_top", "_excepstack_top"):
            self.assertEqual(start["resolved"][symbol], ["data.o"])
            self.assertNotIn(symbol, link["strict"]["missing"])
