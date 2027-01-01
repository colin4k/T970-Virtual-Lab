import json
import os
import unittest
from pathlib import Path
from unittest.mock import patch

from inventory import HERE
from tools.xnu import timeout_compare as compare


class ObjectComparison(unittest.TestCase):
    def test_saved(self):
        proof = json.loads((HERE / "reports/timeout-compare.json").read_text())
        results = json.loads((HERE / "reports/timeouts.json").read_text())["timeouts"]
        self.assertTrue(proof["same_instructions_and_branch26_targets"])
        for entry in results:
            self.assertEqual(
                entry["build"]["objects"]["machine.o"], proof["guest_machine_sha256"]
            )
        self.assertEqual(
            [proof["functions"][k]["instructions"] for k in compare.FUNCTIONS], [4, 433]
        )
        self.assertEqual(
            proof["functions"][compare.FUNCTIONS[0]]["direct_calls"],
            [compare.FUNCTIONS[1]],
        )

    def test_different_calls(self):
        with patch.object(
            compare,
            "extract",
            side_effect=[{"direct_calls": ["_first"]}, {"direct_calls": ["_second"]}],
        ):
            self.assertRaisesRegex(
                ValueError, "differ", compare.compare, Path("unused")
            )

    def test_missing_symbol(self):
        with patch.object(compare.subprocess, "check_output", return_value=""):
            self.assertRaisesRegex(
                ValueError, "missing", compare.extract, Path("unused")
            )

    @unittest.skipUnless(
        os.getenv("T970_TEST_COMPARE"), "requires both local machine objects"
    )
    def test_local_objects(self):
        report = compare.compare(Path(os.environ["T970_TEST_COMPARE"]))
        self.assertEqual(set(report["functions"]), set(compare.FUNCTIONS))
