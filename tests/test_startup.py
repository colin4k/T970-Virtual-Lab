import copy
import json
import os
import struct
import unittest
from pathlib import Path
from unittest.mock import patch

import startup_check as startup
from arm_start import run_arm
from boards import boards
from inventory import HERE


class StartupTests(unittest.TestCase):
    @unittest.skipUnless(os.getenv("T970_TEST_STARTUP"), "requires startup fixture")
    def test_live(self):
        base = Path(os.environ["T970_TEST_STARTUP"])
        check = startup.inspect
        for case in startup.CASES:
            with (
                self.subTest(case=case),
                patch.object(startup, "inspect", wraps=check) as spy,
            ):
                result = run_arm(case, boards(), seconds=180, base=base)
                self.assertTrue(result["passed"])
                _, sy, first, blocks, table = spy.call_args.args
                for i, offset in [
                    (0, 0),
                    (0, 16),
                    (0, 8),
                    *[(j, sy[k] % 8) for j, k in enumerate(startup.DATA, 1)],
                ]:
                    bad = list(map(bytearray, blocks))
                    bad[i][offset] ^= 1
                    if i == 0 and offset == 8:
                        bad[0][8:16] = bytes(8)
                    self.assertRaises(ValueError, check, case, sy, first, bad, table)
                for symbol, reg in [
                    ("_qsort", "X01"),
                    ("_kernel_startup_initialize_upto", "X00"),
                    ("_machine_timeout_init", "X00"),
                ]:
                    bad = copy.deepcopy(first)
                    bad[symbol][reg] += 1
                    self.assertRaises(ValueError, check, case, sy, bad, blocks, table)

    @unittest.skipUnless(os.getenv("T970_TEST_STARTUP"), "requires startup fixture")
    def test_specs(self):
        base = Path(os.environ["T970_TEST_STARTUP"]) / "startup"
        tree = (base / "clock.adt").read_bytes()
        trees = [startup.tree(tree, c) for c in startup.CASES]
        self.assertEqual([len(b) for b in trees], [2720, 2824, 2928, 2928])
        self.assertEqual(trees[2], trees[3])
        self.assertEqual(struct.unpack_from("<I", trees[2], 104), (2,))
        self.assertRaises(ValueError, startup.tree, tree[:-1], startup.CASES[1])
        image = base / "esp/EFI/UniXNU/Payloads/kernel.macho"
        with patch.object(
            startup, "validate_specs", wraps=startup.validate_specs
        ) as spy:
            startup.layout(image)
            rows, names, addr = spy.call_args.args
        for a, b in [(1, 0), (12, 13), (22, 0), (3, 8)]:
            bad = rows.copy()
            bad[a], bad[b] = bad[b], bad[a]
            self.assertRaises(ValueError, startup.validate_specs, bad, names, addr)

    def test_saved(self):
        runs = json.loads((HERE / "reports/startup.json").read_text())["startup"]
        self.assertEqual([r["case"] for r in runs], list(startup.CASES))
        self.assertEqual(len({r["build"]["image_sha256"] for r in runs}), 1)
        for r, mode in zip(runs, [2, 1, 0, 1], strict=True):
            values = r["startup"]
            self.assertTrue(r["passed"] and values["lab_registration"])
            self.assertFalse(
                r["xnu_booted"]
                or values["bootstrap_returned"]
                or values["timeout_init_executed"]
            )
            self.assertEqual(
                (
                    values["sorted_records"],
                    values["completed_tunables"],
                    values["phase"],
                ),
                (51, 17, 1),
            )
            self.assertEqual(values["interrupt_masked_debug_mode"], mode)
            self.assertEqual(r["trace"].count("_kernel_startup_tunable_init"), 13)
            self.assertEqual(r["trace"].count("_kernel_startup_tunable_dt_init"), 3)
            self.assertEqual(
                r["build"]["providers"]["_kernel_startup_bootstrap"], "startup.o"
            )
            self.assertEqual(
                r["build"]["providers"]["_machine_timeout_init"], "observe.o"
            )
        self.assertEqual(runs[-1]["startup"]["arm_diag"], 970)
