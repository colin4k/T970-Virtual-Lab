import json
import os
import struct
import unittest
from pathlib import Path
from unittest.mock import patch

import wfe_check as wfe
from arm_start import run_arm
from boards import boards
from inventory import HERE


class Events(unittest.TestCase):
    def test_samples(self):
        self.assertEqual(wfe.sample(31, 32, 4)["falling_edges"], 1)
        self.assertEqual(wfe.sample(33, 63, 4)["falling_edges"], 0)
        self.assertEqual(wfe.sample(64, 192, 4)["falling_edges"], 4)
        self.assertRaises(ValueError, wfe.sample, 100, 99, 4)
        self.assertRaises(ValueError, wfe.sample, 0, 3, 4)

    def test_config(self):
        def frame(delta):
            return {"X30": 4096 + delta, "SP": 1024}

        first = {
            "_wfe_timeout_configure": frame(0),
            "_wfe_timeout_init": frame(4),
            "_configure_misc_apple_boot_args": {**frame(8), "X08": 79},
            "_configure_misc_apple_regs": {**frame(16), "X00": 1},
            "_check_for_failure_injection": frame(32),
            "_flsll": {"X00": 19},
            "_lab_done": {
                "X09": 79,
                "X10": 19200000,
                "X11": 100,
                "X12": 110,
                "X14": 75,
                "X15": 175,
                "X16": 140,
                "X17": 79,
            },
        }

        def check(bit=4):
            return wfe.inspect(
                "wfe-default", first, struct.pack("<II", bit, 0), 19200000
            )["wfe"]

        self.assertFalse(check()["timer_wakeup_verified"])
        self.assertRaises(ValueError, check, 5)
        for key, reg in (
            ("_wfe_timeout_init", "SP"),
            ("_flsll", "X00"),
            ("_configure_misc_apple_regs", "X30"),
            ("_configure_misc_apple_boot_args", "X08"),
            *(("_lab_done", x) for x in ("X09", "X10", "X14", "X17")),
        ):
            with self.subTest(key=key, register=reg), patch.dict(first[key], {reg: 0}):
                self.assertRaises(ValueError, check)

    def test_saved(self):
        runs = json.loads((HERE / "reports/wfe.json").read_text())["wfe"]
        source = json.loads((HERE / "reports/entry-link.json").read_text())["inputs"]
        self.assertEqual([r["case"] for r in runs], list(wfe.CASES))
        self.assertEqual([r["wfe"]["eventi"] for r in runs], [4, 4, 5, 14])
        self.assertEqual(
            [r["wfe"]["ticks_per_event"] for r in runs], [19, 32, 38, 32000]
        )
        for r in runs:
            self.assertTrue(r["passed"] and r["platform_return_verified"])
            self.assertFalse(r["xnu_booted"] or r["wfe"]["timer_wakeup_verified"])
            self.assertEqual(r["boot_args"]["command_line"], wfe.command(r["case"]))
            self.assertEqual(
                r["build"]["objects"]["machine_routines.o"],
                source["osfmk/DEVELOPMENT/machine_routines.o"],
            )
            self.assertEqual(r["wfe"]["cntfrq_el0"], r["platform"]["timebase_hz"])
            self.assertEqual(r["trace"][-8:], [*wfe.TRACE, "_lab_done"])
            self.assertEqual(
                {k: v for k, v in r["inputs"].items() if k != "EFI/UniXNU/unixnu.toml"},
                {
                    k: v
                    for k, v in runs[0]["inputs"].items()
                    if k != "EFI/UniXNU/unixnu.toml"
                },
            )

    @unittest.skipUnless(os.getenv("T970_TEST_WFE"), "requires WFE guest")
    def test_live(self):
        base = Path(os.environ["T970_TEST_WFE"])
        for case in wfe.CASES:
            with self.subTest(case=case):
                result = run_arm(case, boards(), seconds=150, base=base)
                self.assertTrue(result["wfe"]["pairs_returned"])

    @unittest.skipUnless(os.getenv("T970_TEST_WFE"), "requires WFE guest")
    def test_mismatched_counter(self):
        with (
            patch.object(wfe, "TIMEBASE", 62500000),
            self.assertRaisesRegex(
                ValueError, "counter frequency and ADT timebase differ"
            ),
        ):
            run_arm(
                "wfe-default",
                boards(),
                seconds=150,
                base=Path(os.environ["T970_TEST_WFE"]),
            )
