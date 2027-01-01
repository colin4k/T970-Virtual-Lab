import copy
import json
import os
import unittest
from pathlib import Path
from unittest.mock import patch

import bootcpu_check as cpu
from arm_start import run_arm
from boards import boards
from inventory import HERE


class BootCPU(unittest.TestCase):
    def test_windows(self):
        self.assertEqual(cpu.command("cpu-seven"), "t970lab=970 cpus=7")
        sy = {name: cpu.VA for name in cpu.DATA}
        self.assertEqual(cpu.regions("cpu-reference", sy)[2][1], 160)
        self.assertEqual(cpu.regions("cpu-tablet", sy)[2][1], 240)
        self.assertEqual(cpu.regions("cpu-seven", sy), cpu.regions("cpu-tablet", sy))

    @unittest.skipUnless(os.getenv("T970_TEST_BOOTCPU"), "requires bootcpu guests")
    def test_live(self):
        verify = cpu.inspect
        for case in cpu.CASES:
            with (
                self.subTest(case=case),
                patch.object(cpu, "inspect", wraps=verify) as spy,
            ):
                result = run_arm(
                    case,
                    boards(),
                    seconds=150,
                    base=Path(os.environ["T970_TEST_BOOTCPU"]),
                )
                self.assertTrue(result["bootcpu"]["thread_bootstrap_returned"])
                _, sy, frames, blocks = spy.call_args.args
                for idx, offset in (
                    (0, 4),
                    (1, 8),
                    (2, 16),
                    (3, 0),
                    (4, 8),
                    (5, 48),
                    (6, 16),
                    (7, 4),
                    (8, 0),
                    (9, 0),
                    (10, 0),
                ):
                    bad = list(map(bytearray, blocks))
                    bad[idx][offset] ^= 1
                    self.assertRaises(ValueError, verify, case, sy, frames, bad)
                wrong = copy.deepcopy(frames)
                wrong["_lab_done"]["X18"] = 0
                self.assertRaisesRegex(
                    ValueError, "TPIDR_EL1", verify, case, sy, wrong, blocks
                )

    def test_saved(self):
        runs = json.loads((HERE / "reports/bootcpu.json").read_text())["bootcpu"]
        self.assertEqual([r["case"] for r in runs], list(cpu.CASES))
        reference, tablet, seven = runs
        self.assertEqual(
            [r["bootcpu"]["masks"] for r in runs],
            [["0xf", "0xf0"], ["0xf", "0x70", "0x80"], ["0xf", "0x70"]],
        )
        self.assertEqual([r["bootcpu"]["cpu_count"] for r in runs], [8, 8, 7])
        for r in runs:
            self.assertTrue(r["passed"])
            self.assertFalse(r["xnu_booted"] or r["bootcpu"]["scheduler_running"])
            self.assertEqual(r["bootcpu"]["thread"], r["bootcpu"]["tpidr_el1"])
            self.assertEqual(
                r["trace"][-len(cpu.TRACE) - 1 :], [*cpu.TRACE, "_lab_done"]
            )
            self.assertEqual(r["build"]["providers"]["_thread_bootstrap"], "thread.o")
            self.assertEqual(
                r["build"]["providers"]["_machine_set_current_thread"], "cswitch.o"
            )

        def changes(a, b):
            self.assertEqual(a.keys(), b.keys())
            return [key for key in a if a[key] != b[key]]

        self.assertEqual(
            changes(reference["build"]["objects"], tablet["build"]["objects"]),
            ["machine_routines.o"],
        )
        self.assertEqual(
            changes(reference["inputs"], tablet["inputs"]),
            ["EFI/UniXNU/Payloads/kernel.macho"],
        )
        self.assertEqual(
            changes(tablet["inputs"], seven["inputs"]), ["EFI/UniXNU/unixnu.toml"]
        )
