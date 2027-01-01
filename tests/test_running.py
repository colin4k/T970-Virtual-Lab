import json
import os
import unittest
from pathlib import Path
from unittest.mock import patch

import running_check as run
from arm_start import run_arm
from boards import boards
from inventory import HERE
from tools.xnu import running_source, timer_source


class Running(unittest.TestCase):
    def test_stage(self):
        self.assertRaises(ValueError, run.parent, "cpuid-a710")
        self.assertRaises(ValueError, running_source.select, b"changed", "bad", (1, 3))
        self.assertRaises(ValueError, timer_source.unavailable, [], running=True)
        traps = timer_source.unavailable(
            (HERE / "guest/locks/unused.list").read_text().splitlines(),
            cpuid=True,
            running=True,
        )
        self.assertFalse(set(traps).intersection(running_source.PROVIDERS))
        for k in (
            "_lck_ticket_contended",
            "_thread_quantum_expire",
            "_hw_lock_lock_contended",
        ):
            self.assertIn(k, traps)

    def test_saved(self):
        runs = json.loads((HERE / "reports/running.json").read_text())["running"]
        self.assertEqual([r["case"] for r in runs], list(run.CASES))
        self.assertEqual(len({r["build"]["image_sha256"] for r in runs}), 1)
        for r in runs:
            self.assertTrue(
                r["passed"]
                and r["cpuid"]["cpu_running"]
                and r["cpuid"]["cache_matches_registers"]
            )
            self.assertFalse(r["cpuid"]["processor_online"] or r["xnu_booted"])
            self.assertEqual(r["stop"], "before-sched-processor-change-mode-locked")
            self.assertEqual([t["index"] for t in r["running"]["timers"]], [0, 1, 2, 3])
            self.assertTrue(
                all(t["deadline"] == hex(2**64 - 1) for t in r["running"]["timers"])
            )
            for name, owner in running_source.PROVIDERS.items():
                self.assertEqual(r["build"]["providers"][name], owner)
            self.assertEqual(r["running"]["spin_owner"], r["bootcpu"]["thread"])
            self.assertEqual(r["running"]["preemption_count"], 2)
            self.assertEqual(r["running"]["offline_mask"], 1)
            self.assertFalse(
                r["running"]["mode_applied"] or r["running"]["locks_released"]
            )

    @unittest.skipUnless(os.getenv("T970_TEST_RUNNING"), "requires running timer image")
    def test_live(self):
        inspect = run.inspect
        for case in run.CASES:
            with (
                self.subTest(case=case),
                patch.object(run, "inspect", wraps=inspect) as spy,
            ):
                result = run_arm(
                    case,
                    boards(),
                    seconds=240,
                    base=Path(os.environ["T970_TEST_RUNNING"]),
                )
                self.assertTrue(result["passed"])
                _, sy, frames, blocks, table = spy.call_args.args
                # Mutate each timer's deadline, lock type, parameter and entry time.
                n = len(run.WINDOWS)
                changes = [
                    (i // 2 - n, (i % 2) * 128 + off)
                    for i in range(4)
                    for off in (16, 48, 88, 112)
                ]
                changes.extend(
                    (i - n, off)
                    for i, off in [
                        (2, 20),
                        (2, 40),
                        (2, 48),
                        (2, 56),
                        (3, 56),
                        (4, 0),
                        (5, 0),
                        (6, 0),
                        (7, 0),
                        (8, 0),
                    ]
                )
                changes.extend(
                    (i - len(run.cpu.WINDOWS) - n, off)
                    for i, off in [(11, 0), (16, 11), (16, 12), (18, 3)]
                )
                for index, off in changes:
                    with self.subTest(block=index, offset=off):
                        bad = list(map(bytearray, blocks))
                        bad[index][off] ^= 1
                        self.assertRaises(
                            ValueError, inspect, case, sy, frames, bad, table
                        )
                for name, reg in [
                    ("_running_timer_clear#4", "X01"),
                    ("_timer_call_setup#2", "X00"),
                    ("_timer_call_setup#3", "X30"),
                    ("_lck_ticket_lock", "X00"),
                    ("_lck_spin_lock_grp", "X22"),
                    ("_sched_processor_change_mode_locked", "X02"),
                ]:
                    with self.subTest(symbol=name, register=reg):
                        bad = dict(frames)
                        bad[name] = dict(frames[name], **{reg: frames[name][reg] ^ 1})
                        self.assertRaises(
                            ValueError, inspect, case, sy, bad, blocks, table
                        )
