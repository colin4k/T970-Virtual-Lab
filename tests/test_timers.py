import json
import os
import struct
import unittest
from pathlib import Path
from unittest.mock import patch

import timer_check as timers
from arm_start import run_arm
from boards import boards
from inventory import HERE
from tools.xnu import lock_compare, timer_source


class Timers(unittest.TestCase):
    def test_static_registration(self):
        code = timer_source.registration()
        self.assertIn(b"LAB_COUNT 60", code)
        self.assertEqual(len(timers.SPECS), 19)
        self.assertRaises(ValueError, timer_source.replace_once, b"xx", b"x", b"y")
        self.assertRaises(ValueError, timer_source.unavailable, [])
        base = 0x10000
        names = {1: "___startup_TUNABLES_spec_LcksOpts"}
        rows = [(0, 0, 0, 0)] * 60
        rows[54] = (1, 0, 0, 1)
        for i, rank, name, arg in timers.SPECS:
            names[base + i * 24] = "___startup_LOCKS_entry_" + name + "_1"
            names[i] = arg
            rows[i] = (3, rank, 0, i if arg else 0)
        for i, suffix in enumerate(("limit_us", "interval_us"), 58):
            names[i] = "___startup_TUNABLES_spec_timer_scan_" + suffix
            rows[i] = (1, 0, 0, i)
        validate = timers.locks.validate
        validate(base, rows, names, timers.SPECS)
        for i in range(55, 60):
            bad = rows.copy()
            bad[i] = (*bad[i][:3], 1)
            self.assertRaises(ValueError, validate, base, bad, names, timers.SPECS)

    def test_queue(self):
        q = struct.pack("<7Q", 0x1234, 0x1234, 0, 0, 0, 0x44000000, 0x144)
        timers.queue(q, 0x1234)
        for i in range(0, len(q), 8):
            bad = bytearray(q)
            bad[i] ^= 1
            self.assertRaises(ValueError, timers.queue, bad, 0x1234)
        self.assertRaises(ValueError, timers.profile, "unknown")
        self.assertRaises(ValueError, timers.coalescing, bytes(176))

    def test_records(self):
        runs = json.loads((HERE / "reports/timers.json").read_text())["timers"]
        proof = json.loads((HERE / "reports/timer-compare.json").read_text())
        self.assertTrue(proof["same_instructions_and_branch26_targets"])
        self.assertEqual([r["case"] for r in runs], list(timers.CASES))
        self.assertEqual(len({r["build"]["image_sha256"] for r in runs}), 1)
        for r, expected in zip(
            runs,
            ((None, 0, 7680, 768), (None, 0, 0, 19), (710400, 71040, 13459, 633)),
            strict=True,
        ):
            self.assertTrue(r["passed"] and r["locks"]["timer_call_init_executed"])
            self.assertFalse(r["xnu_booted"])
            self.assertEqual(r["stop"], "before-do-cpuid")
            state = r["timers"]
            self.assertTrue(state["returned"] and state["cpu_init_entered"])
            self.assertFalse(state["cpu_init_returned"])
            self.assertEqual(state["empty_queues"], 2)
            self.assertEqual(
                tuple(
                    state[k]
                    for k in (
                        "threshold_ticks",
                        "margin_ticks",
                        "limit_ticks",
                        "interval_ticks",
                    )
                ),
                expected,
            )
            self.assertEqual(r["startup"]["sorted_records"], 60)
            self.assertEqual(r["trace"].count("_lck_ticket_init"), 2)
            self.assertEqual(r["trace"].count("_printf"), int(expected[0] is not None))
            self.assertEqual(r["build"]["providers"]["_do_cpuid"], "observe.o")
            for obj, names in (
                lock_compare.FUNCTIONS | lock_compare.TIMER_FUNCTIONS
            ).items():
                data = proof["objects"][obj]
                self.assertEqual(data["guest_sha256"], r["build"]["objects"][obj])
                self.assertEqual(set(data["functions"]), set(names))

    @unittest.skipUnless(
        os.getenv("T970_TEST_TIMER_COMPARE"), "requires kernel and timer objects"
    )
    def test_objects(self):
        work = Path(os.environ["T970_TEST_TIMER_COMPARE"])
        proof = lock_compare.compare(work, timers=True)
        self.assertTrue(proof["same_instructions_and_branch26_targets"])

    @unittest.skipUnless(os.getenv("T970_TEST_TIMERS"), "requires timers bundle")
    def test_live(self):
        work = Path(os.environ["T970_TEST_TIMERS"])
        for name, data in timer_source.excerpts(work / "xnu-entry/osfmk").items():
            self.assertEqual(data, (work / "xnu-timers/osfmk" / name).read_bytes())
        check = timers.inspect
        for case in timers.CASES:
            with (
                self.subTest(case=case),
                patch.object(timers, "inspect", wraps=check) as spy,
            ):
                run = run_arm(case, boards(), seconds=180, base=work)
                self.assertTrue(run["passed"])
                _, sy, frames, blocks, table = spy.call_args.args
                for i, offsets in enumerate(
                    (
                        (0, 40, 88, 96, 104, 112, 152, 224, 288, 304),
                        (0,),
                        (4,),
                        (0, 48, 56),
                        (4, 16, 40, 80, 104, 152),
                        (0,),
                        (0,),
                        (0,),
                        (0,),
                        (0,),
                    )
                ):
                    for offset in offsets:
                        bad = list(map(bytearray, blocks))
                        bad[i - len(timers.WINDOWS)][offset] ^= 1
                        self.assertRaises(
                            ValueError, check, case, sy, frames, bad, table
                        )
                for k, register in (
                    ("_cpu_init", "SP"),
                    ("_cpu_init", "X30"),
                    ("_timer_call_queue_init", "X00"),
                    ("_lck_ticket_init", "X01"),
                ):
                    bad = dict(frames)
                    bad[k] = dict(frames[k], **{register: 0})
                    self.assertRaises(ValueError, check, case, sy, bad, blocks, table)
