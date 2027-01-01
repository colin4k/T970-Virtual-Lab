import copy
import json
import os
import struct
import unittest
from pathlib import Path
from unittest.mock import patch

import clock_check as clock
from arm_start import run_arm
from boards import boards
from inventory import HERE


class EarlyClock(unittest.TestCase):
    def test_frequency(self):
        header = struct.pack("<32sI", b"timebase-frequency", 8)
        prop = header + struct.pack("<Q", 19200000)
        changed = header + struct.pack("<Q", 24000000)
        self.assertEqual(
            clock.tree(b"pre" + prop + b"post", 24000000), b"pre" + changed + b"post"
        )
        for blob in (b"", prop[:-1], prop * 2, changed, prop + changed):
            self.assertRaises(ValueError, clock.tree, blob, 24000000)
        self.assertRaises(ValueError, clock.tree, prop, 0)

    def test_saved(self):
        runs = json.loads((HERE / "reports/clock.json").read_text())["clock"]
        self.assertEqual([r["case"] for r in runs], list(clock.CASES))
        self.assertEqual(len({r["build"]["image_sha256"] for r in runs}), 1)
        for r, ratio, one in zip(
            runs,
            [(625, 12), (125, 3), (16, 1)],
            [(52, 0), (41, 0), (16, 1)],
            strict=True,
        ):
            self.assertTrue(r["passed"])
            data = r["clock"]
            self.assertFalse(
                r["xnu_booted"]
                or data["startup_executed"]
                or data["timer_interrupt_verified"]
            )
            self.assertEqual(data["timebase_hz"], r["wfe"]["cntfrq_el0"])
            self.assertEqual(data["timebase_hz"], r["platform"]["timebase_hz"])
            self.assertEqual((data["numer"], data["denom"]), ratio)
            self.assertEqual(
                r["trace"][-len(clock.TRACE) - 2 :],
                ["_rtclock_early_init", *clock.TRACE, "_lab_done"],
            )
            self.assertEqual([s["input"] for s in data["samples"]], list(clock.INPUTS))
            single = data["samples"][1]
            self.assertEqual((single["ticks_to_ns"], single["roundtrip_ticks"]), one)
            self.assertEqual(data["samples"][-2]["ns_to_ticks"], data["timebase_hz"])

    @unittest.skipUnless(os.getenv("T970_TEST_CLOCK"), "requires clock guest")
    def test_live(self):
        verify = clock.inspect
        for case in clock.CASES:
            with (
                self.subTest(case=case),
                patch.object(clock, "inspect", wraps=verify) as spy,
            ):
                result = run_arm(
                    case,
                    boards(),
                    seconds=180,
                    base=Path(os.environ["T970_TEST_CLOCK"]),
                )
                self.assertTrue(result["passed"])
                _, frames, blocks = spy.call_args.args
                for idx, block in enumerate(blocks):
                    for offset in range(0, len(block), 4 if idx == 0 else 8):
                        bad = list(map(bytearray, blocks))
                        bad[idx][offset] ^= 1
                        self.assertRaises(ValueError, verify, case, frames, bad)
                for reg in ("X30", "SP"):
                    bad = copy.deepcopy(frames)
                    bad["_kernel_debug_string_early"][reg] += 4
                    self.assertRaisesRegex(
                        ValueError, "clock return", verify, case, bad, blocks
                    )
