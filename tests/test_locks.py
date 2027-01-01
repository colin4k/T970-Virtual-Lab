import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import lock_check as locks
from arm_start import run_arm
from boards import boards
from inventory import HERE
from tools.xnu import lock_compare, lock_source


class Locks(unittest.TestCase):
    def test_specs(self):
        base = 0x10000
        rows = [(0, 0, 0, 0)] * locks.COUNT
        names = {1: "___startup_TUNABLES_spec_LcksOpts"}
        rows[54] = (1, 0, 0, 1)
        for i, rank, name, arg in locks.SPECS:
            names[base + i * 24] = "___startup_LOCKS_entry_" + name + "_1"
            if arg:
                names[i] = arg
            rows[i] = (3, rank, 0, i if arg else 0)
        locks.validate(base, rows, names)
        for i, *_ in locks.SPECS:
            bad = rows.copy()
            bad[i] = (3, rows[i][1], 0, 0x4000)
            self.assertRaises(ValueError, locks.validate, base, bad, names)
        bad = rows.copy()
        bad[9], bad[10] = bad[10], bad[9]
        self.assertRaises(ValueError, locks.validate, base, bad, names)
        self.assertRaises(ValueError, locks.command, "locks-unknown")

    def test_source_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "kern").mkdir()
            (root / "kern/lock_group.c").write_bytes(b"not the pinned version")
            self.assertRaises(ValueError, lock_source.excerpts, root)
        code = lock_source.registration()
        self.assertNotIn(b"lab_lock_boundary", code)
        self.assertIn(b"lab_install_lock(e, i);", code)

    def test_saved(self):
        runs = json.loads((HERE / "reports/locks.json").read_text())["locks"]
        self.assertEqual([r["case"] for r in runs], list(locks.CASES))
        self.assertEqual(len({r["build"]["image_sha256"] for r in runs}), 1)
        proof = json.loads((HERE / "reports/lock-compare.json").read_text())
        self.assertTrue(proof["same_instructions_and_branch26_targets"])
        self.assertEqual(set(proof["objects"]), set(lock_compare.FUNCTIONS))
        for run in runs:
            self.assertTrue(run["passed"] and run["startup"]["bootstrap_returned"])
            self.assertEqual(run["stop"], "before-timer-call-init")
            self.assertFalse(
                run["xnu_booted"] or run["locks"]["timer_call_init_executed"]
            )
            self.assertEqual(run["build"]["providers"]["_timer_call_init"], "observe.o")
            self.assertEqual(run["startup"]["phase"], 3)
            self.assertEqual(run["startup"]["completed_tunables"], 19)
            self.assertEqual(run["startup"]["sorted_records"], 55)
            self.assertEqual(run["locks"]["callbacks"], 16)
            self.assertEqual(
                run["locks"]["groups"]["cpu_lck_grp"], {"id": 2, "rw": 1, "mutexes": 1}
            )
            self.assertEqual(run["trace"].count("_lck_grp_reference"), 7)
            self.assertEqual(run["trace"].count("_hw_lock_init"), 1)
            self.assertEqual(
                run["timeouts"],
                dict(
                    zip(
                        locks.timeout.FIELDS,
                        locks.timeout.expected(locks.profile(run["case"])),
                        strict=True,
                    )
                ),
            )
            for obj, data in proof["objects"].items():
                self.assertEqual(run["build"]["objects"][obj], data["guest_sha256"])
                self.assertEqual(
                    set(data["functions"]), set(lock_compare.FUNCTIONS[obj])
                )
        self.assertEqual([r["locks"]["profiled_mutexes"] for r in runs], [0, 6, 6])

    @unittest.skipUnless(
        os.getenv("T970_TEST_LOCK_COMPARE"), "requires kernel and lab objects"
    )
    def test_objects(self):
        result = lock_compare.compare(Path(os.environ["T970_TEST_LOCK_COMPARE"]))
        self.assertTrue(result["same_instructions_and_branch26_targets"])

    @unittest.skipUnless(os.getenv("T970_TEST_LOCKS"), "requires locks bundle")
    def test_live(self):
        work = Path(os.environ["T970_TEST_LOCKS"])
        for name, data in lock_source.excerpts(work / "xnu-entry/osfmk").items():
            self.assertEqual(data, (work / "xnu-locks/osfmk" / name).read_bytes())
        check = locks.inspect
        for case in locks.CASES:
            with (
                self.subTest(case=case),
                patch.object(locks, "inspect", wraps=check) as spy,
            ):
                run = run_arm(case, boards(), seconds=180, base=work)
                self.assertTrue(run["passed"])
                _, sy, frames, blocks, table = spy.call_args.args
                for i, (k, off, _) in enumerate(locks.WINDOWS):
                    bad = list(map(bytearray, blocks))
                    pos = sy[k] % 8 if k in locks.ATTRS else 4 if off == 216 else 0
                    bad[i - len(locks.WINDOWS)][pos] ^= 1
                    self.assertRaises(ValueError, check, case, sy, frames, bad, table)
                for register in ("X30", "SP"):
                    bad = dict(frames)
                    bad["_timer_call_init"] = dict(
                        frames["_timer_call_init"], **{register: 0}
                    )
                    self.assertRaises(ValueError, check, case, sy, bad, blocks, table)
                bad = list(map(bytearray, blocks))
                bad[0][41 * 24 + 8] = 1
                self.assertRaises(ValueError, check, case, sy, frames, bad, table)
