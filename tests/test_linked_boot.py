import json
import os
import struct
import unittest
from pathlib import Path

import linked_boot as boot
from tools.xnu import running_compare
from tools.xnu.topology import _prop

REPORTS = boot.HERE / "reports"


def load(case):
    return json.loads((REPORTS / "linked-0.18" / (case + ".json")).read_text())


class LinkedBoot(unittest.TestCase):
    def test_control(self):
        reports = [load(c) for c in boot.CASES]
        self.assertEqual([r["case"] for r in reports], list(boot.CASES))
        self.assertEqual(len({r["kernel"]["sha256"] for r in reports[1:]}), 1)
        self.assertNotEqual(
            reports[0]["kernel"]["sha256"], reports[1]["kernel"]["sha256"]
        )
        for r in reports:
            self.assertEqual(r["kernel"]["undefined_symbols"], 0)
            self.assertFalse(r["boot_complete_verified"] or r["bsd_entry"])
            self.assertEqual(r["path"][:6], list(boot.POINTS[:6]))
        self.assertEqual(load("chained")["stop"]["nearest_symbol"], "_static_if_init")
        self.assertEqual(load("base")["stop"]["reason"], "missing-dram-base")
        self.assertEqual(load("dram")["stop"]["reason"], "missing-seed")
        self.assertEqual(load("seed")["stop"]["nearest_symbol"], "_pmap_bootstrap")
        self.assertRaises(ValueError, boot.analyze, "", "", {}, {}, b"")

    def test_iokit(self):
        r = load("scaled")
        self.assertEqual(r["kernel"], load("repeat")["kernel"])
        self.assertEqual(r["stop"], load("repeat")["stop"])
        for run in (r, load("repeat")):
            self.assertEqual(run["boot_timer_indices"], list(range(4)))
            self.assertEqual(run["processor_init_calls"], 8)
            self.assertIn("_kernel_bootstrap_thread", run["path"])
            self.assertIn("_InitIOKit", run["path"])
            self.assertNotIn("_register_crypto_functions", run["path"])
            self.assertEqual(
                run["stop"]["nearest_symbol"], "_crypto_random_kmem_ctx_size"
            )
            self.assertEqual(run["stop"]["far"], "0x150")
            self.assertFalse(run["matching_entry"] or run["boot_complete_verified"])

    @unittest.skipUnless(os.getenv("T970_TEST_LINKED"), "requires linked ARM64e kernel")
    def test_build(self):
        work = Path(os.environ["T970_TEST_LINKED"])
        path = work / "ios-obj-kernel" / boot.TARGET / boot.IMAGE
        sy, info = boot.identify(path, "scaled")
        self.assertEqual(info, load("scaled")["kernel"])
        self.assertRaises(ValueError, boot.identify, path, "chained")
        self.assertEqual(len(boot.watchpoints(sy)), len(boot.POINTS) + 16)
        self.assertEqual(
            running_compare.compare(work),
            json.loads((REPORTS / "running-compare.json").read_text()),
        )
        raw = (work / "running/clock.adt").read_bytes()
        self.assertRaises(ValueError, boot.tree, b"", "base")
        self.assertRaises(ValueError, boot.tree, raw, "invalid")
        a, b = boot.tree(raw, "scaled"), boot.tree(raw, "scaled")
        self.assertNotEqual(a, b)
        self.assertEqual(len(a), load("scaled")["adt_bytes"])
        self.assertEqual(struct.unpack_from("<II", a, 100), (5, 1))
        self.assertIn(_prop(b"dram-base", struct.pack("<Q", boot.PA)), a)
        self.assertIn(_prop(b"dram-size", struct.pack("<Q", boot.WINDOW)), a)
        self.assertIn(_prop(b"name", b"defaults\0"), a)
        self.assertNotIn(b"random-seed", boot.tree(raw, "dram"))
