import json
import os
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path

import platform_check as pc
from arm_start import run_arm
from boards import boards
from inventory import HERE

sys.path.insert(0, str(HERE / "tools/xnu"))
from pe_fixture import platform_tree


class Platform(unittest.TestCase):
    def test_saved(self):
        runs = json.loads((HERE / "reports/platform.json").read_text())["platform"]
        source = json.loads((HERE / "reports/entry-link.json").read_text())["inputs"]
        self.assertEqual([r["case"] for r in runs], list(pc.CASES))
        self.assertEqual(len({r["build"]["image_sha256"] for r in runs}), 1)
        tree = "EFI/UniXNU/Payloads/kernel.macho.adt"
        self.assertEqual(len({r["inputs"][tree] for r in runs}), 3)
        for r in runs:
            self.assertEqual(
                {k: v for k, v in r["inputs"].items() if k != tree},
                {k: v for k, v in runs[0]["inputs"].items() if k != tree},
            )
            self.assertTrue(r["passed"] and r["platform_return_verified"])
            self.assertFalse(r["xnu_booted"])
            self.assertEqual(r["build"]["providers"]["_PE_init_platform"], "pe_init.o")
            for obj in ("pe_init.o", "pe_identify_machine.o", "device_tree.o"):
                self.assertEqual(
                    r["build"]["objects"][obj], source["pexpert/DEVELOPMENT/" + obj]
                )
            self.assertEqual(
                r["trace"][r["trace"].index("_PE_init_platform") + 1 :],
                pc.trace(r["case"]) + ["_lab_done"],
            )
            self.assertEqual(r["platform"]["cpu_hz"], pc.FREQUENCIES[r["case"]])
        for key in ("timebase_hz", "bus_hz", "tree_size", "soc_base", "target"):
            self.assertEqual(runs[1]["platform"][key], runs[2]["platform"][key])

    def test_state(self):
        pe = bytearray(176)
        struct.pack_into("<I", pe, 0, 1)
        pe[56:80] = b"B" * 8 + b"G" * 8 + b"R" * 8
        struct.pack_into("<QQQ", pe, 0x98, 0x1000, 0x2000, 2720)
        data = {"adt_va": "0x1000", "global_pointer": "0x2000", "adt_bytes": 2720}
        rates = [0] * 25
        rates[:3] = [200000000, 1200000000, 19200000]
        rates[9] = 19200000
        rates[12:18] = [rates[0]] * 3 + [rates[1]] * 3
        blocks = [
            pe,
            struct.pack("<25Q", *rates),
            struct.pack("<Q", 0x9000000),
            b"T970LAB\0",
        ]
        self.assertEqual(pc.state("pe-clock", data, blocks)["cpu_hz"], 1200000000)
        self.assertRaises(ValueError, pc.state, "pe-alt", data, blocks)
        self.assertRaises(ValueError, pc.state, "pe-base", data, blocks)
        for i, offset in (
            (0, 0),
            (0, 56),
            (0, 152),
            (0, 160),
            (0, 168),
            (1, 0),
            (1, 8),
            (1, 72),
            (1, 120),
            (2, 0),
            (3, 0),
        ):
            with self.subTest(block=i, offset=offset):
                bad = list(map(bytearray, blocks))
                bad[i][offset] ^= 1
                self.assertRaises(ValueError, pc.state, "pe-clock", data, bad)
        baseline = [pe, bytes(200), bytes(8), bytes(8)]
        self.assertEqual(pc.state("pe-base", data, baseline)["cpu_hz"], 0)

    def test_bad_tree(self):
        self.assertRaises(ValueError, platform_tree, b"unknown", 1200000000)

    @unittest.skipUnless(os.getenv("T970_TEST_PLATFORM"), "requires platform fixture")
    def test_live(self):
        folder = Path(os.environ["T970_TEST_PLATFORM"]) / "platform"
        clock = (folder / "clock.adt").read_bytes()
        old, new = (struct.pack("<Q", f) for f in (1200000000, 1600000000))
        self.assertEqual(clock.count(old), 1)
        self.assertEqual(clock.replace(old, new), (folder / "alt.adt").read_bytes())
        for case in pc.CASES:
            run = run_arm(
                case, boards(), seconds=150, base=Path(os.environ["T970_TEST_PLATFORM"])
            )
            self.assertTrue(run["passed"] and run["platform_return_verified"])

    @unittest.skipUnless(os.getenv("T970_TEST_PLATFORM"), "requires platform fixture")
    def test_wrong_clock(self):
        # Let the payload pass the input manifest, so the rejection must
        # come from the values read back from guest memory.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            folder = root / "platform"
            shutil.copytree(Path(os.environ["T970_TEST_PLATFORM"]) / "platform", folder)
            info = folder / "build-info.json"
            build = json.loads(info.read_text())
            shutil.copyfile(folder / "alt.adt", folder / "clock.adt")
            build["trees"]["clock"] = build["trees"]["alt"]
            info.write_text(json.dumps(build))
            with self.assertRaisesRegex(
                ValueError, "CPU 1600000000 Hz, expected 1200000000 Hz"
            ):
                run_arm("pe-clock", boards(), seconds=150, base=root)
