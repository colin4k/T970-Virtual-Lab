import hashlib
import json
import os
import struct
import unittest
from pathlib import Path

import arm_start as a
from boards import boards


def saved(name):
    return json.loads((a.HERE / "reports" / (name + ".json")).read_text())


class ColdEntry(unittest.TestCase):
    def test_words(self):
        text = "0000000049004000: 0x0000000000000001 0x0000000000000002\r\n"
        self.assertEqual(a.parse_words(text, a.PA, 16), struct.pack("<QQ", 1, 2))
        self.assertRaises(ValueError, a.parse_words, text, a.PA + 8, 16)
        self.assertRaises(ValueError, a.parse_words, text, a.PA, 24)

    def test_copy(self):
        block = bytearray(a.SIZE)
        struct.pack_into("<HH4xQQQ", block, 0, 2, 2, a.VA, a.PA, a.WINDOW)
        struct.pack_into("<QI", block, 0x60, a.VA + 0x40000, 1024)
        block[0x6C:0x77] = b"t970lab=970"
        addr = a.VA + 0x8000
        pointer = struct.pack("<Q", addr)

        def check(copy, ptr=pointer):
            return a.verify_copy(block, copy, ptr, addr, "t970lab=970")

        self.assertEqual(check(block)["bytes_equal"], 1152)
        self.assertRaises(ValueError, check, block, bytes(8))
        for i in (0, 0x6C, 0x47F):
            bad = block.copy()
            bad[i] ^= 1
            self.assertRaises(ValueError, check, bad)
        struct.pack_into("<Q", block, 0x60, a.VA + a.WINDOW - 16)
        self.assertRaises(ValueError, check, block)

    def test_recorded(self):
        good, changed, trap = saved("arm-init")["arm-init"]
        runtime = saved("arm-init-runtime")["arm-init"]
        for main, quick in zip((good, changed, trap), runtime, strict=True):
            self.assertEqual(main["inputs"], quick["inputs"])
            self.assertEqual(main["trace"], quick["trace"])
            self.assertEqual(main["boot_args"], quick["boot_args"])
            for path, value in saved("runtime-0.8")["runtime_objects"].items():
                self.assertEqual(quick["build"]["objects"][Path(path).name], value)
        linked = saved("entry-link")["inputs"]
        names = {Path(p).name: h for p, h in linked.items()}
        excluded = a.HERE / "guest/arm-init/unused.list"
        for result in (good, changed, trap):
            info = result["build"]
            self.assertTrue(
                result["arm_init_c_entered"] and result["cpu_data_init_returned"]
            )
            self.assertFalse(result["xnu_booted"] or result["platform_expert_executed"])
            self.assertEqual(
                info["unused_sha256"], hashlib.sha256(excluded.read_bytes()).hexdigest()
            )
            self.assertEqual(info["providers"]["_arm_init"], "arm_init.o")
            self.assertEqual(info["providers"]["_PE_init_platform"], "observe.o")
            self.assertEqual(info["objects"]["arm_init.o"], names["arm_init.o"])
            self.assertEqual(info["objects"], good["build"]["objects"])
            self.assertEqual(
                result["boot_args"]["source_sha256"], result["boot_args"]["copy_sha256"]
            )
            self.assertEqual(
                result["trace"].count("_nextsegfromheader"), result["segments_visited"]
            )
        self.assertEqual(good["trace"], changed["trace"])
        self.assertNotEqual(
            good["boot_args"]["source_sha256"], changed["boot_args"]["source_sha256"]
        )
        self.assertEqual(
            [k for k, v in good["inputs"].items() if v != changed["inputs"][k]],
            ["EFI/UniXNU/unixnu.toml"],
        )
        self.assertEqual(trap["trace"][-2:], ["_lab_unavailable", "_lab_failed"])
        self.assertNotIn("_lab_done", trap["trace"])
        self.assertNotIn("_lab_failed", good["trace"])

    @unittest.skipUnless(
        os.getenv("T970_TEST_ARM_INIT"), "requires XNU C entry fixtures"
    )
    def test_live(self):
        for case in a.CASES:
            run = a.run_arm(
                case, boards(), seconds=150, base=Path(os.environ["T970_TEST_ARM_INIT"])
            )
            self.assertTrue(run["passed"])
            self.assertEqual(run["trap_observed"], case == "arm-trap")
