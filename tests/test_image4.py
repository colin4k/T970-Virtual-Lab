import json
import struct
import unittest

import image4_boot as scenario
import image4_collection as kc
from extension_audit import AMFI, IMAGE4
from inventory import HERE
from native import VA

ROOT = HERE / "reports/image4-0.27"


class Image4(unittest.TestCase):
    def test_linker_range(self):
        for delta in (-(2**27), -4, 0, 4, 2**27 - 4):
            insn = kc.branch(VA, VA + delta)
            self.assertEqual(insn >> 26, 5)
            self.assertEqual(((insn & 0x3FFFFFF) ^ 0x2000000) - 0x2000000, delta // 4)
        for delta in (-(2**27) - 4, 1, 2**27):
            self.assertRaises(ValueError, kc.branch, VA, VA + delta)

    def test_chain(self):
        record = (VA + 123, 1, 2, 0xE4FE, 1)
        word = kc.chain_word(VA, VA + 12, record)
        self.assertEqual(
            word, (1 << 63) | (3 << 51) | (2 << 49) | (1 << 48) | (0xE4FE << 32) | 123
        )
        self.assertEqual(kc.chain_word(VA, VA + 4096, record), word ^ (3 << 51))
        self.assertEqual(kc.chain_word(VA, 0, (VA + 1024, 0, None, None, None)), 1024)
        self.assertRaises(
            ValueError, kc.chain_word, VA, 0, (VA - 1, 0, None, None, None)
        )

    def test_wrong_input(self):
        self.assertRaisesRegex(ValueError, "wrong VMA2", kc.assemble, None, b"", b"")
        self.assertRaises(ValueError, scenario.extend_tree, bytes(2048), "sha384", [])

    def test_missing_trace(self):
        self.assertRaises(ValueError, scenario.summarize, [], {}, b"", 0, {}, "")

    def test_wrong_registration(self):
        order = [
            *scenario.boot.POINTS[:5],
            "_PE_set_kc_header",
            "_OSRuntimeSignStructorsInFileset",
            IMAGE4,
            scenario.REGISTER,
            "image4.return",
            "_panic",
        ]
        rows = [
            (n, {"X00": 3, "X01": VA, "X02": 0, "X30": 1 if n == IMAGE4 else 2}, 0)
            for n in order
        ]
        args = (
            {1: "module.return", 2: "image4.return"},
            b"",
            3,
            {"extensions": [IMAGE4]},
            "",
        )
        for key in ("X00", "X30"):
            rows[8][1][key] += 1
            self.assertRaisesRegex(
                ValueError,
                "invalid Image4 registration",
                scenario.summarize,
                rows,
                *args,
            )
            rows[8][1][key] -= 1
        self.assertRaisesRegex(
            ValueError,
            "unpaired Image4 return",
            scenario.summarize,
            rows[:8] + rows[9:],
            *args,
        )

    def test_adt(self):
        data = bytearray(1024)
        struct.pack_into("<I", data, 4, 4)
        struct.pack_into("<II", data, 100, 5, 1)
        for place, name, count in [(576, b"memory-map", 0), (736, b"cpus", 8)]:
            header = scenario.node(name)
            data[place : place + len(header)] = header
            struct.pack_into("<I", data, place + 4, count)
        props = [
            (name, b"")
            for name in (
                "nvram-bank-size",
                "nvram-bank-count",
                "nvram-current-bank",
                "nvram-proxy-data",
            )
        ]
        out = scenario.extend_tree(data, "sha384", props)
        self.assertEqual(struct.unpack_from("<II", out, 100), (10, 2))
        self.assertEqual(out.count(b"sha2-384"), 1)
        self.assertEqual(out.count(b"manifest-properties"), 1)
        self.assertEqual(scenario.extend_tree(data, "base", []), data)
        self.assertRaises(ValueError, scenario.extend_tree, data, "sha384", props[::-1])

    def test_control_series(self):
        report = json.loads((ROOT / "controls.json").read_text())
        meta = report["build"]
        self.assertFalse(meta["early_amfi"])
        self.assertEqual(len(meta["extensions"]), 6)
        self.assertTrue(
            meta["code_identical"]
            and meta["integrity_fields_identical"]
            and meta["fixups_roundtrip"]
        )
        runs = report["observations"]
        self.assertEqual([r["stage"] for r in runs], [*scenario.STAGES, "sha384"])
        self.assertEqual(
            [r["stop"] for r in runs],
            [
                "missing-product",
                "missing-manifest-properties",
                "null-iokit-node",
                "missing-chrp",
                "missing-hash-method",
                "missing-amfi",
                "missing-amfi",
            ],
        )
        for r in runs:
            self.assertEqual(r["prelink"]["init_results"], [1] * 13)
            self.assertFalse(r["matching"] or r["bsd"])
            self.assertEqual(r["registered"], r["stage"] != "options")
            self.assertEqual(r["image4_started"], r["stage"] == "sha384")
        self.assertEqual(runs[-1], runs[-2])
        for r in runs[-2:]:
            self.assertEqual(r["results"], dict.fromkeys(meta["extensions"], 0))
            self.assertLess(
                r["events"].index("image4.return"), r["events"].index(scenario.TRUST)
            )
            self.assertIn(AMFI, r["events"])
            self.assertNotIn("_amfi_interface_register", r["events"])

    def test_early_policy(self):
        report = json.loads((ROOT / "early.json").read_text())
        self.assertTrue(report["build"]["early_amfi"])
        first, last = report["observations"]
        for r in (first, last):
            self.assertTrue(r["image4_started"] and r["registered"])
            self.assertFalse(r["matching"] or r["bsd"])
            self.assertEqual(
                r["results"], dict.fromkeys(report["build"]["extensions"], 0)
            )
            self.assertEqual(
                r["events"][r["events"].index(AMFI) :][:4],
                [AMFI, "amfi_policy", "_amfi_interface_register", "amfi.return"],
            )
        self.assertEqual(first["stop"], "missing-model")
        self.assertNotIn(scenario.TRUST, first["events"])
        self.assertEqual(last["stage"], "model")
        self.assertEqual(last["stop"], "static-cache-search-fault")
        self.assertEqual(
            last["events"][-4:],
            ["amfi.return", scenario.TRUST, "_load_static_trust_cache", "_panic"],
        )
