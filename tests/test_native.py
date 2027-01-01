import json
import os
import unittest
from pathlib import Path

import handoff as h
import native as n
from boards import boards


def report(name):
    return json.loads((n.HERE / "reports" / (name + ".json")).read_text())


class Native(unittest.TestCase):
    def setUp(self):
        self.good, self.bad = report("native")["native"]
        g = self.good
        va, pa, args, entry, size = (int(s, 16) for s in g["loader"])
        self.boot = "\n".join(
            [
                h.APP,
                h.LOADER,
                h.ENTRY,
                f"DARWINBOOT: ARM64 va={va:#x} pa={pa:#x} args={args:#x} entry={entry:#x} owned={size:#x}",
                h.EXIT,
            ]
        )
        self.calls = [p["name"] for p in g["checkpoints"]]
        self.symbols = {
            p["name"]: int(p["pc"], 16) + (va - pa if p["name"] in n.COLD else 0)
            for p in g["checkpoints"]
        }
        regs = g["registers"]
        r = {
            f"X{i:02}": int(regs[name], 16)
            for i, name in enumerate(
                ("args", "sctlr", "tcr", "ttbr0", "ttbr1", "vbar", "current_el", "sp")
            )
        }
        r["SP"] = r["X07"]
        for i, key in enumerate(("args", "code", "adt", "stack_write")):
            r[f"X{8 + i:02}"] = int(g["translations"][key]["par"], 16)
            if i:
                r[f"X{11 + i:02}"] = int(g["translations"][key]["va"], 16)
        self.symbols.update(
            _bootstrap_pagetables=r["X03"] + va - pa,
            _intstack_top=r["SP"],
            _ExceptionVectorsBase=r["X05"],
        )
        self.first = {
            "__start": {"X00": args},
            "_start_first_cpu": {"X00": args},
            "_set_mmu_ttb": {"X00": r["X03"]},
            "_arm_init": {"X00": r["X00"]},
            "_kernel_test": {"X00": r["X00"]},
            "_lab_boundary": r,
            "_lab_done": {"SP": r["SP"]},
        }

    def replay(self):
        return n.verify(
            self.boot,
            "bsd-970",
            self.symbols,
            self.calls,
            self.first,
            "\n".join(self.good["parser_output"]),
        )

    def test_entry_and_negative(self):
        self.assertTrue(self.replay()["mmu_verified"])
        self.assertTrue(self.bad["argument_rejected"])
        self.assertFalse(self.bad["topology_verified"])
        self.assertEqual(
            [k for k, v in self.good["inputs"].items() if self.bad["inputs"][k] != v],
            ["EFI/UniXNU/unixnu.toml"],
        )
        entry = {Path(p).name: v for p, v in report("entry-link")["inputs"].items()}
        for item in (self.good, self.bad):
            self.assertFalse(item["arm_init_c_executed"] or item["xnu_booted"])
            for group in ("cold_objects", "bsd_objects", "pexpert_objects"):
                for key, value in item["build"][group].items():
                    self.assertEqual(value, entry[key])

    def test_translations(self):
        r = self.first["_lab_boundary"]
        for key, mask in (
            ("X01", 1),
            ("X04", 4096),
            ("X05", 4096),
            ("X08", 1),
            ("X09", 4096),
            ("X10", 1),
            ("X11", 4096),
            ("SP", 16),
        ):
            with self.subTest(key=key):
                r[key] ^= mask
                self.assertRaises(ValueError, self.replay)
                r[key] ^= mask

    def test_no_shortcut(self):
        self.calls.remove("common_start")
        self.assertRaises(ValueError, self.replay)
        self.calls.insert(2, "common_start")
        self.calls.append("_lab_failed")
        self.assertRaises(ValueError, self.replay)

    def test_trace_decoding(self):
        line = (
            " PC=0000000000000040 "
            + " ".join(f"X{i:02}=0000000000000041" for i in range(31))
            + " SP=0000000000000000\nPSTATE=0\n"
        )
        self.assertEqual(n.decode(line, {64: "_lab_put"})[2], "A")
        self.assertRaises(ValueError, n.decode, line, {})
        self.assertRaises(
            ValueError, n.decode, line.replace("X30", "bad"), {64: "_lab_put"}
        )

    @unittest.skipUnless(os.getenv("T970_TEST_NATIVE"), "requires native entry fixture")
    def test_live(self):
        for case in h.BSD_CASES:
            run = n.run_native(
                case, boards(), seconds=150, base=Path(os.environ["T970_TEST_NATIVE"])
            )
            self.assertTrue(run["mmu_verified"])
            self.assertEqual(run["argument_rejected"], case == "bsd-971")
