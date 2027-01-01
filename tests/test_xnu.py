import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path

import handoff as h
from boards import boards
from serial_trace import analyze

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools/xnu"))
import bootstrap as boot
from bsd import arm64e
from evidence import diagnostics, is_error, object_inventory


def transcript(arg="970"):
    return "\n".join(
        [
            h.APP,
            h.LOADER,
            h.ENTRY,
            "owned=0x28000000",
            h.EXIT,
            "BSD: memchr + strsep value=" + arg,
            "PE: ENTER",
            "PE: ISAR1=0010111110211502 ISAR2=0000000000000000 MMFR0=0000022200101122",
            *([h.PE_REJECT] if arg == "971" else h.PE_STEPS),
        ]
    )


class KernelObjects(unittest.TestCase):
    def test_expected(self):
        for case in h.BSD_CASES:
            log = transcript(case[-3:])
            result = h.verdict(log, case)
            self.assertTrue(result["passed"])
            self.assertFalse(result["xnu_booted"])
            self.assertFalse(analyze(log.encode())["macos_verified"])

    def test_wrong_parser(self):
        log = transcript()
        for sample in [
            transcript("971"),
            log.replace("value=970", "value=971"),
            log.replace("value=970", "value=9700"),
            log.replace("BSD:", "OTHER:"),
            log + "\nBSD: repeated",
            log.replace(h.EXIT, ""),
        ]:
            self.assertFalse(h.verdict(sample, "bsd-970")["passed"])
        self.assertFalse(h.verdict(log, "a710")["passed"])
        self.assertFalse(h.verdict(log, "bsd-971")["passed"])

    def test_macho_subtype(self):
        with tempfile.TemporaryDirectory() as d:
            obj = Path(d) / "sample.o"
            for sub in [2, 0x80000002]:
                obj.write_bytes(struct.pack("<4I", 0xFEEDFACF, 0x100000C, sub, 1))
                self.assertEqual(arm64e(obj, 1), sub >> 24)
                self.assertRaises(ValueError, arm64e, obj, 2)
            for data in [b"", struct.pack("<4I", 0xFEEDFACF, 0x100000C, 0, 1)]:
                obj.write_bytes(data)
                self.assertRaises(ValueError, arm64e, obj, 1)

    def test_kernel_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            model = struct.pack("<4I", 0xFEEDFACF, 0x100000C, 0x80000002, 1)
            for name in ("memchr.o", "iokit.cpo", "bad.o.tmp", "log.txt"):
                (root / name).write_bytes(model)
            (root / "broken.o").write_bytes(b"broken")
            (root / "linux.o").write_bytes(b"\x7fELF" + bytes(12))
            found = object_inventory(root)
            self.assertEqual(set(found), {"memchr.o", "iokit.cpo"})
            self.assertEqual(found["iokit.cpo"]["caps"], 128)

    def test_source_excerpt(self):
        self.assertFalse(is_error('  109 | IOLog("syntax error: %s")'))
        self.assertTrue(is_error("x.c:10:1: fatal error: no input"))
        self.assertTrue(is_error("ld: error: missing"))

    def test_build_diagnostics(self):
        raw = """
/private/path.c:1: error: use of unknown builtin '__builtin_xnu_type_summary'
/private/secret:2: error: '__ptrauth' qualifier must take between 1 and 3 arguments
/private/path.c:1: fatal error: 'CoreEntitlements/V2/API.h' file not found
/private/path.c:1: fatal error: '/private/hidden.h' file not found
warning: use of unknown builtin '__builtin_xnu_types_compatible'
"""
        self.assertEqual(
            diagnostics(raw),
            {
                "unknown_builtins": ["__builtin_xnu_type_summary"],
                "compiler_requirements": ["four_argument_ptrauth"],
                "missing_headers": ["CoreEntitlements/V2/API.h"],
            },
        )

    def test_four_object_marker(self):
        for case in h.BSD_CASES:
            log = transcript(case[-3:])
            self.assertFalse(h.verdict(log, case, True)["passed"])
            marked = log.replace("BSD: ", h.KERNEL_MARK + "\nBSD: ")
            self.assertTrue(h.verdict(marked, case, True)["passed"])
            self.assertFalse(h.verdict(marked, case, False)["passed"])
            self.assertFalse(
                h.verdict(marked + "\n" + h.KERNEL_MARK, case, True)["passed"]
            )

    def test_recorded_object_provenance(self):
        reports = Path(__file__).resolve().parents[1] / "reports"
        summary = json.loads((reports / "xnu-clang24.json").read_text())
        runs = json.loads((reports / "kernel-objects.json").read_text())["bsd"]
        self.assertEqual({r["case"] for r in runs}, set(h.BSD_CASES))
        self.assertEqual(len({r["build"]["image_sha256"] for r in runs}), 1)
        for run in runs:
            self.assertTrue(run["passed"])
            self.assertFalse(run["xnu_booted"])
            self.assertIn(h.KERNEL_MARK, run["observed"])
            self.assertEqual(run["build"]["abi_warnings"], 0)
            for section in ("bsd", "pexpert"):
                objects = run["build"][section + "_objects"]
                self.assertEqual(len(objects), 2)
                for name, digest in objects.items():
                    ref = summary[section + "_dependencies"][
                        section + "/DEVELOPMENT/" + name
                    ]
                    self.assertEqual(
                        (digest, 2, 128), (ref["sha256"], ref["subtype"], ref["caps"])
                    )

    def test_machine_diagnostics(self):
        log = """make[7]: *** No rule to make target '/private/work/xnu/osfmk/arm64/missing.c', needed by 'missing.o'.
/private/work/xnu/path.h:9:10: error: use of undeclared identifier 'CPMU_PMC_COUNT'
"""
        self.assertEqual(
            diagnostics(log),
            {
                "missing_sources": ["osfmk/arm64/missing.c"],
                "missing_definitions": ["CPMU_PMC_COUNT"],
            },
        )

    def test_source_lock(self):
        rows = list(boot.inputs())
        self.assertEqual(len({row[0] for row in rows}), len(rows))
        for _, _, _, digest in rows:
            self.assertRegex(digest, "^[0-9a-f]{64}$")
        with tempfile.TemporaryDirectory() as d:
            obj = Path(d) / "archive"
            obj.write_bytes(b"verified")
            digest = boot.sha(obj)
            boot.verify(obj, digest)
            obj.write_bytes(b"changed")
            self.assertRaises(ValueError, boot.verify, obj, digest)

    @unittest.skipUnless(os.getenv("T970_TEST_BSD"), "requires BSD guest directory")
    def test_guest(self):
        for case in h.BSD_CASES:
            with self.subTest(case=case):
                result = h.run_case(
                    case, boards(), seconds=150, base=Path(os.environ["T970_TEST_BSD"])
                )
                self.assertTrue(result["passed"], result)
                self.assertFalse(result["xnu_booted"])
                self.assertFalse(result["build"]["abi_verified"])
                self.assertEqual(result["parser_pass_marker"], case == "bsd-970")
