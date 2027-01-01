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
