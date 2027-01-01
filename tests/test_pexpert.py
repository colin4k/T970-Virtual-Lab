import os
import struct
import unittest

import handoff as h
from boards import boards
from cpu_features import cpuinfo, registers
from serial_trace import analyze
from tools.pack_pexpert import pack

A710 = "0010111110211502"
A55 = "0000000000100001"


def example(core=A710, reject=False):
    return "\n".join(
        [
            h.APP,
            h.LOADER,
            h.ENTRY,
            "owned=0x28000000",
            h.EXIT,
            "PE: ENTER",
            f"PE: ISAR1={core} ISAR2=0000000000000000 MMFR0=0000000000101122",
            *([h.PE_REJECT] if reject else h.PE_STEPS),
        ]
    )


class Evidence(unittest.TestCase):
    def test_report_redaction(self):
        data = b"Serial: UNIQUE_ID\nFeatures : fp paca pacg\nFeatures\t: paca fp\n"
        r = cpuinfo(data)
        self.assertNotIn("UNIQUE_ID", str(r))
        self.assertEqual(r["reported_on_lines"], {"paca": 2, "pacg": 1})
        self.assertFalse(r["both_reported_on_all_lines"])
        self.assertTrue(cpuinfo(b"Features: paca pacg")["both_reported_on_all_lines"])
        self.assertEqual(cpuinfo(b"Features: fp")["hardware_support"], "unverified")

    def test_malformed(self):
        for data in [
            b"",
            b"processor: 1",
            b"Features: ",
            b"Features: invalid\0",
            b"x" * ((1 << 20) + 1),
        ]:
            self.assertRaises(ValueError, cpuinfo, data)

    def test_registers(self):
        self.assertEqual(registers(example())["fields"]["API"], 5)
        self.assertFalse(registers(example(A55))["address_reported"])
        r = registers(
            example(A55).replace("ISAR2=0000000000000000", "ISAR2=0000000000001100")
        )
        self.assertTrue(r["address_reported"] and r["generic_reported"])

    def test_component_only(self):
        for case in h.PE_CASES:
            bad = case == "bad-arg"
            log = example(A55 if case == "a55" else A710, bad)
            r = h.verdict(log, case)
            self.assertTrue(r["passed"], r)
            self.assertFalse(r["xnu_booted"])
            self.assertEqual(
                analyze(log.encode())["sessions"][0]["state"],
                "parser_rejection" if bad else "xnu_components_only",
            )

    def test_unexpected_transcripts(self):
        log = example()
        for item in (
            log[:-1],
            example(A55),
            log + "\nPE: FAIL",
            h.PE_PASS + "\n" + log,
            log.replace(h.EXIT, ""),
            log.replace(A710, "123"),
            log.replace(h.PE_STEPS[0], ""),
            log + "\n" + h.PE_REJECT,
        ):
            self.assertFalse(h.verdict(item, "a710")["passed"])
        self.assertFalse(h.verdict(log, "bad-arg")["passed"])
        self.assertFalse(h.verdict(example(reject=True), "a710")["passed"])

    def test_pack_guard(self):
        header = struct.pack("<8I", 0xFEEDFACF, 0x100000C, 0, 2, 1, 8, 0, 0)
        for data in (
            b"",
            header,
            header + struct.pack("<II", 25, 8),
            header + struct.pack("<II", 0x80000034, 8),
        ):
            self.assertRaises(ValueError, pack, data)

    @unittest.skipUnless(os.getenv("T970_TEST_PEXPERT"), "requires parser bundle")
    def test_guest(self):
        for case in h.PE_CASES:
            with self.subTest(case=case):
                result = h.run_case(case, boards())
                self.assertTrue(result["passed"], result)
                self.assertEqual(result["parser_pass_marker"], case != "bad-arg")
                self.assertFalse(result["xnu_booted"])
