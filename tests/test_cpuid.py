import json
import os
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import cpuid_check as cpu
from arm_start import run_arm
from boards import boards
from inventory import HERE
from tools.xnu import cpuid_compare, cpuid_source


class CPUIdentity(unittest.TestCase):
    def test_geometry(self):
        self.assertEqual(cpu.geometry(0xFF0000001A, False), (64, 4, 1, 256))
        self.assertEqual(cpu.geometry(0xFF0000001A, True), (64, 4, 256, 65536))
        self.assertEqual(cpu.geometry(0x3FF0000003A, True), (64, 8, 1024, 524288))
        self.assertRaises(ValueError, cpu.command, "unknown")
        self.assertRaises(ValueError, cpuid_source.adapt, b"unrecognized")
        self.assertRaises(ValueError, cpuid_source.excerpt, b"unrecognized")

    def test_adapter(self):
        # Supply the ID value from the host and turn the trap into a status.
        source = (HERE / "guest/cpuid/ccidx.inc").read_text()
        body = source[source.index("    uint64_t format") :].replace(
            "__builtin_trap();", "return UINT64_MAX;"
        )
        code = (
            """#include <stdint.h>
static uint64_t encode(uint64_t features, uint64_t ccsidr) {
"""
            + body
            + """
}
int main(void) {
    const uint64_t extended = 1ULL << 20;
    if (encode(0, 0xaabbccdd) != 0xaabbccdd) return 1;
    if (encode(extended,0xff0000001aULL) != ((255<<13)|26)) return 2;
    if (encode(extended,0x3ff0000003aULL) != ((1023<<13)|58)) return 3;
    if (encode(2*extended, 0) != UINT64_MAX) return 4;
    if (encode(extended, 1024<<3) != UINT64_MAX) return 5;
    if (encode(extended, 32768ULL<<32) != UINT64_MAX) return 6;
    if (encode(extended, (32767ULL<<32)|(1023<<3)|7) != UINT64_MAX) return 7;
    return 0;
}
"""
        )
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "test"
            subprocess.run(
                ["cc", "-x", "c", "-o", binary, "-"], input=code, text=True, check=True
            )
            subprocess.run([binary], check=True)

    @unittest.skipUnless(os.getenv("T970_TEST_CPUID"), "requires CPU probes")
    def test_live(self):
        work = Path(os.environ["T970_TEST_CPUID"])
        cpuid_compare.compare(work)
        check = cpu.inspect
        for case in cpu.CASES:
            with (
                self.subTest(case=case),
                patch.object(cpu, "inspect", wraps=check) as spy,
            ):
                result = run_arm(case, boards(), seconds=180, base=work)
                self.assertTrue(result["passed"])
                _, sy, frames, blocks, table = spy.call_args.args
                for index, offset in enumerate(
                    (2, 0, 0, 2, 0, 0, 0, 0, 8, 8, 1, 8, 0, 0, 0, 0, 0, 32, 3)
                ):
                    bad = list(map(bytearray, blocks))
                    key, off, _ = cpu.WINDOWS[index]
                    if index == 8:
                        offset += 48
                    bad[index - len(cpu.WINDOWS)][offset + (sy[key] + off) % 8] ^= 1
                    with self.subTest(window=index, symbol=key):
                        self.assertRaises(
                            ValueError, check, case, sy, frames, bad, table
                        )
                for key, reg in (
                    ("_processor_bootstrap", "X30"),
                    ("_processor_init", "X02"),
                    ("_running_timer_clear", "X00"),
                ):
                    bad = dict(frames)
                    bad[key] = dict(frames[key], **{reg: 0})
                    self.assertRaises(ValueError, check, case, sy, bad, blocks, table)
                bad = list(map(bytearray, blocks))
                struct.pack_into("<Q", bad[-len(cpu.WINDOWS)], 64, 0)
                self.assertRaises(ValueError, check, case, sy, frames, bad, table)

    def test_saved(self):
        proof = json.loads((HERE / "reports/cpuid-compare.json").read_text())
        runs = json.loads((HERE / "reports/cpuid.json").read_text())["cpuid"]
        self.assertEqual([r["case"] for r in runs], list(cpu.CASES))
        self.assertEqual(len({r["build"]["image_sha256"] for r in runs}), 2)
        for r in runs:
            mode = r["case"].split("-")[0]
            fixed = mode == "ccidx"
            d = r["cpuid"]
            self.assertTrue(
                r["passed"] and r["timers"]["cpu_init_returned"] and d["cpu_running"]
            )
            self.assertFalse(
                r["xnu_booted"]
                or d["processor_online"]
                or d["processor_bootstrap_returned"]
            )
            self.assertEqual(r["stop"], "before-running-timer-clear")
            self.assertEqual(d["cache_matches_registers"], fixed)
            self.assertEqual(
                d["xnu_bytes"], [65536, 65536, 524288] if fixed else [256, 256, 512]
            )
            self.assertEqual(d["cache_colors"], 16 if fixed else 0)
            for obj, names in cpuid_compare.FUNCTIONS.items():
                f = proof[obj][mode]
                self.assertEqual(set(f["functions"]), set(names))
                self.assertEqual(f["sha256"], r["build"]["objects"][obj])
                self.assertEqual(
                    f["changed_functions"],
                    ["_machine_read_ccsidr"]
                    if fixed and obj == "machine_cpuid.o"
                    else [],
                )
        for i in (0, 2):
            self.assertEqual(
                runs[i]["cpuid"]["registers"], runs[i + 1]["cpuid"]["registers"]
            )
