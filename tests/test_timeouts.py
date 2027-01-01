import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import timeout_check as t
from arm_start import run_arm
from boards import boards
from inventory import HERE
from tools.xnu.timeout_source import excerpt


class Timeouts(unittest.TestCase):
    @unittest.skipUnless(os.getenv("T970_TEST_TIMEOUTS"), "requires timeout fixture")
    def test_live(self):
        work = Path(os.environ["T970_TEST_TIMEOUTS"])
        source = work / "xnu-entry/osfmk/kern/machine.c"
        self.assertEqual(
            excerpt(source.read_bytes()),
            (work / "xnu-timeouts/osfmk/kern/machine.c").read_bytes(),
        )
        check = t.inspect
        for case in t.CASES:
            with (
                self.subTest(case=case),
                patch.object(t, "inspect", wraps=check) as spy,
            ):
                result = run_arm(case, boards(), seconds=180, base=work)
                self.assertTrue(result["passed"])
                _, sy, frames, blocks, table = spy.call_args.args
                for i in range(len(t.startup.DATA) + 1, len(blocks)):
                    for pos in range(0, len(blocks[i]), 8):
                        bad = list(map(bytearray, blocks))
                        bad[i][pos] ^= 1
                        self.assertRaises(
                            ValueError, check, case, sy, frames, bad, table
                        )
                bad = dict(frames)
                bad["_lab_lock_boundary"] = dict(frames["_lab_lock_boundary"], X00=1)
                self.assertRaises(ValueError, check, case, sy, bad, blocks, table)

    def test_inputs(self):
        self.assertRaises(ValueError, excerpt, b"unrecognized")
        self.assertRaises(ValueError, t.tree, b"", t.CASES[0])
        for name in t.CASES:
            self.assertEqual(len(t.expected(name)), len(t.FIELDS))
            self.assertEqual(t.trace(name).count("_strlcat"), 40)
            self.assertEqual(
                t.trace(name).count("_machine_timeout_init_with_suffix"), 5
            )

    def test_saved(self):
        runs = json.loads((HERE / "reports/timeouts.json").read_text())["timeouts"]
        self.assertEqual([r["case"] for r in runs], list(t.CASES))
        self.assertEqual(len({r["build"]["image_sha256"] for r in runs}), 1)
        for r in runs:
            self.assertTrue(r["passed"] and r["startup"]["timeout_init_executed"])
            self.assertFalse(r["xnu_booted"] or r["startup"]["bootstrap_returned"])
            self.assertEqual(r["stop"], "before-first-lock")
            self.assertEqual(r["startup"]["phase"], 2)
            self.assertEqual(
                r["build"]["providers"]["_machine_timeout_init"], "machine.o"
            )
            self.assertEqual(r["build"]["providers"]["_lab_lock_boundary"], "observe.o")
            self.assertEqual(
                r["timeouts"], dict(zip(t.FIELDS, t.expected(r["case"]), strict=True))
            )
        for k, expected in {
            "lock_us": [312500, 9000, 3000, 1250],
            "ticket_ticks": [3000000, 86400, 28800, 7200],
            "ipi_ms": [100, 14, 21, 21],
            "interrupt_masked_ticks": [12000, 2, 3, 3],
            "mutex_spin": [240, 240, 240, 1200000],
        }.items():
            self.assertEqual([row["timeouts"][k] for row in runs], expected)

    @unittest.skipUnless(shutil.which("cc"), "requires host C compiler")
    def test_concat(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "check"
            subprocess.run(
                [
                    "cc",
                    "-fno-builtin",
                    "-Dstrlcat=lab_concat",
                    HERE / "guest/timeouts/concat.c",
                    "-x",
                    "c",
                    "-",
                    "-o",
                    target,
                ],
                input=r"""
#include <assert.h>
#include <string.h>
size_t lab_concat(char *, const char *, size_t);
int main(void) {
    char a[8]="abc";
    assert(lab_concat(a,"xy",0)==2 && !strcmp(a,"abc"));
    assert(lab_concat(a,"xy",2)==4 && !strcmp(a,"abc"));
    assert(lab_concat(a,"xy",6)==5 && !strcmp(a,"abcxy"));
    assert(lab_concat(a,"bar",7)==8 && !strcmp(a,"abcxyb"));
    return 0;
}
""",
                text=True,
                check=True,
            )
            subprocess.run([target], check=True)
