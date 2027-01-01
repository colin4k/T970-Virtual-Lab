import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import handoff as h
from boards import boards
from serial_trace import analyze

GOOD = [h.APP + "0.1", h.LOADER, h.ENTRY, "owned=0x28000000", h.EXIT, h.PASS]


def valid(items, case="tablet-window"):
    return h.verdict("\n".join(items), case)["passed"]


class Handoff(unittest.TestCase):
    def test_partial_menu_word(self):
        menu = "drivers 1 loaded / 0 failed"
        for end in range(len(menu) + 1):
            self.assertFalse(h.stream_failure(menu[:end]))
        for error in ("FAIL!", "fail ", "FAIL\n", "ASSERT", "panic("):
            self.assertTrue(h.stream_failure(menu + "\n" + error))
        self.assertFalse(valid(GOOD + ["FAIL"]))

    def test_positive(self):
        self.assertTrue(valid(GOOD))
        self.assertFalse(h.verdict("\n".join(GOOD), "tablet-window")["xnu_booted"])

    def test_fail_closed(self):
        for i in range(len(GOOD)):
            self.assertFalse(valid(GOOD[:i] + GOOD[i + 1 :]))
        self.assertFalse(valid(GOOD[::-1]))
        self.assertFalse(valid(GOOD + GOOD))
        self.assertFalse(valid(GOOD + ["panic(cpu 0 caller x)"]))
        self.assertFalse(valid(GOOD[:3] + [h.REFUSED] + GOOD[3:]))

    def test_fault_must_return(self):
        seq = GOOD[:3] + [h.REFUSED, h.BACK]
        self.assertTrue(valid(seq, "bad-adt"))
        for item in [seq[:-1], seq + [h.EXIT], seq + [h.PASS]]:
            self.assertFalse(valid(item, "bad-adt"))

    def test_validation_must_pass(self):
        self.assertFalse(valid(GOOD, "validation"))
        full = GOOD[:2] + [h.REFUSED, h.CHECK, h.VIDEO] + GOOD[2:]
        self.assertTrue(valid(full, "validation"))
        self.assertFalse(valid(full + ["DARWINBOOT-VALIDATION: FAIL"], "validation"))

    def test_trace(self):
        raw = "\n".join(
            GOOD
            + [
                h.APP + "0.2",
                h.LOADER,
                h.ENTRY,
                h.EXIT,
                "Darwin Kernel Version 25.5.0: private name",
                "panic(cpu 0 caller xxx)",
            ]
        )
        r = analyze(raw.encode())
        self.assertEqual(
            [s["state"] for s in r["sessions"]], ["synthetic_only", "fault"]
        )
        self.assertEqual(r["sessions"][-1]["first_fault"]["line"], 12)
        self.assertNotIn("private", json.dumps(r))
        self.assertFalse(r["macos_verified"])
        self.assertRaises(ValueError, analyze, b"unrecognized")

    def test_early_stop(self):
        self.assertEqual(
            analyze(h.EXIT.encode())["sessions"][0]["state"], "waiting_for_entry"
        )
        self.assertEqual(
            analyze(h.REFUSED.encode())["sessions"][0]["state"], "loader_refusal"
        )

    def test_timeout(self):
        _, why = h.collect(
            [sys.executable, "-c", "import time; time.sleep(10)"], "tablet-window", 0.15
        )
        self.assertEqual(why, "timeout")

    def test_missing_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertRaises(
                ValueError, h.run_case, "validation", boards(), base=Path(tmp)
            )

    @unittest.skipUnless(os.getenv("T970_TEST_HANDOFF"), "requires built EFI suite")
    def test_guest(self):
        for case in h.CASES:
            with self.subTest(case=case):
                result = h.run_case(case, boards())
                self.assertTrue(result["passed"], result)
                self.assertEqual(result["fixture_entered"], case != "bad-adt")


class MacAudit(unittest.TestCase):
    def test_conflict(self):
        from macos_audit import PROFILE, compare

        target = {
            "os": {"name": PROFILE, "target": "macosx"},
            "ipsw": {"product": "Mac", "build": "26C5035r"},
            "kernel": {"prelink": {"kernelcache_sha256": "mac"}},
        }
        doc = {
            "board": {"name": "test"},
            "ipsw": {"build": "21H461"},
            "kernel": {"prelink": {"kernelcache_sha256": "ipad"}},
        }
        with tempfile.TemporaryDirectory() as tmp:
            result = compare(doc, target, Path(tmp))
            self.assertIn("ipsw_build_mismatch", result["issues"])
            self.assertIn("kernelcache_pin_mismatch", result["issues"])
            self.assertEqual(target["ipsw"]["build"], "26C5035r")
            (Path(tmp) / "mac.config").touch()
            doc["package"] = {"defconfig": {PROFILE: "mac.config"}}
            doc["os_overrides"] = {
                PROFILE: {
                    "ipsw": target["ipsw"],
                    "kernel": {
                        "defconfig": "mac.config",
                        "config_fragments": ["os:configs/macos.config"],
                        "prelink": target["kernel"]["prelink"],
                    },
                }
            }
            result = compare(doc, target, Path(tmp))
            self.assertEqual(result["issues"], [])
            self.assertFalse(result["hardware_verified"])
