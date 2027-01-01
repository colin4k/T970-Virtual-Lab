import json
import os
import struct
import tempfile
import unittest
from pathlib import Path

import linked_boot as boot
import provider_trace as trace
from tools.xnu import verify_provider as build


def sample():
    return [
        (key, {"X00": 100 if key == trace.REGISTER else 0}, n)
        for n, key in enumerate(
            (
                trace.ENTRY,
                trace.START,
                trace.POST,
                *trace.POST_TESTS,
                trace.POST + ".return",
                trace.REGISTER,
                trace.REGISTER + ".return",
                trace.PRNG,
                trace.START + ".return",
                "_PE_init_iokit",
                "_InitIOKit",
                trace.VM,
                "_crypto_random_kmem_ctx_size",
                trace.SIZE,
                "_crypto_random_kmem_init",
                trace.INIT,
            )
        )
    ]


def report(name):
    return json.loads(
        (boot.HERE / "reports/provider-0.19" / (name + ".json")).read_text()
    )


class Provider(unittest.TestCase):
    def test_archive_rejected_before_unpacking(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            bad = base / "input"
            bad.write_bytes(b"untrusted")
            with self.assertRaisesRegex(ValueError, "unexpected provider archive"):
                build.prepare(base, base / "trial", bad)
            self.assertFalse((base / "trial").exists())

    def test_replace_only_original(self):
        original = ["prng_random.o"] + ["x"] * 1086
        self.assertEqual(
            build.replace_one(original, "prng_random.o", "new"), ["new"] + original[1:]
        )
        self.assertEqual(original[0], "prng_random.o")
        for bad in [original[:-1], ["x"] * 1087, original[:-1] + [original[0]]]:
            self.assertRaises(
                ValueError, build.replace_one, bad, "prng_random.o", "new"
            )

    def test_direct_bl(self):
        pc = trace.VA
        for instruction, destination in [(0x94000002, pc + 8), (0x97FFFFFF, pc - 4)]:
            text = struct.pack("<III", instruction, 0xD503201F, 0xD503201F)
            self.assertEqual(trace.call_return(text, pc, destination, pc + 12), pc + 4)
        for first, second in [(0x14000002, 0), (0x94000002, 0x94000001)]:
            text = struct.pack("<III", first, second, 0)
            self.assertRaises(ValueError, trace.call_return, text, pc, pc + 8, pc + 12)
        self.assertRaises(ValueError, trace.call_return, text, pc, pc + 8, pc + 16)
        self.assertRaises(ValueError, trace.call_return, text, pc + 1, pc + 8, pc + 12)

    def test_missing_evidence(self):
        rows = sample()
        sy = {"_kpis": 100}
        ok = "verified_through_first_vm_callback"
        self.assertTrue(trace.summarize(rows, sy)[ok])
        for stop in range(len(rows)):
            self.assertFalse(trace.summarize(rows[:stop], sy)[ok])
        self.assertIsNone(trace.summarize(rows[:3], sy)["post_status"])
        self.assertFalse(trace.summarize(rows, {"_kpis": 0})[ok])
        for i in (
            2,
            3 + len(trace.POST_TESTS),
            5 + len(trace.POST_TESTS),
            7 + len(trace.POST_TESTS),
        ):
            changed = sample()
            changed[i][1]["X00"] = 1
            self.assertFalse(trace.summarize(changed, sy)[ok])
        self.assertRaises(ValueError, trace.summarize, rows + rows, sy)
        rows[2], rows[3 + len(trace.POST_TESTS)] = (
            rows[3 + len(trace.POST_TESTS)],
            rows[2],
        )
        self.assertRaises(ValueError, trace.summarize, rows, sy)

    def test_profile_rejects_missing_provider(self):
        self.assertRaises(ValueError, trace.extend, b"", {}, {})
        self.assertRaises(
            ValueError, boot.experiment, Path("."), "progress", provider=True
        )

    def test_short_trace(self):
        short = report("short")
        self.assertEqual(short["stop"]["kind"], "observation-limit")
        status = short["provider"]
        self.assertIsNone(status["post_status"])
        self.assertIsNone(status["registration_status"])
        self.assertFalse(status["verified_through_first_vm_callback"])
        self.assertLess(status["post_test_entries"], len(trace.POST_TESTS))
        self.assertEqual(short["kernel"]["sha256"], report("build")["kernel_sha256"])

    def test_recorded_registration(self):
        result = trace.compare(boot.HERE / "reports/provider-0.19")
        self.assertTrue(result["registration_verified"] and result["same_stop"])
        self.assertFalse(result["both_entered_matching"] or result["both_entered_bsd"])
        for name in ("first", "repeat"):
            r = report(name)
            self.assertEqual(r["stop"]["reason"], "image4-unavailable")
            self.assertEqual(r["path"][-1], "_trust_cache_runtime_init")
            self.assertIn("_vm_commpage_init", r["path"])
            self.assertEqual(r["provider"]["vm_context_init_entries"], 8)
            self.assertEqual(r["provider"]["kmem_init_entries"], 9)
            for key in ["img4_register_entries", "amfi_register_entries"]:
                self.assertEqual(r["provider"][key], 0)
            self.assertFalse(
                r["boot_complete_verified"] or r["matching_entry"] or r["bsd_entry"]
            )

    def test_control(self):
        previous = json.loads(
            (boot.HERE / "reports/linked-0.18/scaled.json").read_text()
        )
        self.assertEqual(report("control"), previous)
        self.assertEqual(previous["args"], build.ARGS)
        self.assertNotIn(trace.REGISTER, previous["path"])

    def test_compare_observations(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def save(name, data):
                (root / (name + ".json")).write_text(json.dumps(data))

            control = report("control")
            save("control", control)
            save(
                "build",
                {
                    "control_link_identical": True,
                    "baseline_sha256": control["kernel"]["sha256"],
                    "kernel_sha256": "new",
                },
            )
            rows = sample()
            run = {
                **control,
                "kernel": {"sha256": "new", "undefined_symbols": 0},
                "path": [n for n, _, _ in rows],
                "observation_id": "one",
                "stop": {"kind": "observation-limit"},
                "provider": trace.summarize(rows, {"_kpis": 100}),
            }
            save("first", run)
            save("repeat", run)
            with self.assertRaisesRegex(ValueError, "separate runs"):
                trace.compare(root)
            run["observation_id"] = "two"
            save("repeat", run)
            self.assertTrue(trace.compare(root)["registration_verified"])
            for field, value in [
                ("args", "unexpected"),
                ("path", run["path"][:-1]),
                ("kernel", control["kernel"]),
                ("provider", {**run["provider"], "post_status": None}),
            ]:
                save("repeat", {**run, field: value})
                self.assertRaises(ValueError, trace.compare, root)

    @unittest.skipUnless(
        os.environ.get("T970_TEST_PROVIDER"), "local internal verification only"
    )
    def test_private_kernel(self):
        image = Path(os.environ["T970_TEST_PROVIDER"])
        sy, info = boot.identify(image, "scaled", trace.REQUIRED)
        self.assertEqual(info, report("first")["kernel"])
        watch = boot.watchpoints(sy)
        trace.extend(image.read_bytes(), sy, watch)
        for _, name in trace.RETURNS:
            self.assertIn(name + ".return", watch.values())
