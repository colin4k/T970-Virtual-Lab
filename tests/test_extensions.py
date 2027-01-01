import json
import os
import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import extension_audit as audit
import extension_check
import linked_boot
from inventory import HERE
from tools.xnu.fetch_kc import pinned

ROOT = HERE / "reports/extensions-0.20"


def load(name):
    return json.loads((ROOT / (name + ".json")).read_text())


class Extensions(unittest.TestCase):
    def test_topology(self):
        a, b = audit.IMAGE4, audit.AMFI
        rows = [
            {"CFBundleIdentifier": key, "OSBundleLibraries": deps}
            for key, deps in (
                (a, {"common": "1"}),
                (b, {a: "1", "common": "1"}),
                ("common", {}),
            )
        ]
        self.assertEqual(list(audit.closure(rows)), ["common", a, b])
        self.assertRaisesRegex(ValueError, "duplicate", audit.closure, rows + rows[:1])
        self.assertRaisesRegex(ValueError, "missing", audit.closure, rows[:-1])
        rows[-1]["OSBundleLibraries"] = {b: "1"}
        self.assertRaisesRegex(ValueError, "cyclic", audit.closure, rows)

    def test_relocation_is_not_a_scalar(self):
        image = SimpleNamespace(
            section=lambda at: {"name": "__const"},
            read=Mock(return_value=struct.pack("<I", 5)),
        )
        for pos in (408, 412):
            self.assertIsNone(audit.field(image, {408: object()}, pos))
        image.read.assert_not_called()
        self.assertEqual(audit.field(image, {}, 408), 5)
        self.assertRaises(ValueError, audit.field, image, {}, 409)

    def test_wrong_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "kc_image.py"
            path.write_text("raise AssertionError()")
            self.assertRaisesRegex(
                ValueError, "unexpected input", audit.readers, path.parent
            )
            self.assertRaises(ValueError, pinned, path, load("audit")["cache_sha256"])

    def test_checkpoints(self):
        sy = {key: k for k, key in enumerate(linked_boot.EXTENSIONS)}
        self.assertRaises(ValueError, linked_boot.extend_loader, sy, {})
        sy["_vng_policy_conf"] = 100
        self.assertRaises(ValueError, linked_boot.extend_loader, sy, {0: "collision"})
        watch = {}
        linked_boot.extend_loader(sy, watch)
        self.assertEqual(set(watch.values()), set(linked_boot.EXTENSIONS.values()))

    def test_profile(self):
        doc = load("audit")
        self.assertEqual(
            (doc["apple_xnu"], doc["local_profile_xnu"]), ("13432.60.57", "12377.121.6")
        )
        rows = doc["dependency_order"]
        self.assertEqual(len(rows), 14)
        self.assertEqual(sum(e["executable"] for e in rows), 7)
        seen = set()
        for row in rows:
            self.assertTrue(set(row["requires"]) <= seen)
            seen.add(row["id"])
        self.assertEqual(rows[-1]["id"], audit.AMFI)
        self.assertIn(audit.IMAGE4, rows[-1]["requires"])
        self.assertEqual(doc["bindings"]["kernel_targets"], 750)
        self.assertEqual(doc["bindings"]["name_matches"], 740)
        self.assertFalse(doc["abi_verified"] or doc["extensions_loaded"])
        abi = doc["interfaces"]
        self.assertEqual(abi["image4_version"], 20)
        self.assertTrue(abi["image4_version_equal"])
        self.assertEqual(
            (abi["trust_cache_version"], abi["local_clang"]["trust_cache_version"]),
            (5, 4),
        )
        self.assertTrue(abi["entitlements_field_is_fixup"])
        self.assertIsNone(abi["entitlements_version_at_local_offset"])
        self.assertFalse(abi["adjust_context_field_is_fixup"])

    def test_two_cold_boots(self):
        r = extension_check.compare(ROOT)
        self.assertTrue(r["same_stop"] and r["both_stop_missing_image4"])
        self.assertTrue(
            r["booter_path_without_prelink"] and r["only_vnguard_registered"]
        )
        self.assertEqual(r["observed_kext_starts"], [0, 0])
        self.assertTrue(r["amfi_layout_conflict"])
        self.assertEqual(r["unmatched_targets"], 10)
        for name in ["first", "repeat"]:
            run = load(name)
            self.assertEqual(run["provider"]["img4_register_entries"], 0)
            self.assertEqual(run["provider"]["amfi_register_entries"], 0)
            self.assertFalse(run["matching_entry"] or run["bsd_entry"])

    def test_reject_mixed_observations(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for n in ["first", "audit"]:
                (root / (n + ".json")).write_text(json.dumps(load(n)))
            for key, value in [
                ("observation_id", load("first")["observation_id"]),
                ("args", "other"),
                ("extension_entries", {}),
                ("path", []),
                ("vnguard_registrations", 2),
            ]:
                (root / "repeat.json").write_text(
                    json.dumps({**load("repeat"), key: value})
                )
                self.assertRaises(ValueError, extension_check.compare, root)

    @unittest.skipUnless(
        os.getenv("T970_TEST_EXTENSIONS"),
        "requires local pinned kernelcache and trusted build",
    )
    def test_local_collection(self):
        base = Path(os.environ["T970_TEST_EXTENSIONS"])
        doc = audit.audit(
            Path(os.environ["T970_TEST_LINKED"]).resolve(),
            base / "ipsw/26C5035r/kernelcache.decompressed",
            base / "prelink",
            Path(os.environ["T970_TEST_PROVIDER"]),
        )
        self.assertEqual(doc, load("audit"))
