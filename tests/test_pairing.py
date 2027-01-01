import io
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path

import chained_stop
import extension_audit as audit
import pairing_check as pairing
from inventory import HERE
from tools.xnu import fetch_25f71 as fetch
from tools.xnu import macos265 as os26
from tools.xnu.fetch_kc import pinned

ROOT = HERE / "reports/pairing-0.21"


def load(key):
    return json.loads((ROOT / (key + ".json")).read_text())


def identity(chip="0xfe00", digest=b"d" * 48, name="kernelcache.release.vma2"):
    return {
        "Info": {"DeviceClass": "vma2macosap", "RestoreBehavior": "Erase"},
        "ApChipID": chip,
        "ApBoardID": "0x20",
        "Manifest": {"KernelCache": {"Info": {"Path": name}, "Digest": digest}},
    }


def manifest(*rows):
    return {
        "ProductVersion": "26.5",
        "ProductBuildVersion": "25F71",
        "BuildIdentities": rows,
    }


class Pairing(unittest.TestCase):
    def test_build_identity(self):
        self.assertEqual(
            fetch.identity(manifest(identity(), identity()), "vma2"),
            ("kernelcache.release.vma2", b"d" * 48),
        )
        for case in [
            manifest(identity("0x8103")),
            manifest(identity(digest=b"x")),
            manifest(identity(name="kernelcache.release.mac17j")),
            manifest(identity(), identity(digest=b"y" * 48)),
            {**manifest(identity()), "ProductBuildVersion": "26C5035r"},
        ]:
            with self.assertRaises(ValueError):
                fetch.identity(case, "vma2")

    def test_zip_bounds_and_uniqueness(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("a", b"123")
            with self.assertWarns(UserWarning):
                archive.writestr("a", b"4")
            archive.writestr("b", b"xyz")
        with zipfile.ZipFile(stream) as archive:
            for key, limit in [("missing", 5), ("a", 5), ("b", 2)]:
                self.assertRaises(
                    ValueError, fetch.read_member, stream, archive, key, limit, False
                )
            self.assertEqual(fetch.read_member(stream, archive, "b", 3, False), b"xyz")

    def test_distinct_profiles(self):
        for keys in [[], ["vma2", "vma2"], ["wrong"]]:
            self.assertRaisesRegex(
                ValueError, "distinct", fetch.fetch, None, None, keys
            )

    def test_reject_changed_collection(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "kernelcache.decompressed"
            path.write_bytes(b"wrong cache")
            self.assertRaisesRegex(
                ValueError,
                "unexpected input",
                pairing.inspect_cache,
                None,
                None,
                None,
                path,
                load("vma2"),
                None,
                None,
            )

    def test_arm64_page_pair(self):
        calc = chained_stop.load_address
        self.assertEqual(calc(0x4020, 0xF0FFFFE8, 0x910C8108, 8), 0x3320)
        self.assertEqual(calc(0x4020, 0xB0000008, 0x91000108, 8), 0x5000)
        self.assertRaises(ValueError, calc, 0x4020, 0xB0000008, 0x91000129, 8)
        self.assertRaises(ValueError, calc, 0x4020, 0xB0000008, 0x91400108, 8)

    def test_profiles(self):
        header = json.loads(pinned(pairing.BASE, pairing.BASE_SHA))["interfaces"][
            "local_clang"
        ]
        for key in os26.CACHES:
            pairing.check_record(key, load(key), load("link"), header)
        for section, field, value in [
            (None, "cache_sha256", os26.CACHES["mac13g"][-1]),
            (None, "local_sha256", "other"),
            (None, "apple_xnu", "13432.60.57"),
            (None, "extensions_loaded", True),
            ("interfaces", "trust_cache_version", 5),
            ("interfaces", "amfi_initializer_matches_profile", True),
            ("interfaces", "entitlements_field_is_fixup", True),
            ("interfaces", "adjust_context_field_is_fixup", False),
            ("bindings", "name_matches", 742),
        ]:
            doc = load("vma2")
            (doc[section] if section else doc)[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                pairing.check_record("vma2", doc, load("link"), header)

    def test_layout_and_standalone_are_separate(self):
        summary = load("summary")
        self.assertEqual(summary["prior_unmatched_names"], 10)
        self.assertTrue(summary["same_referenced_aliases"])
        self.assertEqual(summary["candidates"].keys(), os26.CACHES.keys())
        for row in summary["candidates"].values():
            self.assertEqual(row["old_unmatched_names_still_referenced"], [])
            self.assertEqual(row["kernel_targets_matched"], 743)
            self.assertEqual(row["nonempty_native_segments"], 10)
            self.assertEqual(row["changed_spans"], [])
            self.assertTrue(row["both_layouts_valid"])
            self.assertEqual(
                (row["auto_layout_bytes"], row["collection_layout_bytes"]),
                (4096, 16384),
            )
        for flag in (
            "abi_verified",
            "boot_verified",
            "fileset_emitted",
            "extensions_loaded",
        ):
            self.assertIs(summary[flag], False)
        run = load("standalone")
        self.assertEqual(run["kernel"]["sha256"], summary["chained_sha256"])
        self.assertEqual(summary["chained_sha256"], load("link")["chained_sha256"])
        self.assertEqual(run["stop"]["nearest_symbol"], "_static_if_init")
        self.assertEqual(run["stop"]["kind"], "exception")
        self.assertFalse(run["iokit_entry"])

    @unittest.skipUnless(
        os.getenv("T970_TEST_PAIRING"), "requires private 25F71 inputs and both links"
    )
    def test_private_comparison(self):
        folder = Path(os.environ["T970_TEST_PAIRING"])
        prelink = Path(os.environ["T970_TEST_EXTENSIONS"]) / "prelink"
        caches = folder / "verify"
        fault = chained_stop.explain(ROOT, folder / "link/chained.macho", prelink)
        self.assertEqual(fault, load("stop"))
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            trace = load("standalone")
            trace["stop"]["far"] = "0x0"
            (temp / "standalone.json").write_text(json.dumps(trace))
            (temp / "link.json").write_text(json.dumps(load("link")))
            self.assertRaisesRegex(
                ValueError,
                "fault not explained",
                chained_stop.explain,
                temp,
                folder / "link/chained.macho",
                prelink,
            )
            trace = load("standalone")
            trace["stop"]["static_if_frame"]["slot"] = "0x0"
            (temp / "standalone.json").write_text(json.dumps(trace))
            self.assertRaisesRegex(
                ValueError,
                "exception frame disagrees",
                chained_stop.explain,
                temp,
                folder / "link/chained.macho",
                prelink,
            )
        result = pairing.compare(ROOT, caches, folder / "link/chained.macho", prelink)
        self.assertEqual(result, load("summary"))
        doc = audit.audit(
            Path(os.environ["T970_TEST_LINKED"]).resolve(),
            caches / "vma2/kernelcache.decompressed",
            prelink,
            Path(os.environ["T970_TEST_PROVIDER"]),
            candidate="vma2",
        )
        self.assertEqual(doc, load("vma2"))
