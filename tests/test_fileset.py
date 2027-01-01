import json
import os
import plistlib
import struct
import tempfile
import unittest
from pathlib import Path

import extension_audit
import fileset_check
import lab_fileset as kc
import linked_boot
from inventory import HERE
from native import VA
from tools.xnu.fetch_kc import pinned

ROOT = HERE / "reports/fileset-0.22"


def load(name):
    return json.loads((ROOT / (name + ".json")).read_text())


class Collection(unittest.TestCase):
    def test_word(self):
        for attrs in (0, 1 << 63, (1 << 63) | (2 << 49) | (1 << 48) | (123 << 32)):
            old = attrs | (18 << 51) | 0x1234
            new = kc.kc_word(old, VA + kc.PAD + 0x1234)
            self.assertEqual(new, attrs | (18 << 51) | (kc.PAD + 0x1234))
            self.assertEqual((new >> 30) & 3, 0)
        for word, target in [
            (1 << 62, VA),
            (1 << 44, VA),
            (0, VA - 1),
            (0, VA + (1 << 30)),
        ]:
            self.assertRaises(ValueError, kc.kc_word, word, target)

    def test_prelink_payload(self):
        for enabled in (True, False):
            data = kc.prelink_info(enabled)
            self.assertEqual(data[-1], 0)
            records = plistlib.loads(data[:-1])["_PrelinkInfoDictionary"]
            self.assertEqual(len(records), int(enabled))
            if enabled:
                self.assertEqual(
                    set(records[0]),
                    {
                        "CFBundleIdentifier",
                        "CFBundleVersion",
                        "_PrelinkBundlePath",
                        "CFBundlePackageType",
                    },
                )

    def test_run_modes(self):
        for opts in (
            {"codeless": True},
            {"fileset": True, "chained_control": True},
            {"fileset": True},
        ):
            self.assertRaises(
                ValueError, linked_boot.experiment, Path("."), "base", Path("x"), **opts
            )

    def test_saved_matrix(self):
        self.assertEqual(fileset_check.compare(ROOT), load("summary"))
        self.assertEqual(load("layout")["fixups"], 116549)
        self.assertEqual(load("layout")["authenticated"], 43049)

    def test_mixed_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            for path in ROOT.glob("*.json"):
                (dest / path.name).write_bytes(path.read_bytes())
            for name, key, value in [
                ("repeat", "observation_id", load("first")["observation_id"]),
                ("control", "args", "different"),
                ("layout", "fixups_equal", False),
                ("link", "chained_sha256", "wrong"),
                ("repeat", "iokit_entry", False),
                ("first", "boot_complete_verified", True),
                (
                    "first",
                    "path",
                    [n for n in load("first")["path"] if n != "_static_if_init"],
                ),
                ("probe", "prelink", {**load("probe")["prelink"], "init_results": [0]}),
            ]:
                with self.subTest(field=key):
                    p = dest / (name + ".json")
                    p.write_text(json.dumps({**load(name), key: value}))
                    self.assertRaises(ValueError, fileset_check.compare, dest)
                    p.write_text(json.dumps(load(name)))

    @unittest.skipUnless(
        os.getenv("T970_TEST_FILESET"), "requires the private collection inputs"
    )
    def test_private_member(self):
        base = Path(os.environ["T970_TEST_FILESET"])
        reader = extension_audit.readers(
            Path(os.environ["T970_TEST_EXTENSIONS"]) / "prelink"
        )
        source = pinned(base / "ordered/member.macho", load("link")["chained_sha256"])
        raw, report = kc.assemble(reader, source)
        self.assertEqual(report["sha256"], load("layout")["sha256"])
        self.assertEqual(raw, (base / "lab.macho").read_bytes())
        root = reader.Image(raw)
        child = reader.Image(raw, kc.PAD)
        self.assertEqual(root.entries, {kc.NAME: (VA + kc.PAD, kc.PAD)})
        self.assertIsNone(child.command(kc.FIX))
        self.assertTrue(kc.u32(raw, kc.PAD + 24) & 0x80000000)
        self.assertEqual(root.fixups(), reader.Image(source).fixups())
        self.assertTrue(
            all(
                not (
                    kc.u32(raw, s["command_offset"] + 60) & 2
                    and kc.u32(raw, s["command_offset"] + 60) & 4
                )
                for s in root.segments
            )
        )
        probe, other = kc.assemble(reader, source, codeless=True)
        self.assertEqual(other["sha256"], load("probe")["kernel"]["sha256"])
        self.assertEqual(raw[kc.PAD : -kc.PAD], probe[kc.PAD : -kc.PAD])
        for blob, enabled in ((raw, False), (probe, True)):
            section = reader.Image(blob).sections[0]
            self.assertEqual(
                reader.Image(blob).read(section["va"], section["size"]),
                kc.prelink_info(enabled),
            )
        broken = bytearray(source)
        member = reader.Image(source)
        data = kc.u32(source, member.command(kc.FIX)[0] + 8)
        table = data + kc.u32(source, data + 4)
        indices = struct.unpack_from(f"<{kc.u32(source, table)}I", source, table + 4)
        struct.pack_into("<H", broken, table + next(i for i in indices if i) + 6, 0)
        self.assertRaises(ValueError, kc.assemble, reader, bytes(broken))
