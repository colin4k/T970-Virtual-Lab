import json
import os
import plistlib
import struct
import tempfile
import unittest
from pathlib import Path

import extension_audit
import lab_fileset
import lab_module
import linked_boot
import module_check
from inventory import HERE
from tools.xnu.fetch_kc import pinned

REPORTS = HERE / "reports/module-0.23"


def load(key):
    return json.loads((REPORTS / (key + ".json")).read_text())


class Module(unittest.TestCase):
    def test_metadata_only_delta(self):
        def records(mode):
            xml = lab_module.metadata(0xFFFFFFF007008000, 0xFFFFFFF007204000, mode)
            return plistlib.loads(xml[:-1])["_PrelinkInfoDictionary"]

        mach, callback = records("ready")
        self.assertEqual([callback], records("missing"))
        self.assertTrue(mach["OSKernelResource"])
        self.assertEqual(
            callback["OSBundleLibraries"],
            {mach["CFBundleIdentifier"]: mach["CFBundleVersion"]},
        )
        self.assertNotIn("IOKitPersonalities", callback)
        self.assertEqual(callback["_PrelinkKmodInfo"], 0xFFFFFFF007204000)
        self.assertEqual(callback["CFBundleIdentifier"], lab_module.BUNDLE)

    def test_no_standalone_probe(self):
        self.assertRaises(
            ValueError,
            linked_boot.experiment,
            Path("."),
            "scaled",
            probe_link=Path("link"),
        )
        self.assertRaises(
            ValueError,
            linked_boot.experiment,
            Path("."),
            "scaled",
            probe_mode="missing",
        )
        self.assertRaises(
            ValueError,
            linked_boot.experiment,
            Path("."),
            "scaled",
            probe_link=Path("link"),
            fileset=True,
            codeless=True,
            extensions=True,
        )

    def test_reject_bad_objects(self):
        for raw in (
            b"",
            bytes(32),
            struct.pack("<5I", 0xFEEDFACF, 0x100000C, 0x80000002, 1, 1),
        ):
            self.assertRaises(ValueError, lab_module.parse_object, raw)

    def test_saved_observations(self):
        summary = module_check.compare(REPORTS)
        self.assertEqual(summary, load("summary"))
        self.assertEqual(
            summary["observations"]["ready"]["callback_results"], [[0], [0]]
        )
        self.assertEqual(summary["observations"]["missing"]["start_calls"], [0, 0])

    def test_inconsistent_reports(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            for p in REPORTS.glob("*.json"):
                (folder / p.name).write_bytes(p.read_bytes())
            for name, keys, value in [
                (
                    "ready-repeat",
                    ["observation_id"],
                    load("missing-first")["observation_id"],
                ),
                ("ready-first", ["probe", "matched_callers"], 0),
                ("ready-repeat", ["probe", "clock_nonzero"], [False]),
                ("ready-repeat", ["probe", "callback_results"], [1]),
                (
                    "ready-first",
                    ["path"],
                    [n for n in load("ready-first")["path"] if n != "probe_start"],
                ),
                ("ready-first", ["layout", "module", "branch_verified"], False),
                ("missing-first", ["probe", "load_results"], [0]),
                ("missing-repeat", ["probe", "start_entries"], 1),
                ("missing-repeat", ["layout", "module", "payload_sha256"], "x" * 64),
                ("missing-first", ["prelink", "init_results"], [0]),
                ("link", ["probe_sha256"], "other"),
            ]:
                with self.subTest(name=name, keys=keys):
                    record = load(name)
                    parent = record
                    for k in keys[:-1]:
                        parent = parent[k]
                    parent[keys[-1]] = value
                    dest = folder / (name + ".json")
                    dest.write_text(json.dumps(record))
                    self.assertRaises(ValueError, module_check.compare, folder)
                    dest.write_bytes((REPORTS / dest.name).read_bytes())

    @unittest.skipUnless(
        os.getenv("T970_TEST_MODULE"), "requires local member and probe object"
    )
    def test_member_and_callbacks(self):
        folder = Path(os.environ["T970_TEST_MODULE"]) / "linked"
        reader = extension_audit.readers(
            Path(os.environ["T970_TEST_EXTENSIONS"]) / "prelink"
        )
        link = load("link")
        source = pinned(folder / "member.macho", link["chained_sha256"])
        obj = pinned(folder / "probe.o", link["probe_sha256"])
        raw, report = lab_fileset.assemble(reader, source, module=obj)
        alt, missing = lab_fileset.assemble(reader, source, module=obj, mode="missing")
        self.assertEqual(
            raw[lab_fileset.PAD : -lab_fileset.PAD],
            alt[lab_fileset.PAD : -lab_fileset.PAD],
        )
        self.assertNotEqual(raw, alt)
        points = report.pop("points")
        self.assertEqual(points, missing.pop("points"))
        self.assertEqual(report, load("ready-first")["layout"])
        self.assertEqual(missing, load("missing-first")["layout"])
        kc = reader.Image(raw)
        extra = kc.fixups()
        for addr, record in reader.Image(source).fixups().items():
            self.assertEqual(extra.pop(addr), record)
        self.assertEqual(
            extra,
            {
                points["kmod"] + offset: (points[name], 1, 0, 0xE4FE, 0)
                for offset, name in [(180, "probe_start"), (188, "probe_stop")]
            },
        )
        self.assertRaises(
            ValueError,
            lab_module.parse_object,
            obj.replace(b"_mach_absolute_time", b"_mach_absolutX_time"),
        )
        self.assertRaises(ValueError, lab_module.parse_object, obj[:-1])
        damaged = bytearray(raw)
        struct.pack_into("<I", damaged, kc.offset(points["clock_return"] - 4, 4), 0)
        self.assertRaisesRegex(
            ValueError,
            "clock import",
            lab_module.verify,
            reader,
            reader.Image(bytes(damaged)),
            reader.Image(source),
            points,
        )
