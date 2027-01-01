import json
import os
import plistlib
import tempfile
import unittest
from pathlib import Path

import catalogue_check as check
import catalogue_trace as cat
import extension_audit
import lab_fileset
import lab_module
import linked_boot
from inventory import HERE
from tools.xnu.fetch_kc import pinned
from tools.xnu.kc_link import link

REPORTS = HERE / "reports/catalogue-0.26"


def read(name):
    return json.loads((REPORTS / (name + ".json")).read_text())


class Catalogue(unittest.TestCase):
    def test_profiles(self):
        def records(profile):
            data = lab_module.metadata(
                0x4000, 0x10004, "attempt2", (0x8000, 0x14000), profile
            )
            return plistlib.loads(data[:-1])["_PrelinkInfoDictionary"]

        empty, bulk, eager = (records(k) for k in cat.PROFILES)
        self.assertNotIn("IOKitPersonalities", empty[1])
        self.assertEqual(bulk[1]["T970LabPublish"], "bulk")
        bulk[1]["T970LabPublish"] = "eager"
        self.assertEqual(bulk, eager)
        row = eager[1].pop("IOKitPersonalities")["T970LabOnly"]
        self.assertEqual(
            row,
            {
                "IOProviderClass": "T970LabNoDevice",
                "IOClass": "T970LabDriver",
                "IOProbeScore": 970,
            },
        )
        self.assertEqual(eager, empty)
        self.assertNotIn("T970LabPublish", eager[2])
        self.assertRaises(ValueError, records, "unknown")

    def test_wrong_mode(self):
        self.assertRaisesRegex(
            ValueError,
            "requires lifecycle",
            link,
            None,
            None,
            None,
            None,
            catalogue=True,
        )
        self.assertRaisesRegex(
            ValueError,
            "requires lifecycle",
            linked_boot.experiment,
            Path("."),
            "scaled",
            catalogue="eager",
        )
        self.assertRaisesRegex(
            ValueError,
            "requires lifecycle",
            lab_module.metadata,
            0,
            0,
            "ready",
            None,
            "empty",
        )
        self.assertRaisesRegex(
            ValueError,
            "requires provider",
            lab_fileset.assemble,
            None,
            b"",
            catalogue="bulk",
        )

    def test_checkpoint_collisions(self):
        addresses = {name: i for i, name in enumerate(cat.POINTS.values())}
        self.assertRaises(ValueError, cat.extend, {}, {})
        self.assertRaises(ValueError, cat.extend, addresses, {0: "used"})
        watch = {}
        cat.extend(addresses, watch)
        self.assertEqual(set(watch.values()), set(cat.POINTS))

    @unittest.skipUnless(
        os.getenv("T970_TEST_CATALOGUE"), "requires private catalogue build"
    )
    def test_rebuild(self):
        path = Path(os.environ["T970_TEST_CATALOGUE"]) / "linked"
        reader = extension_audit.readers(
            Path(os.environ["T970_TEST_EXTENSIONS"]) / "prelink"
        )
        pins = read("link")
        kernel = pinned(path / "member.macho", pins["chained_sha256"])
        source = pinned(path / "source.o", pins["source_sha256"])
        for idx in (2, 4):
            mode = f"attempt{idx}"
            client = pinned(path / (mode + ".o"), pins["attempts"][idx - 1])
            common = None
            for profile in cat.PROFILES:
                data, layout = lab_fileset.assemble(
                    reader,
                    kernel,
                    module=client,
                    mode=mode,
                    source_obj=source,
                    catalogue=profile,
                )
                layout.pop("points")
                self.assertEqual(layout, read(f"{profile}-{idx}-first")["layout"])
                # Metadata size in the root command changes with the plist.
                payload = data[lab_fileset.PAD : -lab_fileset.PAD]
                if common is None:
                    common = payload
                self.assertTrue(common == payload)
                records = plistlib.loads(data[-lab_fileset.PAD :].rstrip(b"\0"))[
                    "_PrelinkInfoDictionary"
                ]
                self.assertEqual("IOKitPersonalities" in records[1], profile != "empty")
                self.assertNotIn("IOKitPersonalities", records[2])

    def test_saved_observations(self):
        result = check.compare(REPORTS)
        self.assertEqual(result, read("summary"))
        self.assertEqual(
            (result["boots"], result["total_queries"], result["total_load_requests"]),
            (12, 96, 60),
        )
        self.assertEqual(result["boots_visible_without_start"], 4)
        scenarios = result["per_scenario"]
        self.assertEqual(scenarios["eager-2"]["first_visible_step"], 3)
        self.assertEqual(scenarios["eager-4"]["first_visible_step"], 7)
        self.assertIsNone(scenarios["empty-2"]["first_visible_step"])
        self.assertEqual(scenarios["empty-2"]["counts"], [0] * 8)
        self.assertEqual(scenarios["eager-2"]["counts"], [0] * 3 + [1] * 5)
        self.assertEqual(scenarios["eager-2"]["add_calls_per_boot"], 3)
        self.assertEqual(scenarios["eager-2"]["notifications_per_boot"], 1)
        for key in ("bulk-2", "bulk-4", "eager-4"):
            self.assertEqual(scenarios[key]["counts"], [0] * 7 + [1])
        self.assertFalse(scenarios["eager-4"]["client_started_at_end"])

    def test_invalid_observations(self):
        with tempfile.TemporaryDirectory() as t:
            folder = Path(t)
            for p in REPORTS.glob("*.json"):
                (folder / p.name).write_bytes(p.read_bytes())
            reordered = read("eager-2-first")["path"]
            i = reordered.index("catalogue_notify")
            reordered[i - 1], reordered[i] = reordered[i], reordered[i - 1]
            for name, keys, value in [
                ("eager-2-first", ["path"], reordered),
                ("bulk-2-first", ["catalogue", "samples", 3, "count"], 1),
                ("eager-2-repeat", ["catalogue", "samples", 4, "count"], 2),
                ("bulk-4-first", ["catalogue", "samples", 7, "identity"], 2),
                ("eager-2-first", ["catalogue", "samples", 3, "identity"], 1),
                ("eager-4-repeat", ["catalogue", "samples", 7, "client"], 15),
                ("eager-4-first", ["catalogue", "samples", 0, "step"], 1),
                ("empty-2-first", ["catalogue", "samples", 7, "count"], 0xFFFFFFFF),
                ("empty-4-repeat", ["catalogue", "samples", 7, "generation"], 2),
                ("eager-2-first", ["catalogue", "add_matching"], [1, 1, 0]),
                ("bulk-2-first", ["catalogue", "bulk_matching"], [0]),
                ("eager-2-repeat", ["probe", "load_results", 0], 0),
                (
                    "eager-4-repeat",
                    ["observation_id"],
                    read("bulk-4-first")["observation_id"],
                ),
                ("eager-4-first", ["matching_entry"], True),
                ("link", ["catalogue"], False),
            ]:
                with self.subTest(name=name, keys=keys):
                    rec = read(name)
                    node = rec
                    for k in keys[:-1]:
                        node = node[k]
                    node[keys[-1]] = value
                    dst = folder / (name + ".json")
                    dst.write_text(json.dumps(rec))
                    self.assertRaises(ValueError, check.compare, folder)
                    dst.write_bytes((REPORTS / dst.name).read_bytes())
