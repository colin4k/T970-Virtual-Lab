import json
import os
import struct
import tempfile
import unittest
from pathlib import Path

import extension_audit
import lab_fileset
import lab_module
import lifecycle
import lifecycle_check as check
from inventory import HERE
from tools.xnu.fetch_kc import pinned
from tools.xnu.kc_link import link

REPORTS = HERE / "reports/lifecycle-0.25"


def read(name):
    return json.loads((REPORTS / (name + ".json")).read_text())


class Lifecycle(unittest.TestCase):
    def test_summary(self):
        summary = check.compare(REPORTS)
        self.assertEqual(summary, read("summary"))
        self.assertEqual((summary["boots"], summary["requests"]), (8, 40))
        self.assertEqual(
            summary["totals"],
            {
                "snapshots": 48,
                "source_starts": 8,
                "client_requests": 24,
                "client_starts": 18,
                "client_failures": 12,
                "client_successes": 6,
                "already_started_client_requests": 6,
            },
        )
        self.assertEqual(summary["per_boot"]["attempt3"]["counter_reads"], [3, 2, 1])
        self.assertEqual(
            summary["per_boot"]["attempt4"]["client_state"][-1], "loaded-not-started"
        )
        self.assertEqual(summary["per_boot"]["attempt1"]["client_starts"], 1)

    def test_inconsistent_observations(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            for p in REPORTS.glob("*.json"):
                (folder / p.name).write_bytes(p.read_bytes())
            order = read("attempt2-first")["path"]
            order.remove("countdown_fail")
            for name, keys, value in [
                ("attempt2-first", ["path"], order),
                ("attempt3-first", ["probe", "countdown"], [3, 3, 1]),
                ("attempt4-repeat", ["probe", "snapshots", 5, 2], 15),
                ("attempt2-first", ["probe", "snapshots", 2, 3], 11),
                ("attempt1-first", ["probe", "snapshots", 0, 2], 3),
                ("attempt2-first", ["probe", "snapshots", 1, 2], 3),
                ("attempt4-first", ["probe", "load_results", 2], 0),
                ("attempt1-first", ["probe", "source_entries"], 2),
                ("attempt1-first", ["probe", "start_entries"], 2),
                ("attempt1-first", ["probe", "stop_entries"], 1),
                ("attempt1-first", ["probe", "callback_results"], [0, 5]),
                ("attempt1-first", ["probe", "adjust_outputs"], [0]),
                (
                    "attempt1-first",
                    ["layout", "module", "object_sha256"],
                    read("link")["attempts"][1],
                ),
                (
                    "attempt1-repeat",
                    ["observation_id"],
                    read("attempt4-first")["observation_id"],
                ),
                ("attempt1-first", ["stop", "reason"], "other"),
            ]:
                with self.subTest(name=name, keys=keys):
                    rec = read(name)
                    node = rec
                    for key in keys[:-1]:
                        node = node[key]
                    node[keys[-1]] = value
                    dst = folder / (name + ".json")
                    dst.write_text(json.dumps(rec))
                    self.assertRaises(ValueError, check.compare, folder)
                    dst.write_bytes((REPORTS / dst.name).read_bytes())

    def test_wrong_profile(self):
        self.assertRaisesRegex(
            ValueError, "requires duo", link, None, None, None, None, lifecycle=True
        )

    def test_page_relocation(self):
        pc = 0x200004000
        code = bytearray(108)
        struct.pack_into(
            "<IIII", code, 0x3C, 0x7100093F, 0x540000A2, 0x52800000, 0xD65F03C0
        )
        struct.pack_into("<I", code, 0x54, 0x51000529)
        for offset, (_, word) in lifecycle.OPS.items():
            struct.pack_into("<I", code, offset, word)

        class Image:
            def read(self, va, n):
                return code[va - pc : va - pc + n]

        for pages in [-1048576, -7, 0, 1, 2, 3, 1048575]:
            dest = pc + pages * 4096
            lifecycle.bind(code, pc, dest)
            lifecycle.verify(Image(), pc, dest)
            self.assertRaises(ValueError, lifecycle.verify, Image(), pc, dest + 4)
        for dest in (pc - 1048577 * 4096, pc + 1048576 * 4096, pc + 4):
            self.assertRaises(ValueError, lifecycle.bind, code, pc, dest)

    @unittest.skipUnless(
        os.getenv("T970_TEST_LIFECYCLE"), "requires local lifecycle objects"
    )
    def test_rebuild_variants(self):
        root = Path(os.environ["T970_TEST_LIFECYCLE"]) / "linked"
        reader = extension_audit.readers(
            Path(os.environ["T970_TEST_EXTENSIONS"]) / "prelink"
        )
        pins = read("link")
        kernel = pinned(root / "member.macho", pins["chained_sha256"])
        provider = pinned(root / "source.o", pins["source_sha256"])
        image = reader.Image(kernel)
        first = reference = None
        for idx, mode in enumerate(lifecycle.MODES):
            obj = pinned(root / (mode + ".o"), pins["attempts"][idx])
            data, layout = lab_fileset.assemble(
                reader, kernel, module=obj, source_obj=provider, mode=mode
            )
            pts = layout.pop("points")
            self.assertEqual(layout, read(mode + "-first")["layout"])
            kc = reader.Image(data)
            client = reader.Image(data, kc.entries[lab_module.BUNDLE][1])
            uuid = client.command(27)[0] + 8
            counter = kc.offset(pts["kmod"] - 4, 4)
            self.assertEqual(
                data[uuid : uuid + 16], bytes.fromhex(pins["attempts"][idx])[:16]
            )
            self.assertEqual(struct.unpack_from("<I", data, counter)[0], idx + 1)
            # Normalize exactly the 16-byte UUID and 4-byte countdown.
            normalized = bytearray(data)
            normalized[uuid : uuid + 16] = bytes(16)
            normalized[counter : counter + 4] = bytes(4)
            if idx:
                self.assertTrue(
                    normalized == first, "more than UUID and counter changed"
                )
                self.assertEqual(pts, reference)
                continue
            first, reference = normalized, pts
            extra = kc.fixups()
            for addr, record in image.fixups().items():
                self.assertEqual(extra.pop(addr), record)
            self.assertEqual(
                extra,
                {
                    pts[key] + off: (pts[prefix + name], 1, 0, 0xE4FE, 0)
                    for key, prefix in [("kmod", "probe_"), ("source_kmod", "source_")]
                    for off, name in [(180, "start"), (188, "stop")]
                },
            )
            self.assertRaises(
                ValueError,
                lab_module.parse_object,
                obj,
                imported=lab_module.ADJUST,
                attempt=2,
            )
            for _, word in lifecycle.OPS.values():
                pattern = struct.pack("<I", word)
                self.assertIn(pattern, obj)
                self.assertRaises(
                    ValueError,
                    lab_module.parse_object,
                    obj.replace(pattern, bytes(4)),
                    imported=lab_module.ADJUST,
                    attempt=1,
                )
            damaged = bytearray(data)
            loc = kc.offset(pts["probe_start"] + 0x34, 4)
            damaged[loc + 1] ^= 1
            self.assertRaisesRegex(
                ValueError,
                "counter mapping",
                lab_module.verify,
                reader,
                reader.Image(bytes(damaged)),
                image,
                pts,
            )
