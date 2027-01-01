import json
import os
import plistlib
import struct
import tempfile
import unittest
from pathlib import Path

import duo_check
import extension_audit
import lab_fileset
import lab_module as lab
from inventory import HERE
from tools.xnu.fetch_kc import pinned

REPORTS = HERE / "reports/duo-0.24"


def load(key):
    return json.loads((REPORTS / (key + ".json")).read_text())


class Duo(unittest.TestCase):
    def test_provider_version_only(self):
        def records(mode):
            xml = lab.metadata(0x10000, 0x20000, mode, (0x14000, 0x24000))
            return plistlib.loads(xml[:-1])["_PrelinkInfoDictionary"]

        ordered = records("paired")
        self.assertEqual(ordered, records("reject"))
        self.assertEqual(
            [x["CFBundleIdentifier"] for x in ordered],
            [lab.MACH, lab.BUNDLE, lab.SOURCE],
        )
        _, client, provider = ordered
        self.assertEqual(client["_PrelinkKmodInfo"], 0x20000)
        self.assertEqual(provider["_PrelinkKmodInfo"], 0x24000)
        self.assertEqual(provider["OSBundleLibraries"], {lab.MACH: "25.5.0"})
        self.assertEqual(provider["OSBundleCompatibleVersion"], "1.0.0")
        self.assertEqual(
            client["OSBundleLibraries"][lab.SOURCE], provider["CFBundleVersion"]
        )
        client["OSBundleLibraries"][lab.SOURCE] = "2.0.0"
        self.assertEqual(ordered, records("incompatible"))

    def test_summary(self):
        self.assertEqual(duo_check.compare(REPORTS), load("summary"))

    @unittest.skipUnless(
        os.getenv("T970_TEST_DUO"), "requires local two-extension build"
    )
    def test_real_objects(self):
        folder = Path(os.environ["T970_TEST_DUO"]) / "linked"
        reader = extension_audit.readers(
            Path(os.environ["T970_TEST_EXTENSIONS"]) / "prelink"
        )
        link = load("link")
        kernel = pinned(folder / "member.macho", link["chained_sha256"])
        client = pinned(folder / "probe.o", link["probe_sha256"])
        source = pinned(folder / "source.o", link["sources"]["source"])
        reject = pinned(folder / "reject.o", link["sources"]["reject"])
        self.assertRaises(ValueError, lab.parse_object, client)
        self.assertRaises(
            ValueError,
            lab.parse_object,
            source.replace(b"_t970_adjust", b"_t970_badapi"),
            bundle=lab.SOURCE,
        )
        self.assertRaises(
            ValueError,
            lab.parse_object,
            client.replace(b"_t970_adjust", b"_t970_badapi"),
            imported=lab.ADJUST,
        )
        base = reader.Image(kernel)
        page = lab.SIZE
        for mode in lab.DUO:
            data, layout = lab_fileset.assemble(
                reader,
                kernel,
                module=client,
                source_obj=reject if mode == "reject" else source,
                mode=mode,
            )
            pts = layout.pop("points")
            self.assertEqual(layout, load(mode + "-first")["layout"])
            if mode == "paired":
                ready = data
                kc = reader.Image(data)
                extra = kc.fixups()
                for addr, record in base.fixups().items():
                    self.assertEqual(extra.pop(addr), record)
                self.assertEqual(
                    extra,
                    {
                        pts[key] + off: (pts[prefix + name], 1, 0, 0xE4FE, 0)
                        for key, prefix in [
                            ("kmod", "probe_"),
                            ("source_kmod", "source_"),
                        ]
                        for off, name in [(180, "start"), (188, "stop")]
                    },
                )
                damaged = bytearray(data)
                struct.pack_into(
                    "<I", damaged, kc.offset(pts["adjust_return"] - 4, 4), 0x94000000
                )
                self.assertRaisesRegex(
                    ValueError,
                    "inter-module branch",
                    lab.verify,
                    reader,
                    reader.Image(bytes(damaged)),
                    base,
                    pts,
                )
            elif mode == "incompatible":
                self.assertEqual(ready[page:-page], data[page:-page])
                self.assertNotEqual(ready[-page:], data[-page:])
            else:
                self.assertEqual(ready[-page:], data[-page:])
                # Only the provider UUID and one instruction differ in the image.
                slots = lab.slots(base, 1, 2)
                start = page + slots[0]["fileoff"]
                text = page + slots[2]["fileoff"]
                self.assertEqual(ready[:start], data[:start])
                self.assertEqual(ready[start + page : text], data[start + page : text])
                self.assertEqual(ready[text + page :], data[text + page :])
                self.assertEqual(
                    sum(
                        ready[i : i + 4] != data[i : i + 4]
                        for i in range(text, text + page, 4)
                    ),
                    1,
                )

    def test_mutations(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            for p in REPORTS.glob("*.json"):
                (folder / p.name).write_bytes(p.read_bytes())
            order = load("paired-first")["path"]
            i, j = order.index("probe_start"), order.index("source_start")
            order[i], order[j] = order[j], order[i]
            for name, keys, value in [
                ("paired-first", ["path"], order),
                ("paired-repeat", ["probe", "adjust_outputs"], [970]),
                ("paired-first", ["probe", "adjust_callers"], 0),
                ("paired-first", ["layout", "module", "cross_call_verified"], False),
                ("incompatible-repeat", ["probe", "source_entries"], 1),
                (
                    "incompatible-first",
                    ["probe", "load_results"],
                    [duo_check.LOAD_ERROR],
                ),
                ("reject-repeat", ["probe", "callback_results"], [0]),
                ("reject-first", ["probe", "start_entries"], 1),
                (
                    "reject-first",
                    ["observation_id"],
                    load("paired-repeat")["observation_id"],
                ),
                (
                    "reject-first",
                    ["layout", "module", "source", "object_sha256"],
                    load("link")["sources"]["source"],
                ),
                ("reject-first", ["stop", "reason"], "other"),
            ]:
                with self.subTest(name=name, keys=keys):
                    obj = load(name)
                    node = obj
                    for k in keys[:-1]:
                        node = node[k]
                    node[keys[-1]] = value
                    p = folder / (name + ".json")
                    p.write_text(json.dumps(obj))
                    self.assertRaises(ValueError, duo_check.compare, folder)
                    p.write_bytes((REPORTS / p.name).read_bytes())

    def test_fault_recovery_requires_complete_evidence(self):
        rows = []
        trace = ""

        def frame(label, lr=77):
            nonlocal trace
            rows.append((label, {"X30": lr}, len(trace)))
            trace += label + "\n"

        for name in ("source_start", "clock_return", "callback_return"):
            frame(name)
        for i in range(5):
            pc = 0x1020 if i == 0 else 0x1048
            trace += (
                "Taking exception 4 [Data Abort] on CPU 0\n...with ESR 0x25/0x9600004f\n"
                f"...with FAR {0x4000 + 4096 * i:#x}\n...with ELR {pc:#x}\n"
            )
            frame("vector-0")
            frame("_sleh_synchronous")
            trace += f"Exception return from AArch64 EL1 to AArch64 EL1 PC {pc:#x}\n"
        frame("summary_cleared")

        def count(frames, text):
            return sum(
                label == "summary_write_fault"
                for label, _, _ in lab.classify_summary(
                    frames, text, {"_bzero": 0x1000}
                )
            )

        self.assertEqual(count(rows, trace), 5)
        self.assertEqual(count(rows[:-1], trace), 0)
        # Only one provider publication may intervene in the catalogue run.
        pub = ("catalogue_publish", {}, rows[2][2])
        with_publish = rows[:3] + [pub] + rows[3:]
        self.assertEqual(count(with_publish, trace), 5)
        self.assertEqual(count(with_publish[:-1], trace), 0)
        self.assertEqual(count(rows[:3] + [pub, pub] + rows[3:], trace), 0)
        self.assertEqual(
            count(rows[:3] + [("catalogue_add", {}, 0)] + rows[3:], trace), 0
        )
        for before, after in [
            ("0x5000", "0x7000"),
            ("0x9600004f", "0x9600004d"),
            ("PC 0x1048", "PC 0x104c"),
            ("ELR 0x1020", "ELR 0x1024"),
        ]:
            self.assertEqual(count(rows, trace.replace(before, after, 1)), 0)
        rows[3][1]["X30"] = 1234
        self.assertEqual(count(rows, trace), 0)
