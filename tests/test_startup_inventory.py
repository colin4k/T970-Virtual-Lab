import json
import os
import struct
import unittest
from pathlib import Path

from tools.xnu import startup_inventory as startup


class StartupInventory(unittest.TestCase):
    def test_records(self):
        image = bytearray(208)
        struct.pack_into("<6I", image, 0, 0xFEEDFACF, 0x100000C, 0x80000002, 1, 1, 152)
        struct.pack_into("<II", image, 32, 25, 152)
        struct.pack_into("<I", image, 96, 1)
        struct.pack_into(
            "<16s16sQQI", image, 104, b"__init_entry_set", b"__BOOTDATA", 0, 24, 184
        )
        struct.pack_into("<IIQQ", image, 184, 2, 7, 0, 0)
        self.assertEqual(startup.records(image), [(2, 7)])
        for off in (0, 20, 36, 96, 120, 144, 152):
            damaged = bytearray(image)
            damaged[off] ^= 1
            self.assertRaises(ValueError, startup.records, damaged)
        self.assertRaises(ValueError, startup.records, image[:-1])

    def test_relocations(self):
        header = "RELOCATION RECORDS FOR [__init_entry_set]:\nOFFSET TYPE VALUE\n"
        rows = "20 Unknown _second\n10 ARM64_RELOC_UNSIGNED _arg\n08 Unknown _first\n"
        self.assertEqual(startup.callbacks(header + rows, 2), ["_first", "_second"])
        for bad in (
            header,
            header + rows + rows,
            rows,
            header + rows.replace("08", "04"),
        ):
            self.assertRaises(ValueError, startup.callbacks, bad, 2)

    def test_saved(self):
        data = json.loads((startup.ROOT / "reports/startup-inventory.json").read_text())
        clock = json.loads((startup.ROOT / "reports/clock.json").read_text())
        self.assertEqual(
            data["image_sha256"], clock["clock"][0]["build"]["image_sha256"]
        )
        self.assertEqual(
            sum(row["entries"] for row in data["callbacks"]), data["entries"]
        )
        self.assertEqual(
            (data["entries"], data["through_locks"], data["through_locks_unavailable"]),
            (49, 35, 32),
        )
        self.assertFalse(data["startup_executed"])

    @unittest.skipUnless(os.getenv("T970_TEST_CLOCK"), "requires clock guest")
    def test_live(self):
        work = Path(os.environ["T970_TEST_CLOCK"])
        report = startup.inspect(work, work / "clock")
        saved = json.loads(
            (startup.ROOT / "reports/startup-inventory.json").read_text()
        )
        self.assertEqual(report["callbacks"], saved["callbacks"])
        self.assertEqual(report["entries"], saved["entries"])
