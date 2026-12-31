import hashlib
import io
import os
import struct
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from boards import boards, check_pe, smoke, validate_payload
from inventory import (
    HERE,
    check_header,
    compare_pit,
    measure,
    probe,
    probe_dir,
    profile,
    scan,
)
from model import plan, projection, replay


def sparse(n=3, tail=b""):
    head = struct.pack("<I4H4I", 0xED26FF3A, 1, 0, 28, 12, 4096, n, 3, 0)
    return (
        head
        + struct.pack("<HHII", 0xCAC1, 0, 1, 4108)
        + bytes(4096)
        + struct.pack("<HHII", 0xCAC2, 0, 1, 16)
        + b"FILL"
        + struct.pack("<HHII", 0xCAC3, 0, 1, 12)
        + tail
    )


class Lab(unittest.TestCase):
    def setUp(self):
        self.d = profile("DVK5")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_all(self):
        for k in ("DWB2", "DVK5"):
            p = profile(k)
            a = plan(p, p["images"])
            self.assertEqual(
                (len(p["rows"]), len(a["items"]), len(a["errors"])), (87, 40, 0)
            )
            self.assertTrue(all(i["matches_reference"] for i in a["items"]))
            self.assertEqual(a["items"][1]["candidates"], [38, 40])
            self.assertEqual(a["items"][2]["candidates"], [39, 41])
            self.assertIsNone(
                next(i["capacity"] for i in a["items"] if i["partition"] == "USERDATA")
            )

    def test_stop(self):
        a = plan(self.d, self.d["images"])
        r = replay(a, "DTBO")
        self.assertEqual(len(r["events"]), 30)
        self.assertEqual(
            [i["partition"] for i in r["events"][-4:]],
            ["BOOT", "RECOVERY", "SUPER", "DTBO"],
        )
        self.assertEqual(r["events"][-1]["code"], -5)
        self.assertEqual(r["skipped_after_fault"], 10)
        self.assertNotEqual(r["before"], r["staged"])
        self.assertEqual(r["before"], r["after"])
        self.assertRaises(ValueError, replay, a, "TYPO")

    def test_cross(self):
        a = plan(self.d, profile("DWB2")["images"])
        self.assertEqual([e.split(":")[0] for e in a["errors"]], ["SUPER", "PRISM"])
        self.assertRaises(ValueError, replay, a)

    def test_collision(self):
        imgs = self.d["images"]
        next(i for i in imgs if i["name"] == "vbmeta.img")["sha256"] = "aa" * 32
        self.assertRaises(ValueError, plan, self.d, imgs)

    def test_sparse(self):
        m = measure(io.BytesIO(sparse()))
        self.assertEqual(m["logical"], 12288)
        self.assertEqual(m["decoded"], len(sparse()))
        self.assertEqual(m["sha256"], hashlib.sha256(sparse()).hexdigest())

    def test_sparse_invalid(self):
        for s in (
            sparse(1),
            sparse(4),
            sparse()[:-2],
            sparse(tail=b"X"),
            sparse(0xFFFFFFFF),
        ):
            self.assertRaises(ValueError, measure, io.BytesIO(s))

    def test_header_bounds(self):
        self.assertRaises(
            ValueError, check_header, "dtbo.img", {"head": b"X" * 32, "logical": 32}
        )
        h = struct.pack(">10I", 0xD7B7AB1E, 80, 32, 32, 1, 32, 4096, 0, 16, 64) + bytes(
            40
        )
        check_header("dtbo.img", {"head": h, "logical": 80})
        self.assertRaises(
            ValueError, check_header, "dtbo.img", {"head": h, "logical": 79}
        )
        self.assertRaises(
            ValueError,
            check_header,
            "boot.img",
            {"head": b"ANDROID!" + bytes(56), "logical": 64},
        )

    def test_disk(self):
        disk = self.root / "disk"
        projection(disk, self.d["rows"])
        with disk.open("rb") as f:
            self.assertEqual(f.read(8), b"T970LAB1")
            f.seek(102163 * 4096)
            self.assertEqual(f.read(8), b"LAB-DTBO")
        self.assertRaises(FileExistsError, projection, disk, self.d["rows"])

    def test_profiles(self):
        b = boards()
        self.assertTrue(b["matches_pins"] and b["same_source_build"])
        self.assertNotEqual(b["tablet"]["loader"], b["qemu"]["loader"])
        self.assertEqual(b["tablet"]["owned_mib"], 640)
        check_pe(HERE / "guest/BOOTAA64.EFI")

    def test_esp(self):
        base = self.root / "EFI/UniXNU"
        folder = base / "Payloads/gts7xlwifi"
        folder.mkdir(parents=True)
        (base / "unixnu.toml").write_text('title = "test"')
        (folder / "kernel.macho").write_bytes(
            bytes.fromhex("cffaedfe0c000001") + bytes(32)
        )
        (folder / "kernel.macho.adt").write_bytes(bytes(32))
        self.assertTrue(validate_payload(self.root, "tablet", boards())["layout_only"])
        self.assertRaises(ValueError, validate_payload, self.root, "qemu", boards())
        (base / "link").symlink_to(folder)
        self.assertRaises(ValueError, validate_payload, self.root, "tablet", boards())

    def test_esp_qemu(self):
        base = self.root / "EFI/UniXNU"
        folder = base / "Payloads"
        folder.mkdir(parents=True)
        (base.parent / "BOOT").mkdir()
        binary = (HERE / "guest/BOOTAA64.EFI").read_bytes()
        (base.parent / "BOOT/BOOTAA64.EFI").write_bytes(binary)
        (folder / "DarwinBoot.efi").write_bytes(binary)
        (base / "unixnu.toml").write_text('[[driver]]\npath="Payloads/DarwinBoot.efi"')
        (folder / "kernel.macho").write_bytes(
            bytes.fromhex("cffaedfe0c000001") + bytes(32)
        )
        (folder / "kernel.macho.adt").write_bytes(bytes(32))
        self.assertTrue(validate_payload(self.root, "qemu", boards())["layout_only"])
        (base / "unixnu.toml").write_text('title="wrong"')
        self.assertRaises(ValueError, validate_payload, self.root, "qemu", boards())

    @unittest.skipUnless(os.environ.get("T970_TEST_QEMU"), "optional VM integration")
    def test_vm(self):
        for bad in (False, True):
            result = smoke(self.d, boards(), corrupt=bad)
            self.assertEqual(result["negative_control"], bad)


@unittest.skipUnless(
    (probe_dir() / "odin_probe.py").is_file(), "needs OdinMac checkout"
)
class Odin(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.file = Path(self.tmp.name) / "custom.tar.md5"
        self.d = profile("DVK5")

    def archive(self, names):
        with tarfile.open(self.file, "w") as t:
            for name in names:
                m = tarfile.TarInfo(name)
                m.size = len(sparse())
                t.addfile(m, io.BytesIO(sparse()))
        md5 = (
            hashlib.md5(self.file.read_bytes(), usedforsecurity=False)
            .hexdigest()
            .encode()
        )
        with self.file.open("ab") as f:
            f.write(md5 + b"  custom.tar\n")

    def test_md5(self):
        self.archive(["super.img"])
        a, i, _ = scan({"AP": self.file}, self.d)
        self.assertEqual(a[0]["md5"], "match")
        self.assertEqual(i[0]["logical"], 12288)
        with self.file.open("r+b") as f:
            f.write(b"x")
        self.assertRaises(ValueError, scan, {"AP": self.file}, self.d)

    def test_members(self):
        for files in (["../super.img"], ["super.img"] * 2, ["unknown"]):
            self.archive(files)
            self.assertRaises(ValueError, scan, {"AP": self.file}, self.d)

    def test_pit(self):
        odin, _ = probe()
        data = odin.HEADER.pack(0x12349876, 87, bytes(20))
        for r in self.d["rows"]:
            values = [r[k] for k in odin.FIELDS]
            data += odin.ENTRY.pack(*values[:9], *[s.encode() for s in values[9:]])
        self.assertTrue(compare_pit(data + bytes(200), self.d)["table_match"])
        self.assertRaises(ValueError, compare_pit, data, profile("DWB2"))
        self.assertRaises(odin.ProbeError, compare_pit, data[:60], self.d)
