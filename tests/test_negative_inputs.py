"""Eight negative-input classes with valid controls (AC-R3-46 to AC-R3-53).

Each class has one valid control and one single-change negative case with an
asserted reason code.  The semantic codes are mapped by these tests onto the
existing error texts of the frozen interfaces.
"""

import struct
import tempfile
import unittest

import test_boot_evidence as evidence_fixture
import test_boot_runs as runs_fixture

import boot_evidence as be
import boot_runs as br
import image4_boot
import image4_collection as collection
from boot_evidence import BASE


class VersionClass(unittest.TestCase):
    """AC-R3-46: digest, version and manifest binding."""

    def preflight(self, transform=None):
        with tempfile.TemporaryDirectory() as td:
            roots = runs_fixture.make_roots(td)
            checklist = runs_fixture.make_checklist(roots, transform)
            return br.preflight(roots, runs_fixture.make_receipt(), checklist)

    def test_valid_control(self):
        record = self.preflight()
        self.assertEqual(record["decision"], "admitted")
        self.assertIsNone(record["reason"])
        self.assertEqual(record["exit_code"], 0)
        self.assertFalse(record["started"])
        self.assertEqual(record["launches"], 0)

    def test_digest_mismatch(self):
        def change(checklist, roots):
            checklist["inputs"][0]["expected"] = "0" * 64
            checklist["inputs"][0]["anchors"] = {"published": "0" * 64}

        record = self.preflight(change)
        self.assertEqual(
            (record["decision"], record["reason"]), ("refused", "digest-mismatch")
        )
        self.assertEqual(record["exit_code"], 3)
        self.assertEqual(record["items"][0]["identity_status"], "mismatch")

    def test_version_mismatch(self):
        def change(checklist, roots):
            checklist["versions"]["actual"]["xnu"] = "12377.0.0"

        record = self.preflight(change)
        self.assertEqual(
            (record["decision"], record["reason"]), ("refused", "version-mismatch")
        )
        self.assertEqual(record["exit_code"], 3)

    def test_manifest_binding(self):
        def change(checklist, roots):
            checklist["bundle"]["manifest_inputs"] = ["member", "not-admitted"]

        record = self.preflight(change)
        self.assertEqual(
            (record["decision"], record["reason"]), ("refused", "binding-invalid")
        )
        self.assertEqual(record["exit_code"], 3)


class SymbolClass(unittest.TestCase):
    """AC-R3-47: unique symbol, duplicate definitions and shared addresses."""

    def test_valid_control(self):
        found = be.function_range(evidence_fixture.IMAGE, "_searchChainForUUID")
        self.assertEqual(found["symbol"], "_searchChainForUUID")
        self.assertLess(found["start_rel"], found["end_rel"])
        rules = evidence_fixture.RULES
        self.assertEqual(
            set(rules["by_name"]), {"null-iokit-node", "static-cache-search-fault"}
        )

    def test_same_name_twice(self):
        sections = [("__TEXT_EXEC", "__text", 0x1000, 0x100)]
        symbols = [("_a", 0x1000, 1), ("_a", 0x1020, 1)]
        image = evidence_fixture.build_macho(sections, symbols, None, ())
        with self.assertRaisesRegex(ValueError, "symbol-ambiguous"):
            be.function_range(image, "_a")

    def test_shared_address_multiple_names(self):
        sections = [("__TEXT_EXEC", "__text", 0x1000, 0x100)]
        symbols = [("_a", 0x1000, 1), ("_b", 0x1000, 1)]
        image = evidence_fixture.build_macho(sections, symbols, None, ())
        with self.assertRaisesRegex(ValueError, "symbol-ambiguous"):
            be.function_range(image, "_a")

    def test_missing_symbol(self):
        with self.assertRaisesRegex(ValueError, "symbol-missing"):
            be.function_range(evidence_fixture.IMAGE, "_absent")

    def test_rule_resolution_maps_to_symbol_codes(self):
        probe = evidence_fixture.default_probe()
        broken = {
            **probe,
            "fault_sites": [
                {**probe["fault_sites"][0], "site_rel": 0x5000},
                probe["fault_sites"][1],
            ],
        }
        with self.assertRaisesRegex(ValueError, "symbol-missing"):
            be.resolve_fault_rules(evidence_fixture.IMAGE, {}, broken)


class RegionClass(unittest.TestCase):
    """AC-R3-48: half-open segments against the reserved ranges."""

    RESERVED = ((0x1000, 0x2000, 1), (0x2000, 0x3000, 5))

    def test_adjacent_ranges_pass(self):
        self.assertIsNone(
            collection.validate_segments(
                [(0x1000, 0x2000), (0x2000, 0x3000)], self.RESERVED
            )
        )
        self.assertIsNone(
            collection.validate_segments([(0x1000, 0x1800)], self.RESERVED)
        )

    def test_segment_overlap(self):
        result = collection.validate_segments(
            [(0x1000, 0x2010), (0x2000, 0x3000)], self.RESERVED
        )
        self.assertEqual(result, "segment-overlap")

    def test_reserved_overlap(self):
        self.assertEqual(
            collection.validate_segments([(0x0F00, 0x1800)], self.RESERVED),
            "reserved-overlap",
        )
        self.assertEqual(
            collection.validate_segments([(0x2000, 0x3100)], self.RESERVED),
            "reserved-overlap",
        )


class BranchClass(unittest.TestCase):
    """AC-R3-49: branch displacement range and alignment."""

    def test_boundaries_pass(self):
        pc = 0x10000
        for delta in (-(1 << 27), 134217724):
            self.assertIsNone(collection.validate_branch(pc, pc + delta))
            word = collection.branch(pc, pc + delta)
            self.assertEqual(word >> 26, 5)

    def test_out_of_range(self):
        pc = 0x10000
        for delta in (-(1 << 27) - 4, 1 << 27):
            self.assertEqual(collection.validate_branch(pc, pc + delta), "branch-range")
            with self.assertRaises(ValueError):
                collection.branch(pc, pc + delta)

    def test_alignment(self):
        self.assertEqual(
            collection.validate_branch(0x10002, 0x10000), "branch-alignment"
        )
        self.assertEqual(
            collection.validate_branch(0x10000, 0x10002), "branch-alignment"
        )
        with self.assertRaises(ValueError):
            collection.branch(0x10002, 0x10000)


class AuthClass(unittest.TestCase):
    """AC-R3-50: every authenticated pointer field is kept bit for bit."""

    RECORD = (BASE + 0x1234, 1, 2, 0xE4FE, 1)
    SITE = 0x1000
    FOLLOWING = 0x100C

    def word(self):
        return collection.chain_word(self.SITE, self.FOLLOWING, self.RECORD)

    def test_valid_control_keeps_all_fields(self):
        word = self.word()
        fields = collection.chain_fields(word)
        self.assertEqual(fields["auth"], 1)
        self.assertEqual(fields["key"], 2)
        self.assertEqual(fields["div"], 0xE4FE)
        self.assertEqual(fields["addrDiv"], 1)
        self.assertEqual(fields["target"], 0x1234)
        self.assertIsNone(
            collection.validate_chain_word(word, self.RECORD, self.SITE, self.FOLLOWING)
        )

    def test_field_flips_are_named(self):
        cases = {
            "auth": 1 << 63,
            "key": 1 << 49,
            "div": 1 << 32,
            "addrDiv": 1 << 48,
        }
        for field, mask in cases.items():
            flipped = self.word() ^ mask
            result = collection.validate_chain_word(
                flipped, self.RECORD, self.SITE, self.FOLLOWING
            )
            self.assertEqual(result, ("auth-mismatch", field), field)


def _prop(name, value):
    return struct.pack("<32sI", name, len(value)) + value + bytes(-len(value) % 4)


def _node(props, children):
    header = struct.pack("<II", len(props), len(children))
    return (
        header
        + b"".join(_prop(name, value) for name, value in props)
        + b"".join(children)
    )


def valid_tree():
    leaf = _node([(b"model", b"qemu\0")], [])
    middle = _node([(b"alpha", b"\x01"), (b"beta", b"ab\0")], [leaf])
    root = _node([(b"name", b"device-tree\0")], [middle])
    return bytearray(root)


class AdtClass(unittest.TestCase):
    """AC-R3-51: tree counts, property order, truncation and alignment."""

    def test_valid_control(self):
        self.assertIsNone(image4_boot.validate_tree(bytes(valid_tree())))

    def test_node_count(self):
        data = valid_tree()
        struct.pack_into("<I", data, 4, 0)
        self.assertEqual(image4_boot.validate_tree(bytes(data)), "adt-count")

    def test_property_order(self):
        leaf = _node([(b"model", b"qemu\0")], [])
        middle = _node([(b"beta", b"ab\0"), (b"alpha", b"\x01")], [leaf])
        root = _node([(b"name", b"device-tree\0")], [middle])
        self.assertEqual(image4_boot.validate_tree(bytes(root)), "adt-order")

    def test_truncated(self):
        data = valid_tree()
        self.assertEqual(image4_boot.validate_tree(bytes(data[:-4])), "adt-truncated")

    def test_alignment(self):
        # non-zero padding in the value field
        leaf = _node([(b"model", b"qemu\0")], [])
        middle = _node([(b"alpha", b"\x01"), (b"beta", b"ab\0")], [leaf])
        root = bytearray(_node([(b"name", b"device-tree\0")], [middle]))
        # locate the padding byte of the 3-byte value "ab\0" and change it
        index = root.index(b"beta")
        pad = index + 32 + 4 + 3
        self.assertEqual(root[pad], 0)
        root[pad] = 0x7F
        self.assertEqual(image4_boot.validate_tree(bytes(root)), "adt-alignment")
        # trailing bytes make the extent ambiguous
        self.assertEqual(
            image4_boot.validate_tree(bytes(valid_tree()) + b"\x00\x00\x00\x00"),
            "adt-alignment",
        )


class RegistrationClass(unittest.TestCase):
    """AC-R3-52: Image4 registration interface, return, owner and duplicate."""

    def reason(self, **overrides):
        args = {
            "name": image4_boot.REGISTER,
            "regs": {"X00": 0x3010, "X30": 0x3000},
            "pending": image4_boot.IMAGE4,
            "events": ["com.apple.security.AppleImage4"],
            "interface": 0x3010,
            "registration": 0x3000,
        }
        args.update(overrides)
        return image4_boot.registration_reason(**args)

    def test_valid_control(self):
        self.assertIsNone(self.reason())

    def test_register_interface(self):
        self.assertEqual(
            self.reason(regs={"X00": 0x3014, "X30": 0x3000}), "register-interface"
        )

    def test_register_return(self):
        self.assertEqual(
            self.reason(regs={"X00": 0x3010, "X30": 0x3004}), "register-return"
        )

    def test_register_owner(self):
        self.assertEqual(
            self.reason(pending="com.apple.driver.AppleMobileFileIntegrity"),
            "register-owner",
        )

    def test_register_duplicate(self):
        self.assertEqual(
            self.reason(
                events=["com.apple.security.AppleImage4", image4_boot.REGISTER]
            ),
            "register-duplicate",
        )

    def test_summarize_maps_to_original_text(self):
        rows = [
            (name, {"X00": 0, "X01": 0, "X02": 0, "X30": 0}, 0)
            for name in [
                *image4_boot.boot.POINTS[:5],
                "_PE_set_kc_header",
                "_OSRuntimeSignStructorsInFileset",
            ]
        ]
        rows[5][1].update({"X01": image4_boot.VA, "X02": 0})
        watch = {0x10: "image4.return", 0x20: "module.return"}
        rows += [
            (image4_boot.IMAGE4, {"X30": 0x20, "X00": 0, "X01": 0, "X02": 0}, 0),
            (image4_boot.REGISTER, {"X30": 0x10, "X00": 99, "X01": 0, "X02": 0}, 0),
            ("image4.return", {"X00": 0}, 0),
            ("_panic", {"X00": 0}, 0),
        ]
        with self.assertRaisesRegex(ValueError, "invalid Image4 registration"):
            image4_boot.summarize(
                rows, watch, b"", 1, {"extensions": [image4_boot.IMAGE4]}, ""
            )


class ExceptionClass(unittest.TestCase):
    """AC-R3-53: exception vector, handler and panic ordering."""

    def test_valid_control(self):
        frames = [
            {"kind": "vector", "run_id": "r1"},
            {"kind": "handler", "run_id": "r1"},
            {"kind": "panic", "run_id": "r1"},
        ]
        self.assertIsNone(be.validate_exception_order(frames))

    def test_order_conflict(self):
        frames = [
            {"kind": "panic", "run_id": "r1"},
            {"kind": "vector", "run_id": "r1"},
            {"kind": "handler", "run_id": "r1"},
        ]
        self.assertEqual(be.validate_exception_order(frames), "order-conflict")

    def test_handler_missing(self):
        frames = [{"kind": "vector", "run_id": "r1"}, {"kind": "panic", "run_id": "r1"}]
        self.assertEqual(be.validate_exception_order(frames), "handler-missing")

    def test_panic_missing(self):
        frames = [
            {"kind": "vector", "run_id": "r1"},
            {"kind": "handler", "run_id": "r1"},
        ]
        self.assertEqual(be.validate_exception_order(frames), "panic-missing")

    def test_run_mismatch(self):
        frames = [
            {"kind": "vector", "run_id": "r1"},
            {"kind": "handler", "run_id": "r2"},
            {"kind": "panic", "run_id": "r1"},
        ]
        self.assertEqual(be.validate_exception_order(frames), "run-mismatch")

    def test_broken_order_never_becomes_a_known_stop(self):
        for frames, problem in (
            (
                [
                    {"kind": "panic", "run_id": "r1"},
                    {"kind": "vector", "run_id": "r1"},
                    {"kind": "handler", "run_id": "r1"},
                ],
                "order-conflict",
            ),
            ([{"kind": "vector"}, {"kind": "handler"}], "panic-missing"),
        ):
            status = {
                "entered_kernel": True,
                "finished": True,
                "trace_complete": True,
                "terminal_record": True,
                "observed_points": [evidence_fixture.MODULE_RETURN],
                "run_id": "r1",
                "exception_frames": frames,
            }
            result = be.classify_run(
                [],
                evidence_fixture.fault_iokit(),
                None,
                evidence_fixture.SITES,
                status,
                rules=evidence_fixture.RULES,
                abi=evidence_fixture.ABI,
            )
            self.assertFalse(result["stop"]["known_site"], problem)
            self.assertEqual(result["stop"]["category"], "other-fault", problem)
            self.assertEqual(result["stop"]["reason"], problem)
            guard = be.classify_run(
                [],
                None,
                evidence_fixture.panic_missing_model(),
                evidence_fixture.SITES,
                status,
                rules=evidence_fixture.RULES,
                abi=evidence_fixture.ABI,
            )
            self.assertNotEqual(guard["stop"]["outcome"], "rejected", problem)
            self.assertEqual(guard["stop"]["category"], "unknown", problem)
            self.assertEqual(guard["stop"]["reason"], problem)


class TautologicalChecks(unittest.TestCase):
    """Reviewer/Tester spot check: a tautological check lets the negative pass."""

    def test_region_tautology_breaks_negative(self):
        negative = [(0x1000, 0x2010), (0x2000, 0x3000)]
        reserved = RegionClass.RESERVED
        self.assertEqual(
            collection.validate_segments(negative, reserved), "segment-overlap"
        )
        tautology = lambda *_args, **_kwargs: None
        self.assertIsNone(tautology(negative, reserved))
        self.assertNotEqual(tautology(negative, reserved), "segment-overlap")

    def test_branch_tautology_breaks_negative(self):
        negative = (0x10000, 0x10000 + (1 << 27))
        self.assertEqual(collection.validate_branch(*negative), "branch-range")
        tautology = lambda *_args, **_kwargs: None
        self.assertIsNone(tautology(*negative))

    def test_adt_tautology_breaks_negative(self):
        data = valid_tree()
        struct.pack_into("<I", data, 4, 0)
        self.assertEqual(image4_boot.validate_tree(bytes(data)), "adt-count")
        tautology = lambda *_args, **_kwargs: None
        self.assertIsNone(tautology(bytes(data)))

    def test_symbol_tautology_breaks_negative(self):
        sections = [("__TEXT_EXEC", "__text", 0x1000, 0x100)]
        symbols = [("_a", 0x1000, 1), ("_b", 0x1000, 1)]
        image = evidence_fixture.build_macho(sections, symbols, None, ())
        with self.assertRaises(ValueError):
            be.function_range(image, "_a")
        tautology = lambda *_args, **_kwargs: {"start_rel": 0}
        self.assertEqual(tautology(image, "_a"), {"start_rel": 0})


if __name__ == "__main__":
    unittest.main()
