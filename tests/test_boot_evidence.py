"""Offline evidence model tests (AC-R3-06 to AC-R3-22 and X1 to X10)."""

import hashlib
import struct
import unittest

import boot_evidence as be
from boot_evidence import BASE

OUTER_START = 0x1000
OUTER_END = 0x1040
SEARCH_START = 0x1040
SEARCH_SITE = 0x1060
IOKIT_START = 0x1100
IOKIT_SITE = 0x1120
TAIL_START = 0x2400
TEXT_START = 0x1000
TEXT_SIZE = 0x2000
TEXT_END = TEXT_START + TEXT_SIZE
MODULE_ENTRY = 0x1800
MODULE_RETURN = 0x1014
OUTER_RETURN = 0x1184
INTERFACE_REL = 0x1FF0
FIELD_OFFSET = 0x10
ENTRY_SP = BASE + 0x8000
OTHER_SP = BASE + 0x9000
ADRP_INTERFACE = 0x90000000
ADD_INTERFACE = 0x91000000 | (0xFF0 << 10)
LDR_FIELD = 0xF9400000 | ((FIELD_OFFSET // 8) << 10)


def ldr_word(width, imm12, rt, rn):
    bits = {1: 0, 2: 1, 4: 2, 8: 3}[width]
    return (bits << 30) | (0x39 << 24) | (1 << 22) | (imm12 << 10) | (rn << 5) | rt


SEARCH_OPCODE = ldr_word(1, 9, 8, 19)
IOKIT_OPCODE = ldr_word(8, 0, 1, 0)
BLR_WORD = 0xD63F0000 | (0 << 5)  # blr x0
OUTER_CALL_WORD = 0x94000000 | (((OUTER_START - 0x1180) // 4) & 0x03FFFFFF)


def build_macho(sections, symbols=(), starts=None, words=(), undefined=()):
    """Build a minimal 64-bit Mach-O image with file offset == relative address."""
    has_symtab = bool(symbols or undefined)
    ncmd = 1 + (1 if has_symtab else 0) + (1 if starts is not None else 0)
    segment_size = 72 + 80 * len(sections)
    symtab_size = 24 if has_symtab else 0
    starts_size = 16 if starts is not None else 0
    sizeofcmds = segment_size + symtab_size + starts_size
    header = struct.pack(
        "<8I", 0xFEEDFACF, 0x0100000C, 0x80000002, 2, ncmd, sizeofcmds, 0, 0
    )
    end = max(addr + size for _, _, addr, size in sections)
    segment = struct.pack(
        "<II16sQQQQIIII",
        0x19,
        segment_size,
        b"__TEXT_EXEC".ljust(16, b"\0"),
        BASE,
        end,
        0,
        end,
        5,
        5,
        len(sections),
        0,
    )
    for segment_name, name, addr, size in sections:
        segment += struct.pack(
            "<16s16sQQIIIIIIII",
            name.encode().ljust(16, b"\0"),
            segment_name.encode().ljust(16, b"\0"),
            BASE + addr,
            size,
            addr,
            2,
            0,
            0,
            0,
            0,
            0,
            0,
        )
    data = bytearray(header + segment)
    extra = bytearray()
    if has_symtab:
        table = bytearray()
        strings = bytearray(b"\0")
        entries = [(name, value, 0x0E, sect) for name, value, sect in symbols]
        entries += [(name, 0, 0x01, 0) for name in undefined]
        for name, value, ntype, sect in entries:
            index = len(strings)
            strings += name.encode() + b"\0"
            table += struct.pack(
                "<IBBHQ",
                index,
                ntype,
                sect,
                0,
                BASE + value if ntype == 0x0E else 0,
            )
        symoff = end + len(extra)
        extra += table
        stroff = end + len(extra)
        extra += strings
        data += struct.pack(
            "<6I", 0x2, symtab_size, symoff, len(entries), stroff, len(strings)
        )
    if starts is not None:
        blob = bytearray()
        previous = sections[0][2]
        for value in starts:
            delta = value - previous
            previous = value
            while True:
                byte = delta & 0x7F
                delta >>= 7
                blob.append(byte | (0x80 if delta else 0))
                if not delta:
                    break
        blob.append(0)
        dataoff = end + len(extra)
        extra += blob
        data += struct.pack("<4I", 0x26, starts_size, dataoff, len(blob))
    assert len(data) == 32 + sizeofcmds
    data = data.ljust(end, b"\0") + extra
    for offset, word in words:
        struct.pack_into("<I", data, offset, word)
    return bytes(data)


def default_image():
    sections = [("__TEXT_EXEC", "__text", TEXT_START, TEXT_SIZE)]
    symbols = [
        ("_load_static_trust_cache", OUTER_START, 1),
        ("_searchChainForUUID", SEARCH_START, 1),
        ("_PE_init_iokit", IOKIT_START, 1),
        ("_tail_symbol", TAIL_START, 1),
    ]
    words = [
        (SEARCH_SITE, SEARCH_OPCODE),
        (IOKIT_SITE, IOKIT_OPCODE),
        (0x1000, ADRP_INTERFACE),
        (0x1004, ADD_INTERFACE),
        (0x100C, LDR_FIELD),
        (0x1010, BLR_WORD),
        (0x1180, OUTER_CALL_WORD),
        (0x2440, 0xD503201F),
    ]
    starts = [SEARCH_START, IOKIT_START, 0x1200]
    return build_macho(sections, symbols, starts, words)


IMAGE = default_image()
IMAGE_SHA = hashlib.sha256(IMAGE).hexdigest()


def default_probe():
    return {
        "schema": "trustcache-return-abi-1",
        "layout": {
            "component": {"shift": 0, "bits": 8},
            "error": {"shift": 8, "bits": 8},
            "uniqueError": {"shift": 16, "bits": 16},
        },
        "error_table": dict(be.ERROR_TABLE),
        "cache_types": ["0", "1", "2"],
        "fault_sites": [
            {
                "name": "null-iokit-node",
                "symbol": None,
                "site_rel": IOKIT_SITE,
                "instruction": f"{IOKIT_OPCODE:08x}",
                "esr": "0x96000005",
                "access": "read",
                "far_rule": "null",
                "requires_events": [],
            },
            {
                "name": "static-cache-search-fault",
                "symbol": None,
                "site_rel": SEARCH_SITE,
                "instruction": f"{SEARCH_OPCODE:08x}",
                "esr": "0x96000005",
                "access": "read",
                "far_rule": "effective",
                "requires_events": ["amfi.return", "_load_static_trust_cache"],
            },
        ],
    }


SYMBOLS = {
    name: BASE + value
    for name, value, _ in [
        ("_load_static_trust_cache", OUTER_START, 1),
        ("_searchChainForUUID", SEARCH_START, 1),
        ("_PE_init_iokit", IOKIT_START, 1),
    ]
}
PROBE = default_probe()
RULES = be.resolve_fault_rules(IMAGE, SYMBOLS, PROBE)
ABI = RULES["abi"]


def default_ranges(**overrides):
    ranges = {
        "outer": {
            "symbol": "_load_static_trust_cache",
            "start_rel": OUTER_START,
            "end_rel": OUTER_END,
        },
        "module_symbol": "_AMFI",
        "interface_rel": INTERFACE_REL,
        "relocations": [
            {"symbol": "_AMFI", "site_rel": 0x2000, "target_rel": MODULE_ENTRY}
        ],
        "imports": {"_AMFI": {"offset_rel": MODULE_ENTRY}},
    }
    ranges.update(overrides)
    return ranges


COLLECTION = bytes(0x2000)
SITES = be.static_load_sites(IMAGE, COLLECTION, default_ranges())


def entry_frame(x30=None, sp=ENTRY_SP, **extra_regs):
    regs = {"X30": BASE + MODULE_RETURN if x30 is None else x30, "SP": sp}
    regs.update(extra_regs)
    return {"name": be.MODULE_ENTRY_NAME, "regs": regs}


def return_frame(raw=0, x30=None, sp=ENTRY_SP, offset_rel=MODULE_RETURN):
    regs = {"X30": BASE + MODULE_RETURN if x30 is None else x30, "SP": sp}
    if raw is not None:
        regs["X00"] = raw
    return {"name": be.MODULE_RETURN_NAME, "regs": regs, "offset_rel": offset_rel}


def successful_frames(raw=0):
    return [
        {
            "name": "_load_static_trust_cache",
            "regs": {"X30": BASE + OUTER_RETURN, "SP": ENTRY_SP},
            "offset_rel": OUTER_START,
        },
        entry_frame(),
        return_frame(raw),
        {
            "name": "outer.return",
            "regs": {"X30": BASE + OUTER_RETURN, "SP": ENTRY_SP},
            "offset_rel": OUTER_RETURN,
        },
    ]


def fault_search(far=None, elr=None, esr=0x96000005, opcode=SEARCH_OPCODE, base=0x4000):
    return {
        "elr": BASE + SEARCH_SITE if elr is None else elr,
        "esr": esr,
        "far": base + 9 if far is None else far,
        "opcode": opcode,
        "regs": {"X19": base},
    }


def fault_iokit():
    return {
        "elr": BASE + IOKIT_SITE,
        "esr": 0x96000005,
        "far": 0,
        "opcode": IOKIT_OPCODE,
        "regs": {"X00": 0},
    }


def panic_missing_model():
    return {"category": "missing-model", "format_ok": True, "entry_ok": True}


def status_default(**overrides):
    status = {
        "entered_kernel": True,
        "finished": True,
        "trace_complete": True,
        "terminal_record": True,
        "observed_points": [MODULE_RETURN],
        "run_id": "run-1",
    }
    status.update(overrides)
    return status


def row_spec(module_return, expected_stop, location, row_id="row"):
    return {
        "row_id": row_id,
        "bundle_role": "B0",
        "stage": "model",
        "observer": "trace",
        "limits": {"total_ms": 180000, "after_entry_ms": 75000},
        "module_return": module_return,
        "required": True,
        "expected_stop": expected_stop,
        "location": location,
    }


def evaluate(frames, fault, panic, status, row, rules=RULES, abi=ABI, sites=SITES):
    classified = be.classify_run(
        frames, fault, panic, sites, status, rules=rules, abi=abi
    )
    result = dict(classified)
    result.update(be.evaluate_row(classified, row))
    return result


def raw_return(error, component=0, unique=0):
    return (unique << 16) | ((error & 0xFF) << 8) | (component & 0xFF)


class FunctionRange(unittest.TestCase):
    """AC-R3-06: unique symbol range, smallest bound, rejections."""

    def test_next_symbol_bound(self):
        found = be.function_range(IMAGE, "_load_static_trust_cache")
        self.assertEqual(
            found,
            {
                "symbol": "_load_static_trust_cache",
                "start_rel": OUTER_START,
                "end_rel": SEARCH_START,
                "bound_source": "next-symbol",
            },
        )
        found = be.function_range(IMAGE, "_searchChainForUUID")
        self.assertEqual(found["end_rel"], IOKIT_START)
        self.assertEqual(found["bound_source"], "next-symbol")

    def test_function_starts_and_section_end_bounds(self):
        found = be.function_range(IMAGE, "_PE_init_iokit")
        self.assertEqual(
            (found["end_rel"], found["bound_source"]), (0x1200, "function-starts")
        )
        found = be.function_range(IMAGE, "_tail_symbol")
        self.assertEqual(
            (found["end_rel"], found["bound_source"]), (TEXT_END, "section-end")
        )
        # end is excluded and the last byte is inside
        self.assertLess(found["start_rel"], found["end_rel"])

    def test_tie_order_prefers_symbol_then_start_then_section(self):
        sections = [("__TEXT_EXEC", "__text", TEXT_START, 0x100)]
        symbols = [("_a", TEXT_START, 1), ("_b", TEXT_START + 0x40, 1)]
        starts = [TEXT_START + 0x40, TEXT_START + 0x80 + 0x80]
        image = build_macho(sections, symbols, starts, ())
        found = be.function_range(image, "_a")
        self.assertEqual(found["end_rel"], TEXT_START + 0x40)
        self.assertEqual(found["bound_source"], "next-symbol")
        symbols = [("_a", TEXT_START, 1)]
        image = build_macho(sections, symbols, starts, ())
        found = be.function_range(image, "_a")
        self.assertEqual(found["end_rel"], TEXT_START + 0x40)
        self.assertEqual(found["bound_source"], "function-starts")
        image = build_macho(sections, symbols, None, ())
        found = be.function_range(image, "_a")
        self.assertEqual(found["bound_source"], "section-end")

    def test_rejections(self):
        with self.assertRaisesRegex(ValueError, "symbol-missing"):
            be.function_range(IMAGE, "_missing")
        sections = [("__TEXT_EXEC", "__text", TEXT_START, 0x100)]
        duplicate = [("_a", TEXT_START, 1), ("_a", TEXT_START + 0x20, 1)]
        image = build_macho(sections, duplicate, None, ())
        with self.assertRaisesRegex(ValueError, "symbol-ambiguous"):
            be.function_range(image, "_a")
        shared = [("_a", TEXT_START, 1), ("_b", TEXT_START, 1)]
        image = build_macho(sections, shared, None, ())
        with self.assertRaisesRegex(ValueError, "symbol-ambiguous"):
            be.function_range(image, "_a")
        with self.assertRaisesRegex(ValueError, "range-invalid"):
            be.function_range(b"not-a-macho", "_a")
        with self.assertRaisesRegex(ValueError, "range-invalid"):
            be.function_range(IMAGE, "")
        undefined = build_macho(sections, (), None, (), undefined=["_u"])
        with self.assertRaisesRegex(ValueError, "symbol-missing"):
            be.function_range(undefined, "_u")
        # nearest symbol is never used as a fallback
        with self.assertRaisesRegex(ValueError, "symbol-missing"):
            be.function_range(IMAGE, "_searchChain")


class FaultAttribution(unittest.TestCase):
    """AC-R3-07: two fault classes and five BR-4 checks."""

    def test_known_sites(self):
        good = be.attribute_fault(
            fault_search(),
            RULES,
            ["amfi.return", "_load_static_trust_cache"],
        )
        self.assertTrue(good["known_site"])
        self.assertEqual(good["category"], "static-cache-search-fault")
        self.assertEqual(good["function"], "_searchChainForUUID")
        self.assertEqual(good["offset_rel"], SEARCH_SITE)
        self.assertEqual(good["function_offset"], SEARCH_SITE - SEARCH_START)
        self.assertEqual(
            (good["access"], good["fault_class"]), ("read", "data-abort-sync")
        )
        self.assertTrue(all(good["checks"].values()))
        good = be.attribute_fault(fault_iokit(), RULES, [])
        self.assertTrue(good["known_site"])
        self.assertEqual(good["category"], "null-iokit-node")
        self.assertEqual(good["function"], "_PE_init_iokit")

    def test_each_check_breaks_attribution(self):
        events = ["amfi.return", "_load_static_trust_cache"]
        variants = {
            "esr-class": {"esr": 0x92000005},
            "esr-direction": {"esr": 0x96000045},
            "instruction": {"opcode": SEARCH_OPCODE ^ 1},
            "far": {"far": 0x4100},
        }
        for name, change in variants.items():
            fault = {**fault_search(), **change}
            result = be.attribute_fault(fault, RULES, events)
            self.assertFalse(result["known_site"], name)
            self.assertEqual(result["category"], "other-fault", name)
            failed = [key for key, ok in result["checks"].items() if not ok]
            self.assertTrue(failed, name)
            self.assertEqual(result["reason"], "fault-unverified", name)
        short = be.attribute_fault(fault_search(), RULES, [])
        self.assertFalse(short["known_site"])
        self.assertFalse(short["checks"]["order"])
        outside = be.attribute_fault(
            fault_search(elr=BASE + 0x2000 - 0x1000), RULES, events
        )
        self.assertFalse(outside["checks"]["range"])
        self.assertFalse(outside["known_site"])
        self.assertIsNone(outside["function"])

    def test_other_position_in_same_function(self):
        other = fault_search(elr=BASE + SEARCH_SITE + 4, far=0x4009)
        result = be.attribute_fault(
            other, RULES, ["amfi.return", "_load_static_trust_cache"]
        )
        self.assertEqual(result["function"], "_searchChainForUUID")
        self.assertEqual(result["offset_rel"], SEARCH_SITE + 4)
        self.assertEqual(result["function_offset"], SEARCH_SITE + 4 - SEARCH_START)
        self.assertFalse(result["known_site"])
        self.assertEqual(result["category"], "other-fault")
        self.assertIsNone(result["reason"])

    def test_resolve_rules_rejects_missing_and_duplicate_symbols(self):
        probe = default_probe()
        with self.assertRaisesRegex(ValueError, "symbol-missing"):
            be.resolve_fault_rules(
                IMAGE,
                {},
                {
                    **probe,
                    "fault_sites": [
                        {**probe["fault_sites"][0], "site_rel": 0x9000},
                        probe["fault_sites"][1],
                    ],
                },
            )
        sections = [("__TEXT_EXEC", "__text", TEXT_START, TEXT_SIZE)]
        duplicate = [
            ("_load_static_trust_cache", OUTER_START, 1),
            ("_searchChainForUUID", SEARCH_START, 1),
            ("_searchChainForUUID", SEARCH_START + 0x40, 1),
            ("_PE_init_iokit", IOKIT_START, 1),
        ]
        words = [(SEARCH_SITE, SEARCH_OPCODE), (IOKIT_SITE, IOKIT_OPCODE)]
        image = build_macho(sections, duplicate, None, words)
        with self.assertRaisesRegex(ValueError, "symbol-ambiguous"):
            be.resolve_fault_rules(image, {}, probe)
        with self.assertRaisesRegex(ValueError, "abi-invalid"):
            be.resolve_fault_rules(IMAGE, {}, {"fault_sites": []})
        with self.assertRaisesRegex(ValueError, "binding-invalid"):
            be.resolve_fault_rules(
                IMAGE, {"_PE_init_iokit": BASE + IOKIT_START + 4}, probe
            )

    def test_fault_rules_keep_probe_abi(self):
        self.assertEqual(RULES["image_sha256"], IMAGE_SHA)
        self.assertEqual(
            set(RULES["by_name"]), {"null-iokit-node", "static-cache-search-fault"}
        )
        self.assertEqual(RULES["abi"]["error_table"]["00"], "Success")
        self.assertNotIn("ff", RULES["abi"]["error_table"])
        self.assertEqual(
            RULES["by_name"]["static-cache-search-fault"]["offset_rel"], 0x20
        )


class StaticLoadSites(unittest.TestCase):
    """AC-R3-14 / AC-R4-81: complete candidate set, proof and outer returns."""

    def test_sites(self):
        self.assertEqual(SITES["outer_entry"], OUTER_START)
        self.assertEqual(SITES["module_entry"], MODULE_ENTRY)
        self.assertEqual(SITES["field_offset"], FIELD_OFFSET)
        self.assertEqual(SITES["outer_returns"], [OUTER_RETURN])
        self.assertEqual(
            SITES["callsites"],
            [
                {
                    "callsite_id": "cs-1",
                    "call_rel": 0x1010,
                    "return_rel": MODULE_RETURN,
                    "function_offset": 0x10,
                    "return_shared": False,
                }
            ],
        )
        digest = SITES["callsites_sha256"]
        self.assertIsInstance(digest, str)
        self.assertEqual(len(digest), 64)
        self.assertEqual(
            digest,
            be.canonical_digest(
                {
                    "outer_entry": OUTER_START,
                    "outer_end": OUTER_END,
                    "module_entry": MODULE_ENTRY,
                    "field_offset": FIELD_OFFSET,
                    "callsites": SITES["callsites"],
                }
            ),
        )

    def test_rejections(self):
        sections = [("__TEXT_EXEC", "__text", TEXT_START, TEXT_SIZE)]
        symbols = [("_load_static_trust_cache", OUTER_START, 1)]
        no_call = build_macho(sections, symbols, None, ())
        with self.assertRaisesRegex(ValueError, "callsite-count"):
            be.static_load_sites(no_call, COLLECTION, default_ranges())
        unproven = build_macho(
            sections,
            symbols,
            None,
            (
                (0x1000, ADRP_INTERFACE),
                (0x1004, ADD_INTERFACE),
                (0x100C, LDR_FIELD),
                (0x1010, BLR_WORD),
                (0x1020, 0xD63F0000 | (1 << 5)),
            ),
        )
        with self.assertRaisesRegex(ValueError, "callsite-unresolved"):
            be.static_load_sites(unproven, COLLECTION, default_ranges())
        wrong_offset = build_macho(
            sections,
            symbols,
            None,
            (
                (0x1000, ADRP_INTERFACE),
                (0x1004, ADD_INTERFACE),
                (0x100C, 0xF9400C00),
                (0x1010, BLR_WORD),
            ),
        )
        with self.assertRaisesRegex(ValueError, "callsite-unresolved"):
            be.static_load_sites(wrong_offset, COLLECTION, default_ranges())
        for bad in (
            [{"symbol": "_AMFI", "site_rel": 0x2002, "target_rel": MODULE_ENTRY}],
            [{"symbol": "_AMFI", "site_rel": 0x2000, "target_rel": 0x9000}],
            [],
            [{"symbol": "_OTHER", "site_rel": 0x2000, "target_rel": MODULE_ENTRY}],
        ):
            with self.assertRaisesRegex(ValueError, "relocation-invalid"):
                be.static_load_sites(IMAGE, COLLECTION, default_ranges(relocations=bad))
        with self.assertRaisesRegex(ValueError, "relocation-invalid"):
            be.static_load_sites(IMAGE, b"", default_ranges())
        ranges = default_ranges()
        ranges.pop("interface_rel")
        with self.assertRaisesRegex(ValueError, "relocation-invalid"):
            be.static_load_sites(IMAGE, COLLECTION, ranges)
        with self.assertRaisesRegex(ValueError, "range-invalid"):
            be.static_load_sites(
                IMAGE,
                COLLECTION,
                default_ranges(outer={"symbol": "x", "start_rel": 1, "end_rel": 8}),
            )
        with self.assertRaisesRegex(ValueError, "range-invalid"):
            be.static_load_sites(
                IMAGE,
                COLLECTION,
                default_ranges(
                    outer={
                        "symbol": "x",
                        "start_rel": OUTER_START,
                        "end_rel": OUTER_END + 0x10000,
                    }
                ),
            )

    def test_multiple_candidates_and_shared_return(self):
        sections = [("__TEXT_EXEC", "__text", TEXT_START, TEXT_SIZE)]
        symbols = [("_load_static_trust_cache", OUTER_START, 1)]
        branch_back = 0x14000000 | (((MODULE_RETURN - 0x103C) // 4) & 0x03FFFFFF)
        image = build_macho(
            sections,
            symbols,
            None,
            (
                (0x1000, ADRP_INTERFACE),
                (0x1004, ADD_INTERFACE),
                (0x100C, LDR_FIELD),
                (0x1010, BLR_WORD),
                (0x1020, ADRP_INTERFACE),
                (0x1024, ADD_INTERFACE),
                (0x102C, LDR_FIELD),
                (0x1030, BLR_WORD),
                (0x103C, branch_back),
            ),
        )
        sites = be.static_load_sites(image, COLLECTION, default_ranges())
        self.assertEqual(len(sites["callsites"]), 2)
        self.assertEqual(
            [item["callsite_id"] for item in sites["callsites"]], ["cs-1", "cs-2"]
        )
        self.assertEqual(
            [item["return_rel"] for item in sites["callsites"]], [0x1014, 0x1034]
        )
        self.assertEqual(
            [item["function_offset"] for item in sites["callsites"]], [0x10, 0x30]
        )
        self.assertEqual(
            [item["return_shared"] for item in sites["callsites"]], [True, False]
        )
        self.assertNotEqual(sites["callsites_sha256"], SITES["callsites_sha256"])

    def test_named_import_aliases_are_rejected(self):
        ranges = default_ranges(
            imports={"_AMFI": {"offset_rel": MODULE_ENTRY, "aliases": ["_AMFI2"]}}
        )
        with self.assertRaisesRegex(ValueError, "symbol-ambiguous"):
            be.static_load_sites(IMAGE, COLLECTION, ranges)
        ranges = default_ranges(imports={"_AMFI": {"offset_rel": MODULE_ENTRY + 4}})
        with self.assertRaisesRegex(ValueError, "relocation-invalid"):
            be.static_load_sites(IMAGE, COLLECTION, ranges)


class PairingAndClosure(unittest.TestCase):
    """AC-R3-15 to AC-R3-19: pairing, return decoding, containers, closures."""

    def classify(
        self, frames, fault=None, panic=None, status=None, rules=RULES, abi=ABI
    ):
        return be.classify_run(
            frames,
            fault,
            panic,
            SITES,
            status or status_default(),
            rules=rules,
            abi=abi,
        )

    def test_pairing_and_w0_handling(self):
        result = self.classify(successful_frames(raw_return(0)), fault=fault_search())
        call = result["calls"][0]
        self.assertEqual(call["closure"], "returned")
        self.assertTrue(call["returned"])
        self.assertTrue(call["caller_ok"])
        self.assertEqual(call["outcome"], "returned")
        self.assertEqual(call["raw_return"], raw_return(0))
        self.assertEqual(call["decoded"]["error"], 0)
        self.assertEqual(result["load_state"], "outer-returned")
        self.assertEqual(result["outer_status"], "returned")
        self.assertEqual(result["evidence_status"], "complete")
        self.assertIsNone(result["unknown_reason"])
        # only W0 removed keeps the pairing
        frames = successful_frames()
        frames[2] = return_frame(None)
        result = self.classify(frames, fault=fault_search())
        call = result["calls"][0]
        self.assertEqual((call["closure"], call["returned"]), ("returned", True))
        self.assertTrue(call["caller_ok"])
        self.assertIsNone(call["raw_return"])
        self.assertIsNone(call["decoded"])
        self.assertEqual(call["outcome"], "unknown")
        self.assertEqual(call["unknown_reason"], "return-value-missing")
        self.assertEqual(result["evidence_status"], "incomplete")
        # X23: high bits of X0 do not invalidate W0 (low 32 bits are used)
        frames = successful_frames()
        frames[2] = return_frame(1 << 40)
        call = self.classify(frames, fault=fault_search())["calls"][0]
        self.assertEqual(call["raw_return"], 0)
        self.assertEqual(call["outcome"], "returned")
        self.assertTrue(call["returned"])
        frames = successful_frames()
        frames[2] = return_frame((1 << 33) | raw_return(0x24))
        call = self.classify(frames, fault=fault_search())["calls"][0]
        self.assertEqual(call["raw_return"], raw_return(0x24))
        self.assertEqual(call["outcome"], "rejected")

    def test_extension_start_return_is_not_load_module_success(self):
        frames = [
            {
                "name": "_load_static_trust_cache",
                "regs": {"X30": BASE + OUTER_RETURN, "SP": ENTRY_SP},
                "offset_rel": OUTER_START,
            },
            {
                "name": "amfi.start-return",
                "regs": {"X00": 0, "X30": BASE + MODULE_RETURN},
            },
            {
                "name": "outer.return",
                "regs": {"X30": BASE + OUTER_RETURN, "SP": ENTRY_SP},
                "offset_rel": OUTER_RETURN,
            },
        ]
        result = self.classify(frames, panic=panic_missing_model())
        self.assertEqual(result["calls"], [])
        self.assertEqual(result["load_state"], "outer-returned")
        self.assertEqual(result["stop"]["outcome"], "rejected")
        self.assertEqual(result["stop"]["category"], "missing-model")

    def test_conflicts(self):
        # wrong caller
        frames = successful_frames()
        frames[1] = entry_frame(x30=BASE + 0x9990)
        result = self.classify(frames)
        self.assertEqual(result["calls"][0]["closure"], "conflict")
        self.assertFalse(result["calls"][0]["caller_ok"])
        self.assertEqual(result["calls"][0]["callsite_status"], "unlisted")
        self.assertEqual(result["evidence_status"], "conflict")
        self.assertIn("callsite-unlisted", result["conflict_reasons"])
        # reversed order
        frames = [
            {"name": "_load_static_trust_cache", "regs": {"X30": BASE + OUTER_RETURN}},
            return_frame(raw_return(0)),
            entry_frame(),
        ]
        result = self.classify(frames)
        self.assertEqual(result["evidence_status"], "conflict")
        # cross phase
        frames = successful_frames()
        frames[2] = {**frames[2], "phase": "before-entry"}
        result = self.classify(frames)
        self.assertEqual(result["evidence_status"], "conflict")
        # cross run
        frames = successful_frames()
        frames[1] = {**frames[1], "run_id": "other-run"}
        result = self.classify(frames)
        self.assertEqual(result["evidence_status"], "conflict")
        # outer return caller not in candidates
        frames = successful_frames()
        frames[3] = {
            "name": "outer.return",
            "regs": {"X30": BASE + OUTER_RETURN, "SP": ENTRY_SP},
            "offset_rel": 0x1F00,
        }
        result = self.classify(frames)
        self.assertEqual(result["outer_status"], "conflict")
        self.assertEqual(result["evidence_status"], "conflict")
        self.assertEqual(result["load_state"], "module-returned")

    def test_error_table_iteration(self):
        for key, name in be.ERROR_TABLE.items():
            error = int(key, 16)
            decoded = be.decode_return(raw_return(error, 0xAB, 0x1234), ABI)
            self.assertEqual(decoded["error"], error)
            self.assertEqual(decoded["name"], name)
            self.assertEqual(
                (decoded["component"], decoded["uniqueError"]), (0xAB, 0x1234)
            )
            result = self.classify(successful_frames(raw_return(error, 0xAB, 0x1234)))
            call = result["calls"][0]
            if error == 0:
                self.assertEqual(call["outcome"], "returned")
                self.assertIsNone(call["reject_kind"])
                self.assertFalse(result.get("trust_verified", False))
            elif key == "ff":
                self.assertEqual(call["outcome"], "unknown")
                self.assertEqual(call["unknown_reason"], "unknown-code")
            else:
                self.assertEqual(call["outcome"], "rejected")
                self.assertEqual(call["reject_kind"], "tc-return")
        for raw in (raw_return(0x02), raw_return(0x30), raw_return(0xFF)):
            call = self.classify(successful_frames(raw))["calls"][0]
            self.assertEqual(call["outcome"], "unknown")
            self.assertEqual(call["raw_return"], raw)
            self.assertIsNone(call["decoded"]["name"])
            self.assertEqual(call["unknown_reason"], "unknown-code")
        decoded = be.decode_return(0xFF00, ABI)
        self.assertEqual(decoded["error"], 0xFF)
        self.assertIsNone(decoded["name"])
        self.assertFalse(be.error_registered(decoded, ABI))

    def test_unknown_code_does_not_claim_missing_value(self):
        result = self.classify(successful_frames(raw_return(0x7E)))
        call = result["calls"][0]
        self.assertEqual(call["raw_return"], raw_return(0x7E))
        self.assertEqual(call["unknown_reason"], "unknown-code")
        self.assertNotEqual(call["unknown_reason"], "return-value-missing")

    def test_cache_container(self):
        def u32(*values):
            return b"".join(struct.pack("<I", value) for value in values)

        def module(version, count, pad=0):
            return u32(version, count) + bytes(
                16 + count * be.CACHE_ENTRY_SIZES.get(version, 0) + pad
            )

        empty = u32(0)
        parsed = be.parse_cache_container(empty)
        self.assertEqual(parsed["status"], "parsed")
        self.assertEqual(parsed["module_count"], 0)
        self.assertEqual(parsed["versions"], [])
        self.assertEqual(parsed["entry_counts"], [])
        single = module(0, 2)
        data = u32(1, 4 + 4) + single
        parsed = be.parse_cache_container(data)
        self.assertEqual(
            (parsed["module_count"], parsed["versions"], parsed["entry_counts"]),
            (1, [0], [2]),
        )
        m1 = module(1, 1)
        m2 = module(2, 3)
        offsets = [12, 12 + len(m1)]
        data = u32(2, *offsets) + m1 + m2
        parsed = be.parse_cache_container(data)
        self.assertEqual(parsed["versions"], [1, 2])
        self.assertEqual(parsed["entry_counts"], [1, 3])
        self.assertEqual(parsed["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(parsed["length"], len(data))
        self.assertEqual(parsed["content_origin"], "unknown")
        bad = {
            "table-truncated": b"\x01\x00",
            "offset-invalid": u32(2, 8, 8) + m1,
            "module-truncated": u32(1, 8) + u32(2, 5) + bytes(8),
            "version-unknown": u32(1, 8) + u32(7, 0) + bytes(16),
        }
        for reason, blob in bad.items():
            parsed = be.parse_cache_container(blob)
            self.assertEqual(parsed["status"], "unknown", reason)
            self.assertEqual(parsed["reason"], reason, reason)
            self.assertIsNone(parsed["module_count"], reason)
            self.assertEqual(parsed["versions"], [], reason)
            self.assertNotEqual(parsed["module_count"], 0, reason)
        truncated_table = u32(3, 16)
        self.assertEqual(
            be.parse_cache_container(truncated_table)["reason"], "table-truncated"
        )
        overlap = u32(2, 8, 4) + m1 + m1
        self.assertEqual(be.parse_cache_container(overlap)["reason"], "offset-invalid")

    def test_not_returned_proof_conditions(self):
        frames = [
            {"name": "amfi.return", "regs": {}},
            {"name": "_load_static_trust_cache", "regs": {"X30": BASE + OUTER_RETURN}},
            entry_frame(),
        ]
        base_status = status_default()
        result = self.classify(frames, fault=fault_search(), status=base_status)
        call = result["calls"][0]
        self.assertEqual(call["closure"], "not-returned-proven")
        self.assertEqual(call["outcome"], "exception")
        self.assertEqual(result["load_state"], "module-called")
        # break each condition in turn
        broken = {
            "caller": (
                [frames[0], frames[1], entry_frame(x30=BASE + 0x30)],
                base_status,
                "conflict",
            ),
            "observed": (
                frames,
                {**base_status, "observed_points": []},
                "evidence-missing",
            ),
            "after-return": (
                [*frames, {"name": "caller.resume", "regs": {}}],
                base_status,
                "evidence-missing",
            ),
            "stop": (
                [frames[0], frames[2]],
                {**base_status, "timed_out": False},
                "not-returned-proven",
            ),
            "trace-complete": (
                frames,
                {**base_status, "trace_complete": False},
                "evidence-missing",
            ),
            "terminal": (
                frames,
                {**base_status, "terminal_record": False},
                "evidence-missing",
            ),
        }
        for name, (variant, status, expected) in broken.items():
            result = self.classify(variant, fault=fault_search(), status=status)
            if name == "stop":
                result = self.classify(
                    variant, panic=panic_missing_model(), status=status
                )
            self.assertEqual(result["calls"][0]["closure"], expected, name)
        # plain panic is not a whitelisted after-return event
        result = self.classify(
            [*frames, {"name": "_panic", "regs": {}}], panic=panic_missing_model()
        )
        self.assertEqual(result["calls"][0]["closure"], "not-returned-proven")
        self.assertEqual(result["calls"][0]["unknown_reason"], "stopped-in-call")
        # missing pairing never changes an inner paired result
        frames = successful_frames(raw_return(0x20))
        result = self.classify(frames)
        self.assertEqual(result["calls"][0]["outcome"], "rejected")

    def test_terminals_and_phases(self):
        status = status_default(entered_kernel=False, timed_out=True)
        result = self.classify([], status=status)
        self.assertEqual(result["phase"], "before-entry")
        self.assertEqual(result["stop"]["outcome"], "timeout")
        self.assertEqual(result["stop"]["reason"], "before-entry-timeout")
        self.assertIn("before-entry-timeout", result["incomplete_reasons"])
        self.assertEqual(be.run_coverage({"matrix": True, **result}), [])
        status = status_default(entered_kernel=True, timed_out=True)
        result = self.classify([], status=status)
        self.assertEqual(result["phase"], "after-entry")
        self.assertEqual(result["stop"]["outcome"], "timeout")
        self.assertEqual(result["location_status"], "not-applicable")
        status = status_default(finished=False, interrupted=True)
        result = self.classify([], status=status)
        self.assertEqual(result["stop"]["outcome"], "unknown")
        self.assertEqual(result["stop"]["reason"], "interrupted")
        status = status_default(early_exit=True)
        result = self.classify([], status=status)
        self.assertEqual(result["stop"]["outcome"], "unknown")
        self.assertEqual(result["stop"]["reason"], "early-exit")
        status = status_default(handled_faults=[{"esr": 0x96000005}])
        result = self.classify(
            [], fault=fault_iokit(), panic=panic_missing_model(), status=status
        )
        self.assertEqual(result["stop"]["outcome"], "exception")
        self.assertEqual(result["stop"]["category"], "null-iokit-node")

    def test_guard_panics_and_nearby_text(self):
        for name in be.GUARD_PANICS:
            result = self.classify(
                [], panic={"category": name, "format_ok": True, "entry_ok": True}
            )
            self.assertEqual(result["stop"]["outcome"], "rejected", name)
            self.assertEqual(result["stop"]["category"], name, name)
            self.assertEqual(result["evidence_status"], "complete", name)
            self.assertEqual(result["stop"]["function"], "_panic")
        for panic in (
            {"category": "missing-model-v2", "format_ok": True, "entry_ok": True},
            {"category": "missing-model", "format_ok": False, "entry_ok": True},
            {"category": "missing-model", "format_ok": True, "entry_ok": False},
        ):
            result = self.classify([], panic=panic)
            self.assertEqual(result["stop"]["outcome"], "unknown")
            self.assertEqual(result["stop"]["reason"], "panic-unregistered")
            self.assertEqual(result["stop"]["category"], "unknown")
            self.assertEqual(result["unknown_reason"], "panic-unregistered")

    def test_fault_without_rules_is_unresolved(self):
        result = self.classify([], fault=fault_search(), rules=None)
        self.assertEqual(result["stop"]["outcome"], "exception")
        self.assertIsNone(result["stop"]["function"])
        self.assertEqual(result["location_status"], "unresolved")
        self.assertEqual(result["unknown_reason"], "fault-unverified")
        self.assertEqual(result["evidence_status"], "complete")
        incomplete_fault = self.classify(
            [], fault={"elr": BASE + SEARCH_SITE}, rules=None
        )
        self.assertEqual(incomplete_fault["stop"]["outcome"], "exception")


class CompletionRules(unittest.TestCase):
    """AC-R3-20 to AC-R3-22: B-1 to B-14 order, coverage accounting."""

    def test_b1_conflict_first(self):
        frames = successful_frames()
        frames[1] = entry_frame(x30=BASE + 0x9990)
        result = evaluate(
            frames,
            fault=None,
            panic=panic_missing_model(),
            status=status_default(),
            row=row_spec("none", "missing-model", "n/a"),
        )
        self.assertEqual(result["first_hit"], "B-1")
        self.assertEqual(result["incomplete_reason"], "callsite-unlisted")
        self.assertTrue(result["stop_session"])
        self.assertFalse(result["row_complete"])

    def test_b2_truncation_before_missing_return(self):
        frames = [
            {"name": "amfi.return", "regs": {}},
            {"name": "_load_static_trust_cache", "regs": {}},
            entry_frame(),
        ]
        result = evaluate(
            frames,
            fault=fault_search(),
            panic=None,
            status=status_default(trace_complete=False),
            row=row_spec("must-not-return", "exception", "required"),
        )
        self.assertEqual(result["first_hit"], "B-2")
        self.assertEqual(result["incomplete_reason"], "trace-truncated")
        result = evaluate(
            [],
            fault=None,
            panic=None,
            status=status_default(finished=False, interrupted=True),
            row=row_spec("none", "exception", "n/a"),
        )
        self.assertEqual(
            (result["first_hit"], result["incomplete_reason"]), ("B-2", "interrupted")
        )

    def test_b3_before_entry_timeout_and_early_exit(self):
        for status, reason in (
            (
                status_default(entered_kernel=False, timed_out=True),
                "before-entry-timeout",
            ),
            (status_default(early_exit=True), "early-exit"),
        ):
            result = evaluate(
                [],
                fault=None,
                panic=None,
                status=status,
                row=row_spec("none", "timeout", "n/a"),
            )
            self.assertEqual(result["first_hit"], "B-3")
            self.assertEqual(result["incomplete_reason"], reason)
            self.assertFalse(result["row_complete"])

    def test_b4_evidence_missing_before_value_checks(self):
        frames = [
            {"name": "amfi.return", "regs": {}},
            {"name": "_load_static_trust_cache", "regs": {}},
            entry_frame(),
            {"name": "caller.resume", "regs": {}},
        ]
        result = evaluate(
            frames,
            fault=fault_search(),
            panic=None,
            status=status_default(),
            row=row_spec("must-return", "exception", "optional"),
        )
        self.assertEqual(result["first_hit"], "B-4")
        self.assertEqual(result["incomplete_reason"], "return-evidence-missing")
        self.assertEqual(result["action"], "aux-confirm-return")
        self.assertEqual(result["evidence_status"], "incomplete")

    def test_b5_branches_and_counts(self):
        # 1) success W0 on rsv-model: module-returned, complete, exception
        frames = successful_frames(raw_return(0))
        frames = [frames[0], frames[1], frames[2]]
        result = evaluate(
            frames,
            fault=fault_search(),
            panic=None,
            status=status_default(),
            row=row_spec("must-return", "loadModule 返回后 exception", "optional"),
        )
        self.assertEqual(result["load_state"], "module-returned")
        self.assertTrue(result["row_complete"])
        self.assertEqual(result["first_hit"], "B-9")
        self.assertEqual(
            be.run_coverage({"matrix": True, **result}), ["returned", "exception"]
        )
        # 2) missing W0: still module-returned, B-5a with empty value
        for raw in (None,):
            frames = [successful_frames()[0], entry_frame(), return_frame(raw)]
            result = evaluate(
                frames,
                fault=fault_search(),
                panic=None,
                status=status_default(),
                row=row_spec("must-return", "loadModule 返回后 exception", "optional"),
            )
            call = result["calls"][0]
            self.assertEqual(result["load_state"], "module-returned", raw)
            self.assertTrue(call["returned"])
            self.assertIsNone(call["raw_return"])
            self.assertIsNone(call["decoded"])
            self.assertEqual(
                (result["first_hit"], result["incomplete_reason"]),
                ("B-5a", "return-value-missing"),
            )
            self.assertEqual(result["evidence_status"], "incomplete")
            self.assertEqual(result["action"], "stop-and-report")
            self.assertFalse(result["row_complete"])
            self.assertEqual(be.run_coverage({"matrix": True, **result}), [])
        # 3) X6 with missing value hits B-5a, not expectation-mismatch
        frames = [successful_frames()[0], entry_frame(), return_frame(None)]
        result = evaluate(
            frames,
            fault=None,
            panic=panic_missing_model(),
            status=status_default(),
            row=row_spec("must-not-return", "exception", "required"),
        )
        self.assertEqual(result["first_hit"], "B-5a")
        # trace truncation on top hits B-2; caller conflict on top hits B-1
        frames = [successful_frames()[0], entry_frame(), return_frame(None)]
        truncated = evaluate(
            frames,
            fault=None,
            panic=panic_missing_model(),
            status=status_default(trace_complete=False),
            row=row_spec("must-not-return", "exception", "required"),
        )
        self.assertEqual(truncated["first_hit"], "B-2")
        conflicted = evaluate(
            [successful_frames()[0], entry_frame(x30=BASE + 0x30), return_frame(None)],
            fault=None,
            panic=panic_missing_model(),
            status=status_default(),
            row=row_spec("must-not-return", "exception", "required"),
        )
        self.assertEqual(conflicted["first_hit"], "B-1")
        # unregistered code hits B-5b
        frames = [successful_frames()[0], entry_frame(), return_frame(raw_return(0x7E))]
        result = evaluate(
            frames,
            fault=fault_search(),
            panic=None,
            status=status_default(),
            row=row_spec("must-return", "loadModule 返回后 exception", "optional"),
        )
        self.assertEqual(
            (result["first_hit"], result["incomplete_reason"]), ("B-5b", "unknown-code")
        )

    def test_b6_and_b7(self):
        # must-return proven not returned
        frames = [
            {"name": "amfi.return", "regs": {}},
            {"name": "_load_static_trust_cache", "regs": {}},
            entry_frame(),
        ]
        result = evaluate(
            frames,
            fault=fault_search(),
            panic=None,
            status=status_default(),
            row=row_spec("must-return", "loadModule 返回后 exception", "optional"),
        )
        self.assertEqual(
            (result["first_hit"], result["incomplete_reason"]),
            ("B-6", "expectation-mismatch"),
        )
        # must-not-return row that returned
        frames = [successful_frames()[0], entry_frame(), return_frame(raw_return(0))]
        result = evaluate(
            frames,
            fault=None,
            panic=panic_missing_model(),
            status=status_default(),
            row=row_spec("must-not-return", "missing-model", "required"),
        )
        self.assertEqual(
            (result["first_hit"], result["incomplete_reason"]),
            ("B-6", "expectation-mismatch"),
        )
        # must-not-return without any call
        result = evaluate(
            [],
            fault=None,
            panic=panic_missing_model(),
            status=status_default(),
            row=row_spec("must-not-return", "missing-model", "required"),
        )
        self.assertEqual(result["first_hit"], "B-6")
        # guessed stop mismatch on a plain row
        result = evaluate(
            [],
            fault=None,
            panic=panic_missing_model(),
            status=status_default(),
            row=row_spec("none", "missing-product", "n/a"),
        )
        self.assertEqual(
            (result["first_hit"], result["incomplete_reason"]),
            ("B-6", "expectation-mismatch"),
        )
        # B-7 required location unknown, B-12 optional location unknown
        unknown_fault = {
            "elr": BASE + 0x9000,
            "esr": 0x96000005,
            "far": 0x1009,
            "opcode": 0,
            "regs": {},
        }
        required = evaluate(
            [],
            fault=unknown_fault,
            panic=None,
            status=status_default(),
            row=row_spec("none", "exception", "required"),
        )
        self.assertEqual(
            (required["first_hit"], required["incomplete_reason"]),
            ("B-7", "location-unresolved"),
        )
        optional = evaluate(
            [],
            fault=unknown_fault,
            panic=None,
            status=status_default(),
            row=row_spec("none", "exception", "optional"),
        )
        self.assertTrue(optional["row_complete"])
        self.assertEqual(optional["stop"]["outcome"], "exception")
        self.assertEqual(optional["location_status"], "unresolved")
        self.assertEqual(optional["first_hit"], "B-14")
        self.assertEqual(be.run_coverage({"matrix": True, **optional}), ["exception"])

    def test_b8_to_b14_completion(self):
        # B-8 must-not-return with expected exception and resolved location
        frames = [
            {"name": "amfi.return", "regs": {}},
            {"name": "_load_static_trust_cache", "regs": {}},
            entry_frame(),
        ]
        result = evaluate(
            frames,
            fault=fault_search(),
            panic=None,
            status=status_default(),
            row=row_spec("must-not-return", "exception", "required"),
        )
        self.assertTrue(result["row_complete"])
        self.assertEqual(result["first_hit"], "B-8")
        self.assertEqual(result["load_state"], "module-called")
        self.assertEqual(be.run_coverage({"matrix": True, **result}), ["exception"])
        # B-10 must-return with registered failure code
        frames = [successful_frames()[0], entry_frame(), return_frame(raw_return(0x23))]
        result = evaluate(
            frames,
            fault=fault_search(),
            panic=None,
            status=status_default(),
            row=row_spec("must-return", "loadModule 返回后 exception", "optional"),
        )
        self.assertEqual(result["first_hit"], "B-10")
        self.assertEqual(result["calls"][0]["outcome"], "rejected")
        self.assertEqual(
            be.run_coverage({"matrix": True, **result}), ["rejected", "exception"]
        )
        self.assertEqual(be.coverage_sources(result), ["tc-return"])
        # B-11 outer unpaired only annotates
        frames = [successful_frames()[0], entry_frame(), return_frame(raw_return(0))]
        result = evaluate(
            frames,
            fault=fault_search(),
            panic=None,
            status=status_default(),
            row=row_spec("must-return", "loadModule 返回后 exception", "optional"),
        )
        self.assertTrue(result["row_complete"])
        self.assertEqual(result["outer_status"], "not-returned")
        self.assertEqual(result["load_state"], "module-returned")
        # B-13 after-entry timeout on a timeout row
        result = evaluate(
            [],
            fault=None,
            panic=None,
            status=status_default(entered_kernel=True, timed_out=True),
            row=row_spec("none", "timeout", "n/a"),
        )
        self.assertTrue(result["row_complete"])
        self.assertEqual(result["first_hit"], "B-13")
        self.assertEqual(be.run_coverage({"matrix": True, **result}), ["timeout"])
        # after-entry timeout on other rows is an expectation mismatch
        result = evaluate(
            [],
            fault=None,
            panic=None,
            status=status_default(entered_kernel=True, timed_out=True),
            row=row_spec("none", "exception", "n/a"),
        )
        self.assertEqual(
            (result["first_hit"], result["incomplete_reason"]),
            ("B-6", "expectation-mismatch"),
        )
        # B-14 guard row
        result = evaluate(
            [],
            fault=None,
            panic=panic_missing_model(),
            status=status_default(),
            row=row_spec("none", "missing-model", "n/a"),
        )
        self.assertTrue(result["row_complete"])
        self.assertEqual(result["first_hit"], "B-14")
        self.assertEqual(be.run_coverage({"matrix": True, **result}), ["rejected"])
        self.assertEqual(be.coverage_sources(result), ["guard-panic"])
        self.assertEqual(be.run_coverage({**result, "matrix": False}), [])

    def test_coverage_rules(self):
        # multiple calls: one success, one reject -> both classes from different calls
        frames = [
            {"name": "_load_static_trust_cache", "regs": {}},
            entry_frame(),
            return_frame(raw_return(0)),
            entry_frame(),
            return_frame(raw_return(0x21)),
        ]
        result = evaluate(
            frames,
            fault=fault_search(),
            panic=None,
            status=status_default(),
            row=row_spec("must-return", "loadModule 返回后 exception", "optional"),
        )
        self.assertEqual(len(result["calls"]), 2)
        self.assertEqual(
            [c["outcome"] for c in result["calls"]], ["returned", "rejected"]
        )
        self.assertEqual(
            be.run_coverage({"matrix": True, **result}),
            ["returned", "rejected", "exception"],
        )
        self.assertEqual(be.coverage_sources(result), ["tc-return"])
        # registered panic and tc-return share one rejected category
        frames = [successful_frames()[0], entry_frame(), return_frame(raw_return(0x21))]
        result = evaluate(
            frames,
            fault=None,
            panic=panic_missing_model(),
            status=status_default(),
            row=row_spec("none", "missing-model", "n/a"),
        )
        self.assertEqual(result["first_hit"], "B-14")
        self.assertEqual(be.run_coverage({"matrix": True, **result}), ["rejected"])
        self.assertEqual(be.coverage_sources(result), ["guard-panic", "tc-return"])
        # only guard-panic: rejected covered, tc-return not observed
        guard = {
            **result,
            "row_complete": True,
            "evidence_status": "complete",
            "conflict_reasons": [],
            "calls": [],
            "stop": {"outcome": "rejected", "category": "missing-model"},
            "phase": "after-entry",
            "matrix": True,
        }
        self.assertEqual(be.run_coverage(guard), ["rejected"])
        self.assertEqual(be.coverage_sources(guard), ["guard-panic"])
        # per call exclusivity: same call returned and rejected are exclusive
        frames = [successful_frames()[0], entry_frame(), return_frame(raw_return(0))]
        result = evaluate(
            frames,
            fault=fault_search(),
            panic=None,
            status=status_default(),
            row=row_spec("must-return", "loadModule 返回后 exception", "optional"),
        )
        call = result["calls"][0]
        self.assertFalse(
            call["outcome"] == "returned" and call["outcome"] == "rejected"
        )
        # uncompleted rows never contribute
        self.assertEqual(be.run_coverage({**result, "row_complete": False}), [])
        self.assertEqual(
            be.run_coverage(
                {"matrix": True, **result, "evidence_status": "incomplete"}
            ),
            [],
        )
        self.assertEqual(
            be.coverage_missing(["exception"]), ["returned", "rejected", "timeout"]
        )


class CrossCases(unittest.TestCase):
    """AC-R3-32 to AC-R3-41: X1 to X10 single-run cases."""

    def b0_row(self):
        return row_spec("must-not-return", "exception", "required", row_id="b0-model")

    def rsv_row(self):
        return row_spec(
            "must-return", "loadModule 返回后 exception", "optional", row_id="rsv-model"
        )

    def test_x1(self):
        frames = [
            {"name": "amfi.return", "regs": {}},
            {"name": "_load_static_trust_cache", "regs": {}},
            entry_frame(),
        ]
        result = evaluate(frames, fault_search(), None, status_default(), self.b0_row())
        self.assertTrue(result["row_complete"])
        self.assertEqual(be.run_coverage({"matrix": True, **result}), ["exception"])
        self.assertEqual(result["calls"][0]["closure"], "not-returned-proven")
        self.assertEqual(result["action"], "continue")

    def test_x2(self):
        frames = [
            {"name": "amfi.return", "regs": {}},
            {"name": "_load_static_trust_cache", "regs": {}},
            entry_frame(),
        ]
        result = evaluate(
            frames,
            fault_search(),
            None,
            status_default(trace_complete=False),
            self.b0_row(),
        )
        self.assertFalse(result["row_complete"])
        self.assertEqual(
            (result["first_hit"], result["incomplete_reason"]),
            ("B-2", "trace-truncated"),
        )
        self.assertEqual(be.run_coverage({"matrix": True, **result}), [])

    def test_x3_and_x4(self):
        for row in (self.b0_row(), self.rsv_row()):
            frames = [
                {"name": "_load_static_trust_cache", "regs": {}},
                {"name": "amfi.return", "regs": {}},
                entry_frame(),
                {"name": "caller.resume", "regs": {}},
            ]
            result = evaluate(frames, fault_search(), None, status_default(), row)
            self.assertFalse(result["row_complete"], row["row_id"])
            self.assertEqual(
                (result["first_hit"], result["incomplete_reason"]),
                ("B-4", "return-evidence-missing"),
            )
            self.assertEqual(result["action"], "aux-confirm-return")
            self.assertEqual(be.run_coverage({"matrix": True, **result}), [])

    def test_x5(self):
        frames = [
            {"name": "amfi.return", "regs": {}},
            {"name": "_load_static_trust_cache", "regs": {}},
            entry_frame(),
        ]
        result = evaluate(
            frames, fault_search(), None, status_default(), self.rsv_row()
        )
        self.assertEqual(
            (result["first_hit"], result["incomplete_reason"]),
            ("B-6", "expectation-mismatch"),
        )
        self.assertEqual(result["calls"][0]["closure"], "not-returned-proven")
        self.assertEqual(be.run_coverage({"matrix": True, **result}), [])

    def test_x6(self):
        frames = [successful_frames()[0], entry_frame(), return_frame(raw_return(0))]
        result = evaluate(
            frames, None, panic_missing_model(), status_default(), self.b0_row()
        )
        self.assertEqual(
            (result["first_hit"], result["incomplete_reason"]),
            ("B-6", "expectation-mismatch"),
        )
        self.assertEqual(result["calls"][0]["outcome"], "returned")
        self.assertFalse(result["row_complete"])

    def test_x7(self):
        frames = [successful_frames()[0], entry_frame(), return_frame(raw_return(0))]
        result = evaluate(
            frames, fault_search(), None, status_default(), self.rsv_row()
        )
        self.assertTrue(result["row_complete"])
        self.assertEqual(result["load_state"], "module-returned")
        self.assertIn(result["outer_status"], ("unresolved", "not-returned"))
        self.assertEqual(
            be.run_coverage({"matrix": True, **result}), ["returned", "exception"]
        )
        self.assertEqual(
            be.coverage_missing(be.run_coverage({"matrix": True, **result})),
            ["rejected", "timeout"],
        )

    def test_x8(self):
        frames = [successful_frames()[0], entry_frame(), return_frame(raw_return(0x24))]
        result = evaluate(
            frames, fault_search(), None, status_default(), self.rsv_row()
        )
        self.assertTrue(result["row_complete"])
        self.assertEqual(result["calls"][0]["outcome"], "rejected")
        self.assertEqual(result["calls"][0]["reject_kind"], "tc-return")
        coverage = be.run_coverage({"matrix": True, **result})
        self.assertEqual(coverage, ["rejected", "exception"])
        self.assertIn("returned", be.coverage_missing(coverage))
        self.assertIn(result["outer_status"], ("unresolved", "not-returned"))

    def test_x9(self):
        frames = [successful_frames()[0], entry_frame(), return_frame(raw_return(0x24))]
        result = evaluate(
            frames, None, panic_missing_model(), status_default(), self.rsv_row()
        )
        self.assertFalse(result["row_complete"])
        self.assertEqual(
            (result["first_hit"], result["incomplete_reason"]),
            ("B-6", "expectation-mismatch"),
        )
        self.assertEqual(result["calls"][0]["decoded"]["error"], 0x24)
        self.assertEqual(be.run_coverage({"matrix": True, **result}), [])

    def test_x10(self):
        frames = [successful_frames()[0], entry_frame(), return_frame(raw_return(0x7E))]
        result = evaluate(
            frames, fault_search(), None, status_default(), self.rsv_row()
        )
        self.assertFalse(result["row_complete"])
        self.assertEqual(result["calls"][0]["outcome"], "unknown")
        self.assertEqual(result["calls"][0]["raw_return"], raw_return(0x7E))
        self.assertEqual(
            (result["first_hit"], result["incomplete_reason"]), ("B-5b", "unknown-code")
        )
        self.assertEqual(be.run_coverage({"matrix": True, **result}), [])


class R4Callsites(unittest.TestCase):
    """AC-R4-72 to AC-R4-80 and AC-R4-83: candidate resolution and pairing."""

    def three_sites(self, shared_rel=None):
        sections = [("__TEXT_EXEC", "__text", TEXT_START, TEXT_SIZE)]
        symbols = [("_load_static_trust_cache", 0x1000, 1)]
        words = []
        for base in (0x1000, 0x1020, 0x1040):
            words.extend(
                [
                    (base, ADRP_INTERFACE),
                    (base + 4, ADD_INTERFACE),
                    (base + 12, LDR_FIELD),
                    (base + 16, BLR_WORD),
                ]
            )
        outer_call = 0x94000000 | (((0x1000 - 0x1100) // 4) & 0x03FFFFFF)
        words.append((0x1100, outer_call))
        if shared_rel is not None:
            words.append(
                (
                    0x1060,
                    0x14000000 | (((shared_rel - 0x1060) // 4) & 0x03FFFFFF),
                )
            )
        image = build_macho(sections, symbols, None, words)
        ranges = default_ranges(
            outer={
                "symbol": "_load_static_trust_cache",
                "start_rel": 0x1000,
                "end_rel": 0x1080,
            }
        )
        return be.static_load_sites(image, COLLECTION, ranges)

    RETURNS = (0x1014, 0x1034, 0x1054)

    def outer_frame(self):
        return {
            "name": "_load_static_trust_cache",
            "regs": {"X30": BASE + 0x1104, "SP": ENTRY_SP},
            "offset_rel": 0x1000,
        }

    def entry(self, x30_rel, sp=ENTRY_SP):
        return {
            "name": be.MODULE_ENTRY_NAME,
            "regs": {"X30": BASE + x30_rel, "SP": sp},
        }

    def ret(self, raw, rel, x30=None, sp=ENTRY_SP):
        regs = {"X30": BASE + rel if x30 is None else x30, "SP": sp}
        if raw is not None:
            regs["X00"] = raw
        return {"name": be.MODULE_RETURN_NAME, "regs": regs, "offset_rel": rel}

    def status(self, **overrides):
        status = {
            "entered_kernel": True,
            "finished": True,
            "trace_complete": True,
            "terminal_record": True,
            "observed_points": list(self.RETURNS),
            "run_id": "run-1",
        }
        status.update(overrides)
        return status

    def run_case(self, sites, frames, fault, panic, status, row, abi=ABI):
        classified = be.classify_run(
            frames, fault, panic, sites, status, rules=RULES, abi=abi
        )
        result = dict(classified)
        result.update(be.evaluate_row(classified, row))
        return result

    def rsv_row(self):
        return row_spec(
            "must-return", "loadModule 返回后 exception", "optional", row_id="rsv-model"
        )

    def test_x15_each_candidate_matched(self):
        sites = self.three_sites()
        self.assertEqual(
            [item["callsite_id"] for item in sites["callsites"]],
            ["cs-1", "cs-2", "cs-3"],
        )
        for index, rel in enumerate(self.RETURNS):
            frames = [self.outer_frame(), self.entry(rel), self.ret(raw_return(0), rel)]
            result = self.run_case(
                sites, frames, fault_search(), None, self.status(), self.rsv_row()
            )
            self.assertTrue(result["row_complete"], index)
            call = result["calls"][0]
            self.assertEqual(call["callsite_id"], f"cs-{index + 1}")
            self.assertEqual(call["callsite_status"], "matched")
            self.assertEqual(call["outcome"], "returned")
            executed = {item["callsite_id"] for item in result["calls"]}
            self.assertEqual(executed, {f"cs-{index + 1}"})
            self.assertEqual(
                be.run_coverage({"matrix": True, **result}),
                ["returned", "exception"],
            )

    def test_x16_wrong_return_or_sp_conflicts(self):
        sites = self.three_sites()
        frames = [
            self.outer_frame(),
            self.entry(self.RETURNS[0]),
            self.ret(0, self.RETURNS[1]),
        ]
        result = self.run_case(
            sites, frames, fault_search(), None, self.status(), self.rsv_row()
        )
        self.assertEqual(result["first_hit"], "B-1")
        self.assertEqual(result["incomplete_reason"], "return-conflict")
        self.assertEqual(result["action"], "stop")
        self.assertTrue(result["stop_session"])
        self.assertEqual(be.run_coverage({"matrix": True, **result}), [])
        frames = [
            self.outer_frame(),
            self.entry(self.RETURNS[0]),
            self.ret(0, self.RETURNS[0], sp=OTHER_SP),
        ]
        result = self.run_case(
            sites, frames, fault_search(), None, self.status(), self.rsv_row()
        )
        self.assertEqual(result["incomplete_reason"], "return-conflict")
        shared = self.three_sites(shared_rel=self.RETURNS[1])
        self.assertTrue(shared["callsites"][1]["return_shared"])
        frames = [
            self.outer_frame(),
            self.entry(self.RETURNS[0]),
            self.ret(0, self.RETURNS[1]),
        ]
        result = self.run_case(
            shared,
            frames,
            fault_search(),
            None,
            self.status(observed_points=list(self.RETURNS)),
            self.rsv_row(),
        )
        self.assertEqual(result["first_hit"], "B-1")
        self.assertEqual(result["incomplete_reason"], "return-conflict")

    def test_x17_unlisted_or_multiple_matches(self):
        sites = self.three_sites()
        frames = [self.outer_frame(), self.entry(0x1044), self.ret(0, 0x1044)]
        result = self.run_case(
            sites, frames, fault_search(), None, self.status(), self.rsv_row()
        )
        self.assertEqual(result["first_hit"], "B-1")
        self.assertEqual(result["incomplete_reason"], "callsite-unlisted")
        call = result["calls"][0]
        self.assertEqual(call["callsite_status"], "unlisted")
        self.assertEqual(call["closure"], "conflict")
        self.assertIsNone(call["callsite_id"])
        # two candidates sharing a return point is refused as unlisted
        bad = dict(sites)
        bad["callsites"] = [dict(sites["callsites"][0]), dict(sites["callsites"][0])]
        bad["callsites"][1]["callsite_id"] = "cs-2"
        frames = [
            self.outer_frame(),
            self.entry(self.RETURNS[0]),
            self.ret(0, self.RETURNS[0]),
        ]
        result = self.run_case(
            bad, frames, fault_search(), None, self.status(), self.rsv_row()
        )
        self.assertEqual(result["first_hit"], "B-1")
        self.assertEqual(result["incomplete_reason"], "callsite-unlisted")

    def test_x18_missing_x30_or_sp(self):
        sites = self.three_sites()
        for regs in (
            {"X30": BASE + self.RETURNS[0]},
            {"SP": ENTRY_SP},
            {},
        ):
            frames = [
                self.outer_frame(),
                {"name": be.MODULE_ENTRY_NAME, "regs": regs},
            ]
            result = self.run_case(
                sites, frames, fault_search(), None, self.status(), self.rsv_row()
            )
            self.assertEqual(result["first_hit"], "B-3a", regs)
            self.assertEqual(result["incomplete_reason"], "callsite-evidence-missing")
            self.assertEqual(result["action"], "stop-and-report")
            self.assertTrue(result["stop_session"])
            call = result["calls"][0]
            self.assertEqual(call["callsite_status"], "missing")
            self.assertEqual(call["closure"], "evidence-missing")
            self.assertEqual(call["unknown_reason"], "callsite-evidence-missing")
            self.assertIsNone(call["callsite_id"])
            self.assertEqual(be.run_coverage({"matrix": True, **result}), [])
        # missing call site evidence beats return evidence but not truncation
        frames = [
            self.outer_frame(),
            {"name": be.MODULE_ENTRY_NAME, "regs": {}},
            {"name": "caller.resume", "regs": {}},
        ]
        result = self.run_case(
            sites, frames, fault_search(), None, self.status(), self.rsv_row()
        )
        self.assertEqual(result["first_hit"], "B-3a")
        result = self.run_case(
            sites,
            frames,
            fault_search(),
            None,
            self.status(trace_complete=False),
            self.rsv_row(),
        )
        self.assertEqual(result["first_hit"], "B-2")

    def test_x19_order_conflict_and_shared_pass(self):
        sites = self.three_sites()
        frames = [self.outer_frame(), self.ret(0, self.RETURNS[1])]
        result = self.run_case(
            sites, frames, fault_search(), None, self.status(), self.rsv_row()
        )
        self.assertEqual(result["first_hit"], "B-1")
        self.assertEqual(result["incomplete_reason"], "order-conflict")
        shared = self.three_sites(shared_rel=self.RETURNS[1])
        frames = [
            self.outer_frame(),
            self.entry(self.RETURNS[0]),
            self.ret(raw_return(0), self.RETURNS[0]),
            self.ret(0, self.RETURNS[1]),
        ]
        result = self.run_case(
            shared, frames, fault_search(), None, self.status(), self.rsv_row()
        )
        self.assertTrue(result["row_complete"])
        self.assertEqual(result["first_hit"], "B-9")
        self.assertNotIn("order-conflict", result["conflict_reasons"])
        self.assertEqual(
            be.run_coverage({"matrix": True, **result}), ["returned", "exception"]
        )

    def test_x20_two_calls_from_two_candidates(self):
        sites = self.three_sites()
        frames = [
            self.outer_frame(),
            self.entry(self.RETURNS[0]),
            self.ret(raw_return(0), self.RETURNS[0]),
            self.entry(self.RETURNS[2]),
            self.ret(raw_return(0), self.RETURNS[2]),
        ]
        result = self.run_case(
            sites, frames, fault_search(), None, self.status(), self.rsv_row()
        )
        self.assertTrue(result["row_complete"])
        self.assertEqual(
            [call["callsite_id"] for call in result["calls"]], ["cs-1", "cs-3"]
        )
        self.assertEqual(
            [call["outcome"] for call in result["calls"]], ["returned", "returned"]
        )
        self.assertEqual(
            be.run_coverage({"matrix": True, **result}), ["returned", "exception"]
        )
        # repeated use of the same candidate keeps distinct calls and ids
        frames = [
            self.outer_frame(),
            self.entry(self.RETURNS[0]),
            self.ret(raw_return(0), self.RETURNS[0]),
            self.entry(self.RETURNS[0]),
            self.ret(raw_return(0x24), self.RETURNS[0]),
        ]
        result = self.run_case(
            sites, frames, fault_search(), None, self.status(), self.rsv_row()
        )
        self.assertEqual(len(result["calls"]), 2)
        self.assertEqual(
            [call["callsite_id"] for call in result["calls"]], ["cs-1", "cs-1"]
        )
        self.assertEqual(result["calls"][1]["outcome"], "rejected")
        self.assertEqual(
            be.run_coverage({"matrix": True, **result}),
            ["returned", "rejected", "exception"],
        )

    def test_x21_next_entry_same_sp_proves_return(self):
        sites = self.three_sites()
        frames = [
            self.outer_frame(),
            self.entry(self.RETURNS[0]),
            self.entry(self.RETURNS[1]),
            self.ret(raw_return(0), self.RETURNS[1]),
        ]
        result = self.run_case(
            sites, frames, fault_search(), None, self.status(), self.rsv_row()
        )
        self.assertEqual(result["first_hit"], "B-4")
        self.assertEqual(result["incomplete_reason"], "return-evidence-missing")
        self.assertEqual(result["calls"][0]["closure"], "evidence-missing")
        self.assertEqual(be.run_coverage({"matrix": True, **result}), [])

    def test_x23_signed_x30_and_high_x0(self):
        sites = self.three_sites()
        signed = (1 << 63) | (BASE + self.RETURNS[0])
        high = (0xAB << 32) | raw_return(0x24)
        frames = [
            self.outer_frame(),
            self.entry(self.RETURNS[0]),
            self.ret(high, self.RETURNS[0], x30=signed),
        ]
        result = self.run_case(
            sites, frames, fault_search(), None, self.status(), self.rsv_row()
        )
        self.assertTrue(result["row_complete"])
        call = result["calls"][0]
        self.assertTrue(call["returned"])
        self.assertEqual(call["raw_return"], raw_return(0x24))
        self.assertEqual(call["outcome"], "rejected")
        self.assertEqual(
            be.run_coverage({"matrix": True, **result}), ["rejected", "exception"]
        )

    def test_observation_lists_every_candidate(self):
        sites = self.three_sites()
        frames = [self.outer_frame(), self.entry(self.RETURNS[0])]
        missing_one = self.status(observed_points=list(self.RETURNS[:2]))
        result = self.run_case(
            sites,
            frames,
            None,
            panic_missing_model(),
            missing_one,
            row_spec("must-not-return", "missing-model", "required"),
        )
        self.assertNotEqual(result["calls"][0]["closure"], "not-returned-proven")
        self.assertEqual(result["first_hit"], "B-4")
        full = self.status()
        result = self.run_case(
            sites,
            frames,
            None,
            panic_missing_model(),
            full,
            row_spec("must-not-return", "missing-model", "required"),
        )
        self.assertEqual(result["calls"][0]["closure"], "not-returned-proven")

    def test_private_identifiers_not_fabricated(self):
        source = be.classify_run(
            [
                self.outer_frame(),
                self.entry(self.RETURNS[0]),
                self.ret(raw_return(0), self.RETURNS[0]),
            ],
            fault_search(),
            None,
            self.three_sites(),
            self.status(private_id_missing=["seed_sha256"]),
            rules=RULES,
            abi=ABI,
        )
        result = dict(source)
        result.update(be.evaluate_row(source, self.rsv_row()))
        self.assertEqual(result["first_hit"], "private-id-missing")
        self.assertEqual(result["incomplete_reason"], "private-id-missing")
        self.assertEqual(result["action"], "stop-and-report")
        self.assertFalse(result["row_complete"])
        self.assertEqual(be.run_coverage({"matrix": True, **result}), [])
        self.assertIn("seed_sha256", result["incomplete_reasons"])

    def test_private_identifiers_secondary_to_first_hit(self):
        sites = self.three_sites()

        # concurrent with a call site conflict: B-1 keeps its main cause
        frames = [self.outer_frame(), self.entry(0x1044)]
        result = self.run_case(
            sites,
            frames,
            fault_search(),
            None,
            self.status(
                private_id_missing=[
                    "process_launch_id",
                    "seed_sha256",
                    "trace_sha256",
                ]
            ),
            self.rsv_row(),
        )
        self.assertEqual(result["first_hit"], "B-1")
        self.assertEqual(result["incomplete_reason"], "callsite-unlisted")
        for key in ("process_launch_id", "seed_sha256", "trace_sha256"):
            self.assertIn(key, result["incomplete_reasons"])
        # concurrent with B-3a
        frames = [self.outer_frame(), {"name": be.MODULE_ENTRY_NAME, "regs": {}}]
        result = self.run_case(
            sites,
            frames,
            fault_search(),
            None,
            self.status(private_id_missing=["trace_sha256"]),
            self.rsv_row(),
        )
        self.assertEqual(result["first_hit"], "B-3a")
        self.assertEqual(result["incomplete_reason"], "callsite-evidence-missing")
        self.assertIn("trace_sha256", result["incomplete_reasons"])
        # concurrent with B-5a
        frames = [
            self.outer_frame(),
            self.entry(self.RETURNS[0]),
            self.ret(None, self.RETURNS[0]),
        ]
        result = self.run_case(
            sites,
            frames,
            fault_search(),
            None,
            self.status(private_id_missing=["process_launch_id"]),
            self.rsv_row(),
        )
        self.assertEqual(result["first_hit"], "B-5a")
        self.assertEqual(result["incomplete_reason"], "return-value-missing")
        # concurrent with B-2
        result = self.run_case(
            sites,
            frames,
            fault_search(),
            None,
            self.status(trace_complete=False, private_id_missing=["seed_sha256"]),
            self.rsv_row(),
        )
        self.assertEqual(result["first_hit"], "B-2")
        self.assertEqual(result["incomplete_reason"], "trace-truncated")


class AnchorRules(unittest.TestCase):
    """BR-3: extension anchors resolved from fixed cache mapped to collection."""

    def test_rules_from_anchor_ranges(self):
        anchors = {
            "null-iokit-node": {
                "function": "_PE_init_iokit",
                "start_rel": IOKIT_START,
                "end_rel": IOKIT_START + 0x40,
                "bound_source": "next-symbol",
            },
            "static-cache-search-fault": {
                "function": "_searchChainForUUID",
                "start_rel": SEARCH_START,
                "end_rel": SEARCH_START + 0x40,
                "bound_source": "next-symbol",
            },
        }
        rules = be.resolve_rules_from_anchors(PROBE, anchors, "f" * 64)
        self.assertEqual(rules["image_sha256"], "f" * 64)
        self.assertEqual(
            rules["by_name"]["null-iokit-node"]["function"], "_PE_init_iokit"
        )
        self.assertEqual(
            rules["by_name"]["static-cache-search-fault"]["offset_rel"],
            SEARCH_SITE - SEARCH_START,
        )
        attributed = be.attribute_fault(
            tbe_fault_search(), rules, ("amfi.return", "_load_static_trust_cache")
        )
        self.assertTrue(attributed["known_site"])

    def test_anchor_outside_range_rejected(self):
        anchors = {
            "null-iokit-node": {
                "function": "_PE_init_iokit",
                "start_rel": IOKIT_START,
                "end_rel": IOKIT_START + 0x10,
                "bound_source": "next-symbol",
            },
            "static-cache-search-fault": {
                "function": "_searchChainForUUID",
                "start_rel": SEARCH_START,
                "end_rel": SEARCH_START + 0x40,
                "bound_source": "next-symbol",
            },
        }
        with self.assertRaisesRegex(ValueError, "symbol-ambiguous"):
            be.resolve_rules_from_anchors(PROBE, anchors)
        with self.assertRaisesRegex(ValueError, "range-invalid"):
            be.resolve_rules_from_anchors(PROBE, {})

    def test_function_of_matches_function_range(self):
        parsed = be._parse_macho(IMAGE)
        found = be._function_of(IMAGE, SEARCH_SITE, parsed)
        self.assertEqual(found, be.function_range(IMAGE, "_searchChainForUUID"))
        with self.assertRaises(ValueError):
            be._function_of(IMAGE, TEXT_END + 0x100, parsed)

    def test_macho_file_offsets_are_mapped(self):
        padded = b"\0" * 0x40 + IMAGE
        with self.assertRaises(ValueError):
            be.static_load_sites(
                padded,
                COLLECTION,
                default_ranges(),
            )


def tbe_fault_search():
    return {
        "elr": BASE + SEARCH_SITE,
        "far": 0x33000009,
        "esr": 0x96000005,
        "opcode": SEARCH_OPCODE,
        "regs": {"X19": 0x33000000},
    }


class InterfacePointerAnchor(unittest.TestCase):
    """BR-5: loadModule through the registered AMFI interface pointer global."""

    def pointer_image(self):
        sections = [("__TEXT_EXEC", "__text", TEXT_START, TEXT_SIZE)]
        symbols = [("_load_static_trust_cache", 0x1000, 1)]
        words = [
            (0x1000, ADRP_INTERFACE),
            (0x1004, ADD_INTERFACE),
            (0x1008, 0xF9400000),  # ldr x0, [x0] : the interface pointer global
            (0x100C, LDR_FIELD),
            (0x1010, BLR_WORD),
        ]
        return build_macho(sections, symbols, None, words)

    def test_anchor_is_required_for_the_pointer_indirection(self):
        image = self.pointer_image()
        with self.assertRaisesRegex(ValueError, "callsite-unresolved"):
            be.static_load_sites(image, COLLECTION, default_ranges())
        sites = be.static_load_sites(
            image, COLLECTION, default_ranges(interface_pointer_rel=INTERFACE_REL)
        )
        self.assertEqual(sites["outer_entry"], 0x1000)
        self.assertEqual(sites["module_entry"], MODULE_ENTRY)
        self.assertEqual(sites["field_offset"], FIELD_OFFSET)
        self.assertEqual(
            [(item["callsite_id"], item["return_rel"]) for item in sites["callsites"]],
            [("cs-1", 0x1014)],
        )

    def test_non_interface_global_is_still_refused(self):
        image = self.pointer_image()
        with self.assertRaisesRegex(ValueError, "callsite-unresolved"):
            be.static_load_sites(
                image,
                COLLECTION,
                default_ranges(interface_pointer_rel=INTERFACE_REL + 8),
            )


class OuterReturnedExpectation(unittest.TestCase):
    """The paired return may be followed by the outer return before the stop."""

    def test_outer_returned_still_proves_an_exception_after_the_return(self):
        stop = {"outcome": "exception", "category": "other-fault"}
        self.assertTrue(
            be.stop_matches("loadModule 返回后 exception", stop, "module-returned")
        )
        self.assertTrue(
            be.stop_matches("loadModule 返回后 exception", stop, "outer-returned")
        )
        self.assertFalse(
            be.stop_matches("loadModule 返回后 exception", stop, "not-entered")
        )
        self.assertFalse(
            be.stop_matches(
                "loadModule 返回后 exception", {"outcome": "timeout"}, "outer-returned"
            )
        )


class R5StopAttribution(unittest.TestCase):
    """AC-R5-84 to AC-R5-88 and AC-R5-95: X25 to X29 and X36."""

    def panic(self, name, frame="panic_npx"):
        return {
            "category": name,
            "format_ok": True,
            "entry_ok": True,
            "frame": frame,
        }

    def generic(self):
        return {
            "category": None,
            "format_ok": False,
            "entry_ok": True,
            "frame": "_panic",
        }

    def run_case(self, frames, fault, panic, row, status=None):
        return evaluate(frames, fault, panic, status or status_default(), row)

    def test_x25_first_panic_frame_decides(self):
        frames = [
            {"name": "panic_npx", "regs": {"X00": 1}, "offset_rel": 0x200},
            {"name": "_panic", "regs": {"X00": 2}, "offset_rel": 0x210},
        ]
        for name in (
            "missing-product",
            "missing-manifest-properties",
            "missing-hash-method",
        ):
            result = self.run_case(
                frames,
                None,
                self.panic(name),
                row_spec("none", name, "n/a"),
            )
            self.assertEqual(result["stop"]["outcome"], "rejected", name)
            self.assertEqual(result["stop"]["category"], name, name)
            self.assertTrue(result["row_complete"], name)
            self.assertEqual(
                be.run_coverage({"matrix": True, **result}), ["rejected"], name
            )

    def test_x26_without_panic_npx_frame_is_unregistered(self):
        frames = [{"name": "_panic", "regs": {"X00": 2}, "offset_rel": 0x210}]
        result = self.run_case(
            frames,
            None,
            self.generic(),
            row_spec("none", "missing-product", "n/a"),
        )
        self.assertEqual(result["stop"]["outcome"], "unknown")
        self.assertEqual(result["stop"]["reason"], "panic-unregistered")
        self.assertEqual(result["incomplete_reason"], "expectation-mismatch")
        self.assertFalse(result["row_complete"])
        self.assertEqual(be.run_coverage({"matrix": True, **result}), [])

    def test_x27_handled_fault_is_not_the_stop(self):
        frames = [
            {"name": "vector-0", "regs": {"X19": 0x4000}, "offset_rel": 0x100},
            {"name": "_sleh_synchronous", "regs": {}, "offset_rel": 0x120},
            {"name": "_PE_init_platform", "regs": {}, "offset_rel": 0x140},
            {"name": "_panic", "regs": {"X00": 2}, "offset_rel": 0x210},
        ]
        result = self.run_case(
            frames,
            fault_search(),
            self.generic(),
            row_spec("none", "exception", "n/a"),
        )
        self.assertEqual(result["stop"]["outcome"], "unknown")
        self.assertEqual(result["stop"]["reason"], "panic-unregistered")
        self.assertEqual(len(result["handled_faults"]), 1)
        self.assertEqual(result["handled_faults"][0]["vector"], "vector-0")
        self.assertEqual(result["handled_faults"][0]["offset_rel"], 0x100)
        self.assertEqual(result["incomplete_reason"], "expectation-mismatch")
        self.assertFalse(result["row_complete"])
        self.assertEqual(be.run_coverage({"matrix": True, **result}), [])

    def test_x28_direct_panic_after_fault_is_exception(self):
        frames = [
            {"name": "vector-0", "regs": {"X00": 0}, "offset_rel": 0x100},
            {"name": "_sleh_synchronous", "regs": {}, "offset_rel": 0x120},
            {"name": "_panic", "regs": {"X00": 2}, "offset_rel": 0x210},
        ]
        result = self.run_case(
            frames,
            fault_iokit(),
            self.generic(),
            row_spec("none", "null-iokit-node", "required", row_id="ctl-manifest"),
        )
        self.assertEqual(result["stop"]["outcome"], "exception")
        self.assertEqual(result["stop"]["category"], "null-iokit-node")
        self.assertTrue(result["stop"]["known_site"])
        self.assertEqual(result["handled_faults"], [])
        self.assertTrue(result["row_complete"])
        self.assertEqual(be.run_coverage({"matrix": True, **result}), ["exception"])

    def test_x29_registration_without_entry_frame(self):
        for register, entry in (
            ("_img4_interface_register", "com.apple.security.AppleImage4"),
            ("_amfi_interface_register", "com.apple.driver.AppleMobileFileIntegrity"),
        ):
            frames = [{"name": register, "regs": {}, "offset_rel": 0x300}]
            result = self.run_case(
                frames,
                None,
                None,
                row_spec("none", "missing-product", "n/a"),
            )
            self.assertEqual(result["first_hit"], "B-3b", register)
            self.assertEqual(result["incomplete_reason"], "observation-gap")
            self.assertEqual(result["evidence_status"], "incomplete")
            self.assertEqual(result["action"], "stop-and-report")
            self.assertTrue(result["stop_session"])
            self.assertEqual(be.run_coverage({"matrix": True, **result}), [])
            frames = [
                {"name": entry, "regs": {}, "offset_rel": 0x2F0},
                {"name": register, "regs": {}, "offset_rel": 0x300},
            ]
            result = self.run_case(
                frames,
                None,
                self.panic("missing-product"),
                row_spec("none", "missing-product", "n/a"),
            )
            self.assertNotEqual(
                result["incomplete_reason"], "observation-gap", register
            )
            self.assertTrue(result["row_complete"], register)

    def test_x36_observation_gap_with_missing_private_id(self):
        frames = [{"name": "_amfi_interface_register", "regs": {}}]
        status = status_default(private_id_missing=["process_launch_id"])
        result = self.run_case(
            frames,
            None,
            None,
            row_spec("none", "missing-product", "n/a"),
            status=status,
        )
        self.assertEqual(result["first_hit"], "B-3b")
        self.assertEqual(result["incomplete_reason"], "observation-gap")
        self.assertEqual(result["private_id_missing"], ["process_launch_id"])
        self.assertEqual(result["action"], "stop-and-report")
        self.assertTrue(result["stop_session"])
        self.assertEqual(be.run_coverage({"matrix": True, **result}), [])

        status = status_default(private_id_missing=["process_launch_id"])
        result = self.run_case(
            [],
            None,
            self.panic("missing-product"),
            row_spec("none", "missing-product", "n/a"),
            status=status,
        )
        self.assertEqual(result["first_hit"], "private-id-missing")
        self.assertEqual(result["incomplete_reason"], "private-id-missing")
        self.assertEqual(result["private_id_missing"], ["process_launch_id"])
        self.assertEqual(result["action"], "stop-and-report")
        self.assertFalse(result["row_complete"])
        self.assertEqual(be.run_coverage({"matrix": True, **result}), [])

        status = status_default(
            private_id_missing=[
                "process_launch_id",
                "seed_sha256",
                "trace_sha256",
            ]
        )
        result = self.run_case(
            [],
            None,
            self.panic("missing-product"),
            row_spec("none", "missing-product", "n/a"),
            status=status,
        )
        self.assertEqual(result["incomplete_reason"], "private-id-missing")
        self.assertEqual(len(result["private_id_missing"]), 3)


if __name__ == "__main__":
    unittest.main()
