"""Pure evidence model for the v0.29 P1 cold-boot experiment.

This module starts no process and writes no file.  It contains the symbol
range evaluation, the static load call-site decoder, fault attribution, cache
container parsing, return code decoding, call closure and row completion rules
(B-1 to B-14), coverage accounting and the two-session comparison.

Relative addresses are integers relative to the kernel member base ``BASE``.
"""

import hashlib
import json
import struct

SCHEMA_VERSION = "1.0"

BASE = 0xFFFFFFF007004000

MODULE_ENTRY_NAME = "amfi.load-module"
MODULE_RETURN_NAME = "module.return"
OUTER_SYMBOL = "_load_static_trust_cache"
OUTER_RETURN_NAME = "outer.return"

GUARD_PANICS = (
    "missing-product",
    "missing-manifest-properties",
    "missing-chrp",
    "missing-hash-method",
    "missing-amfi",
    "missing-image4",
    "missing-model",
    "missing-protected-data-access",
)

FAULT_CLASSES = ("null-iokit-node", "static-cache-search-fault")

COVERAGE_CATEGORIES = ("returned", "rejected", "exception", "timeout")

# BR-12: observation set classes and the three observation-neutrality arms.
OBSERVATION_CLASSES = (
    "kernel",
    "extension-entry",
    "extension-return",
    "guard-panic",
    "p1-call",
)
ARM_NAMES = ("A", "B", "C")
PROBE_POINT_NAME = MODULE_ENTRY_NAME
PANIC_FRAMES = ("_panic", "panic_npx")
# BR-4/B-3b: the synchronous exception handler is not an observation that
# proves a fault was recovered; registration frames need their entry frame.
EXCEPTION_HANDLERS = ("_sleh_synchronous",)
REGISTER_REQUIRES = {
    "_img4_interface_register": "com.apple.security.AppleImage4",
    "_amfi_interface_register": "com.apple.driver.AppleMobileFileIntegrity",
}

# BR-6: events that can only occur after control flow returned from the call.
RETURN_AFTER_EVENTS = (
    "caller.resume",
    "loop.next-call",
    "outer.return",
    "failure-branch",
)

PHASES = ("before-entry", "after-entry")
LOAD_STATES = (
    "not-entered",
    "entered",
    "module-called",
    "module-returned",
    "outer-returned",
)
OUTER_STATUS = ("not-entered", "returned", "not-returned", "unresolved", "conflict")
LOCATION_STATUS = ("resolved", "unresolved", "not-applicable")
EVIDENCE_STATUS = ("complete", "incomplete", "conflict")
CALL_CLOSURES = (
    "not-called",
    "returned",
    "not-returned-proven",
    "evidence-missing",
    "conflict",
)
CALL_OUTCOMES = (
    "not-called",
    "returned",
    "rejected",
    "exception",
    "timeout",
    "unknown",
)
RUN_STATES = ("not-run", "started", "entered-kernel", "finished", "interrupted")
REPEAT_VERDICTS = (
    "repeatable",
    "coverage-insufficient",
    "divergent",
    "not-independent",
    "not-comparable",
    "insufficient",
    "invalid-matrix",
)
# First-hit evaluation order (BR-7).  The first seven make a row incomplete.
EVALUATION_ORDER = (
    "B-1",
    "B-2",
    "B-3",
    "B-3a",
    "B-4",
    "B-5a",
    "B-5b",
    "B-6",
    "B-7",
    "private-id-missing",
    "B-8",
    "B-9",
    "B-10",
    "B-11",
    "B-12",
    "B-13",
    "B-14",
)
VERDICT_PRECEDENCE = (
    "invalid-matrix",
    "insufficient",
    "not-independent",
    "not-comparable",
    "divergent",
    "coverage-insufficient",
    "repeatable",
)

DEFAULT_RETURN_LAYOUT = {
    "component": {"shift": 0, "bits": 8},
    "error": {"shift": 8, "bits": 8},
    "uniqueError": {"shift": 16, "bits": 16},
}

ERROR_TABLE = {
    "00": "Success",
    "01": "Error",
    "20": "Overflow",
    "21": "Unsupported",
    "22": "InvalidModule",
    "23": "Duplicate",
    "24": "NotFound",
    "25": "InvalidArguments",
    "26": "InsufficientLength",
    "27": "NotPermitted",
    "28": "LinkedListCorrupted",
    "a0": "Expired",
    "a1": "UnknownFormat",
    "a2": "WrongObject",
    "a3": "WrongCrypto",
    "a4": "ManifestViolation",
    "a5": "PayloadViolation",
    "a6": "PermissionDenied",
    "a7": "NoChipAvailable",
    "a8": "NoNonceAvailable",
    "a9": "NoDeviceAvailable",
    "aa": "DecodeError",
    "af": "Image4UnknownError",
}

CACHE_ENTRY_SIZES = {0: 20, 1: 22, 2: 24}
CACHE_MODULE_HEADER = 24

STABLE_FIELDS = (
    "checkpoints",
    "calls",
    "load_state",
    "outer_status",
    "stop",
    "phase",
    "location_status",
    "evidence_status",
)


def require(ok, why):
    if not ok:
        raise ValueError(why)


# ---------------------------------------------------------------- canonical


def _check_canonical(value):
    if value is None or isinstance(value, (bool, int, str)):
        return
    require(not isinstance(value, float), "canonical-json-invalid: float")
    if isinstance(value, dict):
        for key, item in value.items():
            require(isinstance(key, str), "canonical-json-invalid: key")
            _check_canonical(item)
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _check_canonical(item)
        return
    raise ValueError("canonical-json-invalid: type")


def canonical_json(value):
    """UTF-8 compact JSON with keys sorted by code point, no trailing newline."""
    _check_canonical(value)
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def canonical_digest(value):
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def load_json_strict(text):
    """Parse JSON rejecting duplicate keys, floats and NaN/Infinity."""

    def pairs(items):
        data = {}
        for key, value in items:
            require(key not in data, "canonical-json-invalid: duplicate key")
            data[key] = value
        return data

    def constant(token):
        raise ValueError("canonical-json-invalid: constant " + str(token))

    def number(token):
        require("." not in token and "e" not in token and "E" not in token, "float")
        return int(token)

    return json.loads(
        text,
        object_pairs_hook=pairs,
        parse_constant=constant,
        parse_float=lambda token: (_ for _ in ()).throw(
            ValueError("canonical-json-invalid: float " + token)
        ),
        parse_int=number,
    )


def own_digest_dropped(record, key="stable_sha256"):
    require(isinstance(record, dict), "record-invalid")
    return {k: v for k, v in record.items() if k != key}


def row_spec_digest(row):
    """Digest covering one whole frozen matrix row specification."""
    _check_canonical(row)
    return canonical_digest({k: v for k, v in row.items() if k != "row_spec_sha256"})


def matrix_digest(matrix):
    """Digest covering matrix_id and every row sorted by row_id."""
    require(isinstance(matrix, dict), "matrix-invalid")
    rows = matrix.get("rows")
    require(isinstance(rows, list) and rows, "matrix-invalid")
    require(
        all(
            isinstance(row, dict) and isinstance(row.get("row_id"), str) for row in rows
        ),
        "matrix-invalid",
    )
    ordered = sorted(rows, key=lambda row: row["row_id"])
    body = {"matrix_id": matrix.get("matrix_id"), "rows": ordered}
    if "observation_check" in matrix:
        body["observation_check"] = matrix["observation_check"]
    return canonical_digest(body)


# ------------------------------------------------------- observation set


def observation_points(points):
    """Validate and normalise one observation set (BR-12).

    Every entry names its class, display name, relative offset and owner.  The
    address is the primary key: a second name at the same address is refused,
    while one name at several addresses is kept entry by entry.
    """
    require(
        isinstance(points, (list, tuple)) and points,
        "observation-invalid: empty observation set",
    )
    seen = {}
    unique = {}
    for item in points:
        require(isinstance(item, dict), "observation-invalid: point")
        name = item.get("name")
        point_class = item.get("class")
        owner = item.get("owner")
        offset = item.get("offset_rel")
        require(isinstance(name, str) and name, "observation-invalid: name")
        require(point_class in OBSERVATION_CLASSES, "observation-invalid: class")
        require(isinstance(owner, str) and owner, "observation-invalid: owner")
        require(
            isinstance(offset, int) and not isinstance(offset, bool) and offset >= 0,
            "observation-invalid: offset",
        )
        prior = seen.get(offset)
        if prior is not None and prior != (point_class, name, owner):
            raise ValueError("observation-conflict: address " + hex(offset))
        seen[offset] = (point_class, name, owner)
        unique[(point_class, name, offset, owner)] = {
            "class": point_class,
            "name": name,
            "offset_rel": offset,
            "owner": owner,
        }
    return sorted(
        unique.values(),
        key=lambda entry: (
            entry["class"],
            entry["name"],
            entry["offset_rel"],
            entry["owner"],
        ),
    )


def observation_digest(points):
    """Digest of one observation set over class, name, offset and owner."""
    return canonical_digest(observation_points(points))


def observation_arms(points):
    """Split one production observation set into the three arms (BR-12).

    A is the four legacy classes, B is A plus the single loadModule probe
    point, C is A plus every p1-call point.  A missing class, a missing or
    ambiguous probe point refuses the whole group.
    """
    items = observation_points(points)
    classes = {entry["class"] for entry in items}
    require(classes == set(OBSERVATION_CLASSES), "observation-incomplete: classes")
    p1 = [entry for entry in items if entry["class"] == "p1-call"]
    probes = [entry for entry in p1 if entry["name"] == PROBE_POINT_NAME]
    require(len(probes) == 1, "observation-incomplete: probe point")
    base = [entry for entry in items if entry["class"] != "p1-call"]
    probe = probes[0]
    added = {
        "A": [],
        "B": [probe["offset_rel"]],
        "C": sorted(entry["offset_rel"] for entry in p1),
    }
    result = {}
    for arm in ARM_NAMES:
        arm_points = list(base)
        if arm != "A":
            arm_points.extend(
                entry for entry in p1 if entry["offset_rel"] in set(added[arm])
            )
        result[arm] = {
            "arm": arm,
            "points": observation_points(arm_points),
            "observation_sha256": observation_digest(arm_points),
            "added_points": list(added[arm]),
        }
    return result


def observation_gap(frames):
    """B-3b: a registration frame needs its extension entry frame before it."""
    names = [frame.get("name") if isinstance(frame, dict) else None for frame in frames]
    for index, name in enumerate(names):
        owner = REGISTER_REQUIRES.get(name)
        if owner is not None and owner not in names[:index]:
            return "observation-gap"
    return None


def handled_fault_indices(frames):
    """Exception vectors whose fault was recovered before the terminal stop."""
    names = [frame.get("name") if isinstance(frame, dict) else None for frame in frames]
    panic_index = next(
        (index for index, name in enumerate(names) if name in PANIC_FRAMES),
        len(names),
    )
    handled = []
    for index in range(panic_index):
        name = names[index]
        if not (isinstance(name, str) and name.startswith("vector-")):
            continue
        progress = False
        for later in names[index + 1 : panic_index]:
            if not isinstance(later, str):
                continue
            if later.startswith("vector-") or later in PANIC_FRAMES:
                continue
            if later in EXCEPTION_HANDLERS:
                continue
            progress = True
            break
        if progress:
            handled.append(index)
    return handled


def handled_faults(frames):
    """Descriptor of every recovered exception vector (BR-4)."""
    entries = []
    names = [frame.get("name") if isinstance(frame, dict) else None for frame in frames]
    for index in handled_fault_indices(frames):
        frame = frames[index] if isinstance(frames[index], dict) else {}
        detail = frame.get("fault") if isinstance(frame.get("fault"), dict) else {}
        entry = {
            "outcome": "exception",
            "vector": names[index],
            "offset_rel": frame.get("offset_rel"),
            "function": detail.get("function"),
            "function_offset": detail.get("function_offset"),
            "fault_class": detail.get("fault_class"),
            "access": detail.get("access"),
            "category": detail.get("category"),
            "known_site": detail.get("known_site"),
            "source": "handled-fault",
        }
        entries.append(entry)
    return entries


# ------------------------------------------------------------------ mach-o

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_FUNCTION_STARTS = 0x26
N_TYPE = 0x0E
N_SECT = 0x0E
N_STAB = 0xE0
SECTION_RECORD = 80
SEGMENT_RECORD = 72
NLIST_64 = 16


def _parse_macho(image, reason="range-invalid"):
    require(isinstance(image, (bytes, bytearray)), f"{reason}: image must be bytes")
    data = bytes(image)
    if len(data) < 32 or struct.unpack_from("<I", data, 0)[0] != MH_MAGIC_64:
        raise ValueError(f"{reason}: not a 64-bit Mach-O image")
    ncmds, sizeofcmds = struct.unpack_from("<II", data, 16)
    if 32 + sizeofcmds > len(data):
        raise ValueError(f"{reason}: truncated load commands")
    sections = []
    symbols = []
    function_starts = []
    has_function_starts = False
    cursor = 32
    for _ in range(ncmds):
        if cursor + 8 > 32 + sizeofcmds:
            raise ValueError(f"{reason}: truncated load command")
        cmd, size = struct.unpack_from("<II", data, cursor)
        if size < 8 or cursor + size > 32 + sizeofcmds:
            raise ValueError(f"{reason}: invalid load command size")
        if cmd == LC_SEGMENT_64 and size >= SEGMENT_RECORD:
            nsects = struct.unpack_from("<I", data, cursor + 64)[0]
            base = cursor + SEGMENT_RECORD
            if nsects > (size - SEGMENT_RECORD) // SECTION_RECORD:
                raise ValueError(f"{reason}: truncated section table")
            for index in range(nsects):
                at = base + index * SECTION_RECORD
                sectname = (
                    data[at : at + 16].split(b"\0", 1)[0].decode("ascii", "replace")
                )
                segname = data[at + 16 : at + 32].split(b"\0", 1)[0].decode("ascii")
                addr, length = struct.unpack_from("<QQ", data, at + 32)
                offset, _align, _reloff, _nreloc, flags = struct.unpack_from(
                    "<IIIII", data, at + 48
                )
                sections.append(
                    {
                        "index": len(sections) + 1,
                        "name": sectname,
                        "segment": segname,
                        "addr": addr,
                        "size": length,
                        "offset": offset,
                        "flags": flags,
                    }
                )
        elif cmd == LC_SYMTAB and size >= 24:
            symoff, nsyms, stroff, strsize = struct.unpack_from(
                "<IIII", data, cursor + 8
            )
            if symoff + nsyms * NLIST_64 > len(data) or stroff + strsize > len(data):
                raise ValueError(f"{reason}: symbol table out of bounds")
            strings = data[stroff : stroff + strsize]
            for index in range(nsyms):
                at = symoff + index * NLIST_64
                name_index, n_type, n_sect, _desc, n_value = struct.unpack_from(
                    "<IBBHQ", data, at
                )
                if name_index >= len(strings):
                    raise ValueError(f"{reason}: symbol name out of bounds")
                end = strings.find(b"\0", name_index)
                if end < 0:
                    raise ValueError(f"{reason}: unterminated symbol name")
                name = strings[name_index:end].decode("ascii", "replace")
                if not name or (n_type & N_STAB) or not (n_type & N_TYPE):
                    continue
                symbols.append(
                    {"name": name, "value": n_value, "sect": n_sect, "type": n_type}
                )
        elif cmd == LC_FUNCTION_STARTS and size >= 16:
            dataoff, datasize = struct.unpack_from("<II", data, cursor + 8)
            if dataoff + datasize > len(data):
                raise ValueError(f"{reason}: function starts out of bounds")
            has_function_starts = True
            text = next((s for s in sections if s["name"] == "__text"), None)
            origin = text["addr"] if text else (sections[0]["addr"] if sections else 0)
            address = origin
            at = dataoff
            limit = dataoff + datasize
            while at < limit:
                shift = 0
                delta = 0
                while True:
                    byte = data[at]
                    at += 1
                    delta |= (byte & 0x7F) << shift
                    if not byte & 0x80:
                        break
                    shift += 7
                    if shift > 63:
                        raise ValueError(f"{reason}: invalid function starts")
                if delta == 0:
                    break
                address += delta
                function_starts.append(address)
        cursor += size
    return {
        "sections": sections,
        "symbols": symbols,
        "function_starts": function_starts if has_function_starts else None,
    }


def _defined_symbols(parsed):
    count = len(parsed["sections"])
    return [
        symbol
        for symbol in parsed["symbols"]
        if (symbol["type"] & N_TYPE) == N_SECT and 1 <= symbol["sect"] <= count
    ]


def function_range(image, symbol):
    """Return the unique half-open function range of ``symbol`` in ``image``.

    The end is the smallest of the next higher symbol in the same section, the
    next LC_FUNCTION_STARTS entry in the same section and the section end;
    ties keep that order.  Missing, duplicate, cross-section and empty ranges
    are rejected instead of falling back to the nearest symbol.
    """
    require(isinstance(symbol, str) and symbol, "range-invalid: symbol")
    parsed = _parse_macho(image)
    return _range_from_parsed(parsed, symbol)


def _range_from_parsed(parsed, symbol, defined=None):
    """Evaluate one symbol range on an already parsed Mach-O image."""
    if defined is None:
        defined = _defined_symbols(parsed)
    definitions = [item for item in defined if item["name"] == symbol]
    if not definitions:
        raise ValueError("symbol-missing: " + symbol)
    values = {item["value"] for item in definitions}
    if len(values) > 1 or len(definitions) > 1:
        raise ValueError("symbol-ambiguous: " + symbol)
    value = definitions[0]["value"]
    section = next(
        (s for s in parsed["sections"] if s["index"] == definitions[0]["sect"]), None
    )
    if section is None or not (
        section["addr"] <= value < section["addr"] + section["size"]
    ):
        raise ValueError("range-invalid: symbol outside section")
    return _function_range_for_value(parsed, defined, section, definitions[0])


def _function_range_for_value(parsed, defined, section, item):
    """Return the range of one defined symbol using a parsed image."""
    symbol = item["name"]
    value = item["value"]
    aliases = {
        other["name"]
        for other in defined
        if other["value"] == value
        and other["name"] != symbol
        and other["sect"] == item["sect"]
    }
    if aliases:
        raise ValueError("symbol-ambiguous: shared address for " + symbol)
    candidates = []
    next_symbol = [
        other["value"]
        for other in defined
        if other["sect"] == item["sect"]
        and other["value"] > value
        and other["name"] != symbol
    ]
    if next_symbol:
        candidates.append((min(next_symbol), "next-symbol"))
    if parsed["function_starts"] is not None:
        same_section = [
            entry
            for entry in parsed["function_starts"]
            if section["addr"] <= entry < section["addr"] + section["size"]
            and entry > value
        ]
        if same_section:
            candidates.append((min(same_section), "function-starts"))
    candidates.append((section["addr"] + section["size"], "section-end"))
    best = min(entry[0] for entry in candidates)
    order = {"next-symbol": 0, "function-starts": 1, "section-end": 2}
    source = min(
        (entry for entry in candidates if entry[0] == best),
        key=lambda entry: order[entry[1]],
    )[1]
    if best <= value:
        raise ValueError("range-invalid: empty function range")
    return {
        "symbol": symbol,
        "start_rel": value - BASE,
        "end_rel": best - BASE,
        "bound_source": source,
    }


# ------------------------------------------------------ static load sites


def _is_linked_indirect(word):
    if (word & 0xFFFFFC1F) == 0xD63F0000:
        return "blr"
    if (word & 0xFFFFFC1F) in (0xD63F081F, 0xD73F081F):
        return "blraaz"
    if (word & 0xFFFFF800) in (0xD63F0800, 0xD73F0800):
        return "blraa"
    return None


def _sign_extend(value, bits):
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def _adrp_target(word, rel):
    immlo = (word >> 29) & 0x3
    immhi = (word >> 5) & 0x7FFFF
    imm = _sign_extend((immhi << 2) | immlo, 21) << 12
    return ((BASE + rel) & ~0xFFF) + imm


def _adr_target(word, rel):
    immlo = (word >> 29) & 0x3
    immhi = (word >> 5) & 0x7FFFF
    imm = _sign_extend((immhi << 2) | immlo, 21)
    return BASE + rel + imm


def _decode_dest_regs(word):
    """Registers written by one A64 instruction, or an empty set when none."""
    kind = _is_linked_indirect(word)
    if kind in ("blr", "blraa", "blraaz"):
        return {30}
    if (word & 0xFC000000) == 0x94000000:
        return {30}
    op0 = (word >> 25) & 0xF
    rd = word & 0x1F
    if op0 in (8, 9):
        return set() if rd == 31 else {rd}
    if op0 in (10, 11):
        if (word & 0xFFF00000) == 0xD5300000:  # MRS
            return set() if rd == 31 else {rd}
        return set()
    if op0 in (5, 13, 15) or op0 in (4, 6, 7, 12, 14):
        if op0 == 5:
            return set() if rd == 31 else {rd}
        # load/store group
        if (word & 0x3B000000) == 0x18000000:  # literal
            return {rd} if ((word >> 30) & 0x3) in (0, 1) else set()
        if (word & 0x3A000000) == 0x28000000:  # load/store pair
            if (word & 0x00400000) and not (word & 0x04000000):
                return {rd, (word >> 10) & 0x1F}
            return set()
        if (word & 0x3B000000) == 0x39000000 or ((word & 0x3B200000) == 0x38000000):
            if (word & 0x04000000) == 0 and (word & 0x00400000):
                return {rd}
            return set()
        if (word & 0x00400000) and not (word & 0x04000000):
            return {rd}
    return set()


def _ldr_imm64(word):
    """(base_reg, byte_offset) for an unsigned-offset LDR Xt, or None."""
    if (word & 0xFFC00000) != 0xF9400000:
        return None
    return (word >> 5) & 0x1F, ((word >> 10) & 0xFFF) * 8


def _add_imm64(word):
    """(base_reg, immediate) for ADD Xd, Xn, #imm, or None."""
    if (word & 0xFF800000) != 0x91000000:
        return None
    imm = (word >> 10) & 0xFFF
    if (word >> 22) & 1:
        imm <<= 12
    return (word >> 5) & 0x1F, imm


def _mov_reg64(word):
    """Source register for MOV Xd, Xm (ORR Xd, XZR, Xm), or None."""
    if (word & 0xFFE0FFE0) != 0xAA0003E0:
        return None
    return (word >> 16) & 0x1F


def _nearest_def(reg, defs, use_rel):
    best = None
    for rel, word in defs.get(reg) or []:
        if rel < use_rel and (best is None or rel > best[0]):
            best = (rel, word)
    return best


def _resolve_register(reg, defs, data, parsed, use_rel, depth=0):
    """Resolve a register to ('const', VA) or ('mem', VA) before ``use_rel``."""
    if reg == 31:
        return ("const", 0)
    if depth > 16:
        return None
    entry = _nearest_def(reg, defs, use_rel)
    if entry is None:
        return None
    rel, word = entry
    if (word & 0x9F000000) == 0x90000000:  # ADRP
        return ("const", _adrp_target(word, rel))
    if (word & 0x9F000000) == 0x10000000:  # ADR
        return ("const", _adr_target(word, rel))
    add = _add_imm64(word)
    if add is not None:
        base = _resolve_register(add[0], defs, data, parsed, rel, depth + 1)
        if base is not None and base[0] == "const":
            return ("const", base[1] + add[1])
        return None
    mov = _mov_reg64(word)
    if mov is not None:
        return _resolve_register(mov, defs, data, parsed, rel, depth + 1)
    ldr = _ldr_imm64(word)
    if ldr is not None:
        base = _resolve_register(ldr[0], defs, data, parsed, rel, depth + 1)
        if base is not None and base[0] in ("const", "mem"):
            return ("mem", base[1] + ldr[1])
        return None
    if (word & 0xFF000000) == 0x58000000:  # LDR Xt, literal
        imm = _sign_extend((word >> 5) & 0x7FFFF, 19) * 4
        return ("mem", BASE + rel + imm)
    return None


def _read_u64_at(data, parsed, va):
    rel = va - BASE
    if rel < 0:
        return None
    offset = _rel_to_offset(parsed, rel)
    if offset < 0 or offset + 8 > len(data):
        return None
    return struct.unpack_from("<Q", data, offset)[0]


def _prove_load_sites(data, parsed, instructions, candidate, field_offset, context):
    """Prove one linked indirect call targets the AMFI loadModule field."""
    call_rel, _kind, word = candidate
    target_reg = (word >> 5) & 0x1F
    defs = context["defs"]
    entry = _nearest_def(target_reg, defs, call_rel)
    if entry is None:
        return False
    def_rel, def_word = entry
    ldr = _ldr_imm64(def_word)
    if ldr is None:
        return False
    base_reg, offset = ldr
    if offset != field_offset:
        return False
    value = _resolve_register(base_reg, defs, data, parsed, def_rel)
    if value is None:
        return False
    interface_va = BASE + context["interface_rel"]
    if value[0] == "const":
        return value[1] == interface_va
    if value[0] == "mem":
        rel = value[1] - BASE
        if rel in context["interface_sites"]:
            return True
        if rel == context.get("interface_pointer_rel"):
            return True
        loaded = _read_u64_at(data, parsed, value[1])
        return loaded == interface_va
    return False


def static_load_sites(member, collection, ranges):
    """Enumerate every linked indirect call and prove the loadModule source.

    Returns the complete candidate set frozen per build.  Any candidate that
    cannot be proven to load from the AMFI loadModule field refuses the whole
    group; zero candidates refuse with ``callsite-count``.
    """
    require(isinstance(ranges, dict), "range-invalid: ranges")
    outer = ranges.get("outer")
    require(isinstance(outer, dict), "range-invalid: outer range")
    start = outer.get("start_rel")
    end = outer.get("end_rel")
    require(
        isinstance(start, int)
        and isinstance(end, int)
        and not isinstance(start, bool)
        and not isinstance(end, bool)
        and 0 <= start < end
        and start % 4 == 0
        and end % 4 == 0,
        "range-invalid: outer range bounds",
    )
    data = bytes(member) if isinstance(member, (bytes, bytearray)) else None
    require(data is not None, "range-invalid: member bytes")
    require(end <= len(data), "range-invalid: outer range beyond member")
    parsed = _image_layout(data)

    def word_at(rel):
        offset = _rel_to_offset(parsed, rel)
        require(offset + 4 <= len(data), "range-invalid: instruction beyond image")
        return struct.unpack_from("<I", data, offset)[0]

    relocations = ranges.get("relocations")
    require(isinstance(relocations, list), "relocation-invalid: relocations")
    collection_bytes = (
        bytes(collection) if isinstance(collection, (bytes, bytearray)) else b""
    )
    require(collection_bytes, "relocation-invalid: collection bytes")
    module_symbol = ranges.get("module_symbol")
    require(
        isinstance(module_symbol, str) and module_symbol, "relocation-invalid: symbol"
    )
    interface_rel = ranges.get("interface_rel")
    require(
        isinstance(interface_rel, int)
        and not isinstance(interface_rel, bool)
        and interface_rel >= 0,
        "relocation-invalid: interface start",
    )
    selected = []
    for entry in relocations:
        require(isinstance(entry, dict), "relocation-invalid: entry")
        site = entry.get("site_rel")
        target = entry.get("target_rel")
        require(
            isinstance(site, int)
            and isinstance(target, int)
            and not isinstance(site, bool)
            and not isinstance(target, bool)
            and site >= 0
            and target >= 0
            and site % 4 == 0
            and target % 4 == 0
            and target < len(collection_bytes),
            "relocation-invalid: entry bounds",
        )
        if entry.get("symbol") == module_symbol:
            selected.append(entry)
    require(len(selected) == 1, "relocation-invalid: module entry relocation")
    relocation = selected[0]
    module_entry = relocation["target_rel"]
    field_offset = relocation["site_rel"] - interface_rel
    require(field_offset >= 0, "relocation-invalid: field offset")
    imports = ranges.get("imports")
    if imports is not None:
        require(isinstance(imports, dict), "relocation-invalid: imports")
        bound = imports.get(module_symbol)
        if bound is not None:
            require(isinstance(bound, dict), "relocation-invalid: binding")
            names = bound.get("aliases") or []
            require(
                isinstance(names, list) and len({*names, module_symbol}) == 1,
                "symbol-ambiguous: multiple names at module entry",
            )
            require(
                bound.get("offset_rel") == module_entry,
                "relocation-invalid: binding offset",
            )

    instructions = []
    for rel in range(start, end, 4):
        instructions.append((rel, word_at(rel)))
    defs = {}
    for rel, word in instructions:
        for reg in _decode_dest_regs(word):
            defs.setdefault(reg, []).append((rel, word))
    interface_sites = ranges.get("interface_sites")
    interface_sites = (
        set(interface_sites) if isinstance(interface_sites, list) else set()
    )
    interface_pointer_rel = ranges.get("interface_pointer_rel")
    if not (
        isinstance(interface_pointer_rel, int)
        and not isinstance(interface_pointer_rel, bool)
        and interface_pointer_rel >= 0
    ):
        interface_pointer_rel = None
    context = {
        "defs": defs,
        "interface_rel": interface_rel,
        "interface_sites": interface_sites,
        "interface_pointer_rel": interface_pointer_rel,
    }
    raw_sites = []
    for rel, word in instructions:
        kind = _is_linked_indirect(word)
        if kind is not None:
            raw_sites.append((rel, kind, word))
    require(
        raw_sites,
        "callsite-count: no linked indirect call in outer range",
    )
    for candidate in raw_sites:
        ok = _prove_load_sites(
            data, parsed, instructions, candidate, field_offset, context
        )
        if not ok:
            raise ValueError(
                f"callsite-unresolved: indirect call at {candidate[0]:#x} is not "
                "proven to load from the AMFI loadModule field"
            )
    raw_sites.sort(key=lambda item: item[0])
    return_rel_set = {rel + 4 for rel, _k, _w in raw_sites}
    if len(return_rel_set) != len(raw_sites):
        raise ValueError("callsite-unresolved: return points are not distinct")
    shared_targets = set()
    for rel, word in instructions:
        if (word & 0xFC000000) == 0x14000000:  # B imm
            imm = _sign_extend(word & 0x03FFFFFF, 26) * 4
            shared_targets.add(rel + imm)
        elif (word & 0xFF000010) == 0x54000000 or (
            word & 0x7E000000
        ) == 0x34000000:  # B.cond / CBZ / CBNZ
            imm = _sign_extend((word >> 5) & 0x7FFFF, 19) * 4
            shared_targets.add(rel + imm)
        elif (word & 0x7E000000) == 0x36000000:  # TBZ/TBNZ
            imm = _sign_extend((word >> 5) & 0x3FFF, 14) * 4
            shared_targets.add(rel + imm)
    callsites = []
    for index, (rel, _kind, _word) in enumerate(raw_sites, start=1):
        callsites.append(
            {
                "callsite_id": f"cs-{index}",
                "call_rel": rel,
                "return_rel": rel + 4,
                "function_offset": rel - start,
                "return_shared": (rel + 4) in shared_targets,
            }
        )
    callsites_sha256 = canonical_digest(
        {
            "outer_entry": start,
            "outer_end": end,
            "module_entry": module_entry,
            "field_offset": field_offset,
            "callsites": callsites,
        }
    )
    outer_returns = []
    for rel, file_offset in _instruction_words(parsed, data):
        word = struct.unpack_from("<I", data, file_offset)[0]
        if word & 0xFC000000 != 0x94000000:
            continue
        immediate = word & 0x03FFFFFF
        if immediate & 0x02000000:
            immediate -= 0x04000000
        if rel + immediate * 4 == start:
            outer_returns.append(rel + 4)
    outer_returns.sort()
    return {
        "outer_entry": start,
        "module_entry": module_entry,
        "field_offset": field_offset,
        "callsites": callsites,
        "callsites_sha256": callsites_sha256,
        "outer_returns": outer_returns,
    }


def _image_layout(data):
    """Return the parsed Mach-O header when ``data`` is a Mach-O image."""
    try:
        return _parse_macho(data, reason="range-invalid")
    except ValueError:
        return None


def _rel_to_offset(parsed, rel):
    """Map a BASE-relative address to its file offset in ``data``."""
    if parsed is None:
        return rel
    va = BASE + rel
    for section in parsed["sections"]:
        if section["addr"] <= va < section["addr"] + section["size"]:
            return section["offset"] + (va - section["addr"])
    return rel


def _instruction_words(parsed, data):
    """Yield (relative address, file offset) pairs for 4-byte aligned words."""
    if parsed is None:
        for offset in range(0, len(data) - 3, 4):
            yield offset, offset
        return
    for section in parsed["sections"]:
        size = min(section["size"], max(0, len(data) - section["offset"]))
        for index in range(0, size - 3, 4):
            yield section["addr"] - BASE + index, section["offset"] + index


def resolve_rules_from_anchors(probe, anchors, image_sha256=None):
    """Build fault rules from pre-resolved anchor ranges.

    ``anchors`` maps each fault class to its resolved function range
    (``function``, ``start_rel``, ``end_rel``, ``bound_source``).  Kernel
    symbols are resolved from the current member; extension symbols come from
    the fixed cache and are remapped into the collection (BR-3).
    """
    parsed_anchors = _probe_fault_sites(probe)
    require(isinstance(anchors, dict), "range-invalid: anchors")
    rules = []
    for anchor in parsed_anchors:
        found = anchors.get(anchor["name"])
        require(isinstance(found, dict), "range-invalid: anchor range")
        start = found.get("start_rel")
        end = found.get("end_rel")
        function = found.get("function")
        bound_source = found.get("bound_source")
        require(
            isinstance(start, int)
            and isinstance(end, int)
            and not isinstance(start, bool)
            and not isinstance(end, bool)
            and 0 <= start < end
            and isinstance(function, str)
            and function
            and isinstance(bound_source, str)
            and bound_source,
            "range-invalid: anchor range fields",
        )
        require(
            start <= anchor["site_rel"] < end,
            "symbol-ambiguous: anchor outside named function",
        )
        rules.append(
            {
                **anchor,
                "function": function,
                "start_rel": start,
                "end_rel": end,
                "bound_source": bound_source,
                "offset_rel": anchor["site_rel"] - start,
            }
        )
    require(
        len({rule["name"] for rule in rules}) == len(rules),
        "abi-invalid: duplicate fault rule",
    )
    return {
        "image_sha256": image_sha256,
        "rules": rules,
        "by_name": {rule["name"]: rule for rule in rules},
        "abi": _abi_block(probe),
    }


# ----------------------------------------------------------- fault rules


def _text_symbol_names(parsed):
    names = []
    for item in _defined_symbols(parsed):
        segment = parsed["sections"][item["sect"] - 1]["segment"]
        if segment == "__TEXT_EXEC" and item["name"] not in names:
            names.append(item["name"])
    return names


def _function_of(image, site_rel, parsed):
    """Unique function containing the site, resolved through defined symbols."""
    defined = _defined_symbols(parsed)
    sections = {section["index"]: section for section in parsed["sections"]}
    matches = []
    for sect_index, items in _by_section(defined).items():
        section = sections.get(sect_index)
        if section is None or section["segment"] != "__TEXT_EXEC":
            continue
        values = sorted(
            {
                item["value"]
                for item in items
                if section["addr"] <= item["value"] < section["addr"] + section["size"]
            }
        )
        starts = [value for value in values if value - BASE <= site_rel]
        if not starts:
            continue
        value = max(starts)
        for name in {item["name"] for item in items if item["value"] == value}:
            if len([entry for entry in defined if entry["name"] == name]) > 1:
                raise ValueError("symbol-ambiguous: several functions contain site")
        names = {item["name"] for item in items if item["value"] == value}
        if len(names) > 1:
            raise ValueError("symbol-ambiguous: several functions contain site")
        item = next(entry for entry in items if entry["name"] in names)
        found = _function_range_for_value(parsed, defined, section, item)
        if found["start_rel"] <= site_rel < found["end_rel"]:
            matches.append(found)
    if not matches:
        raise ValueError("symbol-missing: no function contains site")
    if len({item["start_rel"] for item in matches}) > 1:
        raise ValueError("symbol-ambiguous: several functions contain site")
    return matches[0]


def _by_section(defined):
    grouped = {}
    for item in defined:
        grouped.setdefault(item["sect"], []).append(item)
    return grouped


def _probe_fault_sites(probe):
    require(isinstance(probe, dict), "abi-invalid: probe")
    sites = probe.get("fault_sites")
    require(isinstance(sites, list) and sites, "abi-invalid: fault sites")
    names = set()
    normalised = []
    for entry in sites:
        require(isinstance(entry, dict), "abi-invalid: fault site")
        name = entry.get("name")
        require(name in FAULT_CLASSES and name not in names, "abi-invalid: fault name")
        names.add(name)
        site_rel = entry.get("site_rel")
        require(
            isinstance(site_rel, int)
            and not isinstance(site_rel, bool)
            and site_rel % 4 == 0,
            "abi-invalid: site offset",
        )
        instruction = entry.get("instruction")
        opcode = int(instruction, 16) if isinstance(instruction, str) else instruction
        require(
            isinstance(opcode, int) and 0 <= opcode <= 0xFFFFFFFF,
            "abi-invalid: instruction",
        )
        esr = entry.get("esr")
        esr = int(esr, 16) if isinstance(esr, str) else esr
        require(isinstance(esr, int) and 0 <= esr <= 0xFFFFFFFF, "abi-invalid: esr")
        access = entry.get("access")
        require(access in ("read", "write"), "abi-invalid: access")
        far_rule = entry.get("far_rule")
        require(far_rule in ("null", "effective"), "abi-invalid: far rule")
        requires = entry.get("requires_events") or []
        require(
            isinstance(requires, list)
            and all(isinstance(item, str) for item in requires),
            "abi-invalid: requires events",
        )
        normalised.append(
            {
                "name": name,
                "symbol": entry.get("symbol"),
                "site_rel": site_rel,
                "instruction": opcode,
                "esr": esr,
                "access": access,
                "far_rule": far_rule,
                "requires_events": list(requires),
            }
        )
    require(names == set(FAULT_CLASSES), "abi-invalid: fault classes incomplete")
    return normalised


def resolve_fault_rules(image, symbols, probe):
    """Resolve published fault anchors to function ranges before any launch."""
    parsed = _parse_macho(image, reason="abi-invalid")
    anchors = _probe_fault_sites(probe)
    require(isinstance(symbols, dict), "abi-invalid: symbols")
    rules = []
    for anchor in anchors:
        symbol = anchor["symbol"]
        if isinstance(symbol, str) and symbol:
            found = function_range(image, symbol)
            require(
                found["start_rel"] <= anchor["site_rel"] < found["end_rel"],
                "symbol-ambiguous: anchor outside named function",
            )
        else:
            found = _function_of(image, anchor["site_rel"], parsed)
        if symbols and found["symbol"] in symbols:
            value = symbols[found["symbol"]]
            require(
                isinstance(value, int)
                and not isinstance(value, bool)
                and value - BASE == found["start_rel"],
                "binding-invalid: symbol table disagrees with range",
            )
        rule = {
            **anchor,
            "function": found["symbol"],
            "start_rel": found["start_rel"],
            "end_rel": found["end_rel"],
            "bound_source": found["bound_source"],
            "offset_rel": anchor["site_rel"] - found["start_rel"],
        }
        rules.append(rule)
    require(
        len({rule["name"] for rule in rules}) == len(rules),
        "abi-invalid: duplicate fault rule",
    )
    return {
        "image_sha256": hashlib.sha256(bytes(image)).hexdigest(),
        "rules": rules,
        "by_name": {rule["name"]: rule for rule in rules},
        "abi": _abi_block(probe),
    }


def _abi_block(probe):
    table = probe.get("error_table")
    require(isinstance(table, dict) and table, "abi-invalid: error table")
    normalised = {}
    for key, value in table.items():
        require(
            isinstance(key, str) and isinstance(value, str), "abi-invalid: error entry"
        )
        normalised[key.lower()] = value
    layout = probe.get("layout")
    layout = DEFAULT_RETURN_LAYOUT if layout is None else layout
    require(isinstance(layout, dict), "abi-invalid: layout")
    cache_types = probe.get("cache_types")
    require(isinstance(cache_types, list), "abi-invalid: cache types")
    return {
        "error_table": normalised,
        "layout": layout,
        "cache_types": list(cache_types),
    }


def abi_for_classify(rules):
    return rules.get("abi") if isinstance(rules, dict) else None


# ------------------------------------------------------- fault attribution


def _load_operand(opcode, regs):
    """Decode an AArch64 load/store immediate; return (base, disp, access) or None."""
    if not isinstance(opcode, int):
        return None
    width = 1 << ((opcode >> 30) & 0x3)
    if ((opcode >> 24) & 0x3F) == 0x39 and ((opcode >> 22) & 0x3) == 1:
        imm12 = (opcode >> 10) & 0xFFF
        index = None
        disp = imm12 << ((opcode >> 30) & 0x3)
    elif (
        ((opcode >> 24) & 0x3F) == 0x38
        and ((opcode >> 22) & 0x3) == 1
        and ((opcode >> 10) & 0x3) == 0
    ):
        imm9 = (opcode >> 12) & 0x1FF
        if imm9 & 0x100:
            imm9 -= 0x200
        index = None
        disp = imm9
    elif (
        ((opcode >> 24) & 0x3F) == 0x38
        and ((opcode >> 22) & 0x3) == 2
        and ((opcode >> 21) & 1) == 1
        and ((opcode >> 16) & 0x1F) == 0x1F
        and ((opcode >> 10) & 0x3F) == 0x30
    ):
        index = 0
        disp = 0
    else:
        return None
    rn = (opcode >> 5) & 0x1F
    base = regs.get(f"X{rn:02d}")
    if not isinstance(base, int):
        return None
    return {
        "base": base,
        "displacement": disp,
        "width": width,
        "index": index,
        "effective": base + disp,
    }


def _esr_class(esr):
    return (esr >> 26) & 0x3F


def _esr_access(esr):
    return "write" if (esr >> 6) & 1 else "read"


def attribute_fault(fault, rules, events=()):
    """Apply the five BR-4 checks to one fault record.

    ``fault`` carries absolute ``elr``/``far`` plus the site ``opcode`` and the
    faulting ``regs``.  ``rules`` is the mapping returned by
    ``resolve_fault_rules`` (or its ``by_name``).  ``events`` is the ordered
    event name list seen before the fault.
    """
    require(isinstance(fault, dict), "fault-invalid")
    require(isinstance(rules, dict), "fault-invalid: rules")
    by_name = rules.get("by_name") if "by_name" in rules else rules
    require(isinstance(by_name, dict), "fault-invalid: rules")
    elr = fault.get("elr")
    esr = fault.get("esr")
    far = fault.get("far")
    opcode = fault.get("opcode")
    regs = fault.get("regs")
    checks = {
        "range": False,
        "instruction": False,
        "esr": False,
        "far": False,
        "order": False,
    }
    result = {
        "category": "other-fault",
        "known_site": False,
        "function": None,
        "bound_source": None,
        "offset_rel": None,
        "function_offset": None,
        "access": None,
        "fault_class": None,
        "checks": checks,
        "reason": None,
    }
    if not isinstance(elr, int) or not isinstance(esr, int) or not isinstance(far, int):
        result["reason"] = "fault-unverified"
        return result
    relative = elr - BASE
    result["offset_rel"] = relative
    result["access"] = _esr_access(esr)
    result["fault_class"] = (
        "data-abort-sync" if _esr_class(esr) in (0x24, 0x25) else "other-class"
    )
    contained = []
    for rule in by_name.values():
        if rule["start_rel"] <= relative < rule["end_rel"]:
            contained.append(rule)
    if not contained:
        result["reason"] = "fault-unverified"
        return result
    rule = contained[0]
    result["function"] = rule["function"]
    result["bound_source"] = rule["bound_source"]
    result["function_offset"] = relative - rule["start_rel"]
    if len(contained) > 1:
        result["reason"] = "fault-unverified"
        return result
    checks["range"] = True
    checks["instruction"] = isinstance(opcode, int) and opcode == rule["instruction"]
    expected_access = _esr_access(rule["esr"])
    checks["esr"] = (
        _esr_class(esr) == _esr_class(rule["esr"])
        and result["access"] == expected_access
        and expected_access == rule["access"]
    )
    operand = _load_operand(opcode, regs) if isinstance(regs, dict) else None
    effective = operand["effective"] if operand is not None else None
    if rule["far_rule"] == "null":
        checks["far"] = far == 0 and (effective is None or effective == far)
    else:
        checks["far"] = effective is not None and effective == far
    events_list = list(events)
    required = rule["requires_events"]
    cursor = -1
    ordered = True
    for name in required:
        try:
            cursor = events_list.index(name, cursor + 1)
        except ValueError:
            ordered = False
            break
    checks["order"] = ordered
    all_checks = all(checks.values())
    known_site = all_checks and relative == rule["site_rel"]
    if known_site:
        result["category"] = rule["name"]
        result["known_site"] = True
    elif not all_checks:
        result["reason"] = "fault-unverified"
    return result


# ------------------------------------------------------- cache container


def parse_cache_container(data, content_origin="unknown"):
    """Parse the attachment container without trusting its contents."""
    record = {
        "length": len(data) if isinstance(data, (bytes, bytearray)) else 0,
        "sha256": hashlib.sha256(bytes(data)).hexdigest()
        if isinstance(data, (bytes, bytearray))
        else None,
        "module_count": None,
        "versions": [],
        "entry_counts": [],
        "status": "unknown",
        "reason": None,
        "content_origin": content_origin,
    }
    if not isinstance(data, (bytes, bytearray)):
        record["reason"] = "table-truncated"
        return record
    data = bytes(data)
    if len(data) < 4:
        record["reason"] = "table-truncated"
        return record
    count = struct.unpack_from("<I", data, 0)[0]
    table_end = 4 + 4 * count
    if table_end > len(data):
        record["reason"] = "table-truncated"
        return record
    offsets = [struct.unpack_from("<I", data, 4 + 4 * i)[0] for i in range(count)]
    previous = table_end - 1
    for offset in offsets:
        if offset < table_end or offset <= previous or offset % 1:
            record["reason"] = "offset-invalid"
            return record
        previous = offset
    versions = []
    entries = []
    for index, start in enumerate(offsets):
        end = offsets[index + 1] if index + 1 < count else len(data)
        if end <= start or start + CACHE_MODULE_HEADER > len(data) or end > len(data):
            record["reason"] = "module-truncated"
            return record
        version, entry_count = struct.unpack_from("<II", data, start)
        size = CACHE_ENTRY_SIZES.get(version)
        if size is None:
            record["reason"] = "version-unknown"
            return record
        if start + CACHE_MODULE_HEADER + entry_count * size > end:
            record["reason"] = "module-truncated"
            return record
        versions.append(version)
        entries.append(entry_count)
    record.update(
        {
            "module_count": count,
            "versions": versions,
            "entry_counts": entries,
            "status": "parsed",
        }
    )
    return record


# --------------------------------------------------------- return codes


def _layout_field(raw, layout, name):
    spec = layout.get(name)
    require(isinstance(spec, dict), "abi-invalid: layout field")
    shift = spec.get("shift")
    bits = spec.get("bits")
    require(
        isinstance(shift, int) and isinstance(bits, int) and 0 < bits <= 32,
        "abi-invalid: layout field",
    )
    return (raw >> shift) & ((1 << bits) - 1)


def decode_return(raw, abi):
    """Decode a raw W0 value keeping the full return word."""
    if not isinstance(raw, int) or isinstance(raw, bool) or not 0 <= raw <= 0xFFFFFFFF:
        return None
    abi = abi if isinstance(abi, dict) else {}
    layout = abi.get("layout") or DEFAULT_RETURN_LAYOUT
    table = abi.get("error_table") or {}
    error = _layout_field(raw, layout, "error")
    return {
        "component": _layout_field(raw, layout, "component"),
        "error": error,
        "uniqueError": _layout_field(raw, layout, "uniqueError"),
        "name": table.get(f"{error:02x}"),
    }


def error_registered(decoded, abi):
    if not isinstance(decoded, dict):
        return False
    error = decoded.get("error")
    if not isinstance(error, int) or error == 0xFF:
        return False
    table = (abi or {}).get("error_table") or {}
    return f"{error:02x}" in table


# -------------------------------------------------------- call closure


def _pair_calls(frames, sites, status, terminal):
    base = status.get("base", BASE)
    candidates = sites.get("callsites")
    candidates = (
        [item for item in candidates if isinstance(item, dict)]
        if isinstance(candidates, list)
        else []
    )
    outer_returns = sites.get("outer_returns")
    outer_returns = outer_returns if isinstance(outer_returns, list) else []
    entry_name = status.get("module_symbol", MODULE_ENTRY_NAME)
    outer_symbol = status.get("outer_symbol", OUTER_SYMBOL)
    observed = status.get("observed_points")
    observed = observed if isinstance(observed, list) else []
    phase = "after-entry" if status.get("entered_kernel") else "before-entry"
    run_id = status.get("run_id")
    conflicts = []
    calls = []
    passes = []
    pending = None
    outer_entered = False
    outer_entry_seq = None
    outer_return_seq = None
    outer_x30 = None
    outer_return_rel = None
    activation = 0

    def is_int(value):
        return isinstance(value, int) and not isinstance(value, bool)

    def frame_rel(frame):
        rel = frame.get("offset_rel")
        return rel if is_int(rel) and rel >= 0 else None

    def note_conflict(reason, index):
        entry = (reason, index)
        if entry not in conflicts:
            conflicts.append(entry)

    for index, frame in enumerate(frames):
        require(isinstance(frame, dict), "frame-invalid")
        name = frame.get("name")
        regs = frame.get("regs") if isinstance(frame.get("regs"), dict) else {}
        frame_phase = frame.get("phase", phase)
        frame_run = frame.get("run_id", run_id)
        if frame_phase != phase or (run_id is not None and frame_run != run_id):
            note_conflict("order-conflict", index)
            continue
        if name == outer_symbol and not outer_entered:
            outer_entered = True
            outer_entry_seq = index
            outer_x30 = regs.get("X30")
            activation += 1
            continue
        if name == OUTER_RETURN_NAME:
            if not outer_entered or outer_return_seq is not None:
                note_conflict("order-conflict", index)
                continue
            outer_return_seq = index
            outer_return_rel = frame_rel(frame)
            if pending is not None and not pending["returned"]:
                pending["after_return_event"] = True
            continue
        if name == entry_name:
            sp = regs.get("SP")
            x30 = regs.get("X30")
            if pending is not None and not pending["returned"]:
                if pending.get("callsite_status") == "missing":
                    pending = None
                elif (
                    pending.get("activation") == activation
                    and is_int(sp)
                    and is_int(pending.get("entry_sp"))
                    and sp == pending["entry_sp"]
                ):
                    pending["after_return_event"] = True
                    pending["closure"] = "evidence-missing"
                    pending["unknown_reason"] = "return-evidence-missing"
                    pending = None
                elif pending.get("callsite_status") == "unlisted":
                    pending = None
                else:
                    note_conflict("order-conflict", index)
                    pending["closure"] = "conflict"
                    pending["conflict_reason"] = "order-conflict"
                    pending = None
            match = None
            callsite_status = "missing"
            if is_int(x30) and is_int(sp):
                rel = x30 - base
                matched = [c for c in candidates if c.get("return_rel") == rel]
                if len(matched) == 1:
                    match = matched[0]
                    callsite_status = "matched"
                else:
                    callsite_status = "unlisted"
                    note_conflict("callsite-unlisted", index)
            call = {
                "name": entry_name,
                "entered": True,
                "returned": False,
                "caller_ok": match is not None,
                "raw_return": None,
                "decoded": None,
                "outcome": "not-called",
                "reject_kind": None,
                "closure": None,
                "callsite_id": match["callsite_id"] if match else None,
                "callsite_status": callsite_status,
                "activation": activation,
                "seq": len(calls),
                "entry_seq": index,
                "return_seq": None,
                "call_rel": match["call_rel"] if match else None,
                "return_rel": match["return_rel"] if match else None,
                "function_offset": match["function_offset"] if match else None,
                "entry_sp": sp if is_int(sp) else None,
                "unknown_reason": None,
                "after_return_event": False,
                "conflict_reason": None,
            }
            if callsite_status == "unlisted":
                call["closure"] = "conflict"
                call["unknown_reason"] = "callsite-unlisted"
                call["conflict_reason"] = "callsite-unlisted"
            elif callsite_status == "missing":
                call["closure"] = "evidence-missing"
                call["unknown_reason"] = "callsite-evidence-missing"
            calls.append(call)
            pending = call
            continue
        if name == MODULE_RETURN_NAME:
            rel = frame_rel(frame)
            matched = [c for c in candidates if c.get("return_rel") == rel]
            cand = matched[0] if len(matched) == 1 else None
            shared = bool(cand is not None and cand.get("return_shared"))
            if pending is None or pending["returned"]:
                if shared:
                    passes.append(index)
                else:
                    note_conflict("order-conflict", index)
                continue
            if pending.get("callsite_status") == "missing":
                pending = None
                continue
            if cand is None:
                note_conflict("order-conflict", index)
                pending["closure"] = "conflict"
                pending["conflict_reason"] = "order-conflict"
                pending = None
                continue
            if pending.get("callsite_id") != cand["callsite_id"]:
                note_conflict("return-conflict", index)
                pending["closure"] = "conflict"
                pending["conflict_reason"] = "return-conflict"
                pending = None
                continue
            ret_sp = regs.get("SP")
            if not (is_int(ret_sp) and ret_sp == pending.get("entry_sp")):
                note_conflict("return-conflict", index)
                pending["closure"] = "conflict"
                pending["conflict_reason"] = "return-conflict"
                pending = None
                continue
            if pending.get("activation") != activation:
                note_conflict("order-conflict", index)
                pending["closure"] = "conflict"
                pending["conflict_reason"] = "order-conflict"
                pending = None
                continue
            pending["returned"] = True
            pending["return_seq"] = index
            pending["closure"] = "returned"
            x0 = regs.get("X00")
            pending["raw_return"] = (x0 & 0xFFFFFFFF) if is_int(x0) else None
            pending["return_x30"] = regs.get("X30")
            pending = None
            continue

    for call in calls:
        if call["closure"] in ("conflict", "returned"):
            continue
        if call["returned"]:
            call["closure"] = "returned"
            continue
        if call["callsite_status"] == "unlisted":
            call["closure"] = "conflict"
            call["unknown_reason"] = "callsite-unlisted"
            continue
        if call["callsite_status"] == "missing":
            call["closure"] = "evidence-missing"
            call["unknown_reason"] = "callsite-evidence-missing"
            continue
        later = [
            frame.get("name")
            for frame in frames[call["entry_seq"] + 1 :]
            if isinstance(frame, dict) and frame.get("name") in RETURN_AFTER_EVENTS
        ]
        if call["after_return_event"] or later:
            call["after_return_event"] = True
            call["closure"] = "evidence-missing"
            call["unknown_reason"] = "return-evidence-missing"
            continue
        conditions = {
            "caller": bool(call["caller_ok"]),
            "observed": all(c.get("return_rel") in observed for c in candidates),
            "no_return_evidence": not call["returned"],
            "stop_inside_call": bool(
                status.get("entered_kernel")
                and terminal
                and not status.get("before_entry_timeout")
            ),
            "trace_complete": bool(
                status.get("finished") is True
                and status.get("trace_complete", True) is True
                and status.get("terminal_record", True) is True
                and not status.get("interrupted")
                and not status.get("early_exit")
            ),
        }
        if all(conditions.values()):
            call["closure"] = "not-returned-proven"
        else:
            call["closure"] = "evidence-missing"
            call["unknown_reason"] = "return-evidence-missing"
    return {
        "calls": calls,
        "conflicts": conflicts,
        "passes": passes,
        "outer_entered": outer_entered,
        "outer_entry_seq": outer_entry_seq,
        "outer_return_seq": outer_return_seq,
        "outer_x30": outer_x30,
        "outer_return_rel": outer_return_rel,
        "outer_returns": outer_returns,
    }


# -------------------------------------------------------- classify_run


def validate_exception_order(frames):
    """Check vector -> handler -> panic order for one exception record.

    ``frames`` is an ordered list of dicts with ``kind`` in ``vector``,
    ``handler`` or ``panic`` and an optional ``run_id``.  Returns None when
    valid, otherwise one of ``order-conflict``, ``handler-missing``,
    ``panic-missing`` or ``run-mismatch``.
    """
    require(isinstance(frames, list), "frame-invalid: exception frames")
    kinds = []
    run_ids = set()
    for frame in frames:
        require(isinstance(frame, dict), "frame-invalid: exception frame")
        kind = frame.get("kind")
        require(kind in ("vector", "handler", "panic"), "frame-invalid: kind")
        kinds.append(kind)
        if frame.get("run_id") is not None:
            run_ids.add(frame["run_id"])
    if len(run_ids) > 1:
        return "run-mismatch"
    if "vector" not in kinds:
        return "order-conflict"
    vector = kinds.index("vector")
    after = kinds[vector + 1 :]
    if "handler" not in after:
        return "order-conflict" if "handler" in kinds else "handler-missing"
    handler = vector + 1 + after.index("handler")
    tail = kinds[handler + 1 :]
    if "panic" not in tail:
        return "order-conflict" if "panic" in kinds else "panic-missing"
    return None


def classify_run(
    frames, fault, panic, sites, status, *, rules=None, abi=None, row=None
):
    """Classify one run from frames, fault, panic, sites and run status.

    Evidence problems never raise: the affected dimension becomes ``unknown``
    with a reason while the rest of the record is kept.
    """
    require(isinstance(frames, list), "frame-invalid: frames")
    require(isinstance(status, dict), "status-invalid")
    require(isinstance(sites, dict), "sites-invalid")
    require(panic is None or isinstance(panic, dict), "panic-invalid")
    require(fault is None or isinstance(fault, dict), "fault-invalid")
    require(
        status.get("phase") in (None, *PHASES),
        "status-invalid: phase",
    )
    phase = "after-entry" if status.get("entered_kernel") else "before-entry"
    base = status.get("base", BASE)
    events = [frame.get("name") for frame in frames if isinstance(frame, dict)]
    abi_block = abi if isinstance(abi, dict) else abi_for_classify(rules)
    unknown_reason = None
    incomplete_reasons = []
    conflict_reasons = []

    # stop classification
    stop = {
        "outcome": "unknown",
        "function": None,
        "offset_rel": None,
        "bound_source": None,
        "opcode": None,
        "esr": None,
        "fault_class": None,
        "access": None,
        "category": "unknown",
        "function_offset": None,
        "known_site": False,
        "source": None,
        "reason": None,
    }
    attributed = None
    vector_indices = [
        index
        for index, name in enumerate(events)
        if isinstance(name, str) and name.startswith("vector-")
    ]
    handled_indices = handled_fault_indices(frames)
    usable_fault = isinstance(fault, dict) and isinstance(fault.get("elr"), int)
    if usable_fault and vector_indices and len(handled_indices) == len(vector_indices):
        # Every exception before the stop was followed by further observation
        # points: the fault was handled and never decides the stop (BR-4).
        usable_fault = False
    if usable_fault:
        elr_rel = fault["elr"] - base
        stop["offset_rel"] = elr_rel
        stop["opcode"] = fault.get("opcode")
        stop["esr"] = fault.get("esr")
        stop["source"] = "fault"
        stop["outcome"] = "exception"
        if isinstance(fault.get("esr"), int):
            stop["access"] = _esr_access(fault["esr"])
            stop["fault_class"] = (
                "data-abort-sync"
                if _esr_class(fault["esr"]) in (0x24, 0x25)
                else "other-class"
            )
        if rules is not None:
            attributed = attribute_fault(
                fault,
                rules,
                events[: _stop_event_index(frames, fault, events)],
            )
            stop["function"] = attributed["function"]
            stop["bound_source"] = attributed["bound_source"]
            stop["function_offset"] = attributed["function_offset"]
            stop["known_site"] = attributed["known_site"]
            stop["category"] = attributed["category"]
            if attributed["access"] is not None:
                stop["access"] = attributed["access"]
            if attributed["fault_class"] is not None:
                stop["fault_class"] = attributed["fault_class"]
            stop["reason"] = attributed["reason"]
    elif panic is None:
        stop["outcome"] = "unknown"

    panic_registered = False
    if isinstance(panic, dict):
        category = panic.get("category")
        format_ok = panic.get("format_ok", True) is True
        entry_ok = panic.get("entry_ok", True) is True
        panic_registered = format_ok and entry_ok and category in GUARD_PANICS
    order_problem = None
    if isinstance(status.get("exception_frames"), list) and status["exception_frames"]:
        order_problem = validate_exception_order(status["exception_frames"])
    if order_problem is not None:
        panic_registered = False
        if usable_fault:
            stop["known_site"] = False
            if stop["category"] in FAULT_CLASSES:
                stop["category"] = "other-fault"
            stop["reason"] = order_problem
    if not usable_fault:
        if panic_registered:
            stop["outcome"] = "rejected"
            stop["category"] = panic["category"]
            stop["function"] = "_panic"
            stop["source"] = "guard-panic"
        elif isinstance(panic, dict):
            stop["outcome"] = "unknown"
            stop["category"] = "unknown"
            stop["reason"] = order_problem or "panic-unregistered"
            stop["source"] = "panic"
        elif status.get("timed_out") is True:
            stop["outcome"] = "timeout"
            stop["category"] = "timeout"
            stop["source"] = "timeout"
            if phase == "before-entry":
                stop["reason"] = "before-entry-timeout"
        elif status.get("early_exit") is True:
            stop["outcome"] = "unknown"
            stop["category"] = "unknown"
            stop["reason"] = "early-exit"
            stop["source"] = "early-exit"
        elif status.get("interrupted") is True or status.get("finished") is not True:
            stop["outcome"] = "unknown"
            stop["category"] = "unknown"
            stop["reason"] = "interrupted"
            stop["source"] = "interrupted"
        else:
            stop["outcome"] = "unknown"
            stop["category"] = "unknown"
            stop["reason"] = "terminal-unknown"
            stop["source"] = "unknown"

    terminal = bool(
        fault is not None
        or panic is not None
        or status.get("timed_out") is True
        or status.get("early_exit") is True
    )
    paired = _pair_calls(frames, sites, status, terminal)
    calls = paired["calls"]
    for item in paired["conflicts"]:
        if item[0] not in conflict_reasons:
            conflict_reasons.append(item[0])

    # decode return codes and derive outcomes
    for call in calls:
        if call["closure"] == "returned":
            decoded = decode_return(call["raw_return"], abi_block)
            call["decoded"] = decoded
            if decoded is None:
                call["outcome"] = "unknown"
                call["unknown_reason"] = "return-value-missing"
                call["reject_kind"] = None
            elif decoded["error"] == 0:
                call["outcome"] = "returned"
                call["reject_kind"] = None
            elif error_registered(decoded, abi_block):
                call["outcome"] = "rejected"
                call["reject_kind"] = "tc-return"
            else:
                call["outcome"] = "unknown"
                call["unknown_reason"] = "unknown-code"
                call["reject_kind"] = None
        elif call["closure"] == "not-returned-proven":
            if stop["outcome"] == "exception":
                call["outcome"] = "exception"
            elif stop["outcome"] == "timeout":
                call["outcome"] = "timeout"
            else:
                call["outcome"] = "unknown"
                call["unknown_reason"] = "stopped-in-call"
        elif call["closure"] == "conflict":
            call["outcome"] = "unknown"
            call["unknown_reason"] = call.get("conflict_reason") or "caller-conflict"
        elif call["closure"] == "evidence-missing":
            call["outcome"] = "unknown"
            call["unknown_reason"] = (
                call.get("unknown_reason") or "return-evidence-missing"
            )

    # load state, outer status and location
    load_state = "not-entered"
    if paired["outer_entered"]:
        load_state = "entered"
    if any(call["entered"] for call in calls):
        load_state = "module-called"
    if any(call["closure"] == "returned" for call in calls):
        load_state = "module-returned"
    outer_status = "not-entered"
    if paired["outer_entered"]:
        outer_status = "unresolved"
        entry_x30 = paired.get("outer_x30")
        entry_rel = (
            entry_x30 - base
            if isinstance(entry_x30, int) and not isinstance(entry_x30, bool)
            else None
        )
        candidates = paired.get("outer_returns") or []
        if entry_rel is not None and entry_rel not in candidates:
            outer_status = "conflict"
            if "return-conflict" not in conflict_reasons:
                conflict_reasons.append("return-conflict")
        elif entry_rel is None:
            outer_status = (
                "not-returned"
                if paired["outer_return_seq"] is None
                and status.get("finished") is True
                and status.get("trace_complete", True) is True
                else "unresolved"
            )
        elif paired["outer_return_seq"] is not None:
            ret_rel = paired.get("outer_return_rel")
            if ret_rel is None or ret_rel != entry_rel:
                outer_status = "conflict"
                if "return-conflict" not in conflict_reasons:
                    conflict_reasons.append("return-conflict")
            elif paired["outer_return_seq"] > (paired.get("outer_entry_seq") or 0):
                outer_status = "returned"
            else:
                outer_status = "conflict"
                if "order-conflict" not in conflict_reasons:
                    conflict_reasons.append("order-conflict")
        elif (
            status.get("finished") is True
            and status.get("trace_complete", True) is True
        ):
            outer_status = "not-returned"
    if outer_status == "returned" and load_state in (
        "not-entered",
        "entered",
        "module-called",
        "module-returned",
    ):
        load_state = "outer-returned"

    location_status = "not-applicable"
    if stop["outcome"] == "exception":
        location_status = "resolved" if stop["function"] is not None else "unresolved"

    # evidence status and reasons
    if (
        stop["outcome"] == "exception"
        and stop["function"] is None
        and unknown_reason is None
    ):
        unknown_reason = "fault-unverified"
    order_reasons = (
        "order-conflict",
        "handler-missing",
        "panic-missing",
        "run-mismatch",
    )
    if stop["reason"] in (
        "panic-unregistered",
        "early-exit",
        "interrupted",
        "terminal-unknown",
        *order_reasons,
    ):
        incomplete_reasons.append(stop["reason"])
    if status.get("trace_limit") is True or status.get("trace_complete") is False:
        incomplete_reasons.append("trace-truncated")
    if (
        status.get("interrupted") is True or status.get("finished") is not True
    ) and "interrupted" not in incomplete_reasons:
        incomplete_reasons.append("interrupted")
    if status.get("early_exit") is True and "early-exit" not in incomplete_reasons:
        incomplete_reasons.append("early-exit")
    entry_timeout = status.get("before_entry_timeout") is True or (
        status.get("timed_out") is True and phase == "before-entry"
    )
    if entry_timeout and "before-entry-timeout" not in incomplete_reasons:
        incomplete_reasons.append("before-entry-timeout")
    if observation_gap(frames) == "observation-gap":
        incomplete_reasons.append("observation-gap")
    if status.get("observer_interference") is True:
        incomplete_reasons.append("observer-interference")
    for call in calls:
        reason = call.get("unknown_reason")
        if call.get("closure") in ("evidence-missing", "returned") and reason in (
            "callsite-evidence-missing",
            "return-evidence-missing",
            "return-value-missing",
            "unknown-code",
        ):
            incomplete_reasons.append(reason)
    private_missing = status.get("private_id_missing")
    private_missing = (
        [str(name) for name in private_missing]
        if isinstance(private_missing, list)
        else []
    )
    for name in private_missing:
        if name not in incomplete_reasons:
            incomplete_reasons.append(name)
    if unknown_reason is None:
        for reason in incomplete_reasons:
            if reason in (
                "callsite-evidence-missing",
                "observation-gap",
                "return-evidence-missing",
                "return-value-missing",
                "unknown-code",
                "stopped-in-call",
                "panic-unregistered",
                "early-exit",
                "interrupted",
                "terminal-unknown",
                "trace-truncated",
                "before-entry-timeout",
                "observer-interference",
                *order_reasons,
            ):
                unknown_reason = reason
                break
    if conflict_reasons:
        evidence_status = "conflict"
    elif incomplete_reasons:
        evidence_status = "incomplete"
    else:
        evidence_status = "complete"

    result = {
        "phase": phase,
        "calls": calls,
        "load_state": load_state,
        "outer_status": outer_status,
        "stop": stop,
        "location_status": location_status,
        "evidence_status": evidence_status,
        "unknown_reason": unknown_reason,
        "conflict_reasons": conflict_reasons,
        "incomplete_reasons": incomplete_reasons,
        "private_id_missing": private_missing,
        "handled_faults": (
            handled_faults(frames)
            if handled_fault_indices(frames)
            else list(status.get("handled_faults") or [])
        ),
        "callsite_pass_events": paired.get("passes") or [],
        "checkpoints": [
            {
                "seq": index,
                "name": frame.get("name"),
                "offset_rel": frame.get("offset_rel"),
            }
            for index, frame in enumerate(frames)
            if isinstance(frame, dict)
        ],
    }
    if isinstance(row, dict):
        result.update(evaluate_row(result, row))
    return result


def _stop_event_index(frames, fault, names):
    """Return the frame count preceding the terminal stop (events before it)."""
    index = len(frames)
    for position, frame in enumerate(frames):
        if isinstance(frame, dict) and frame.get("name") == "_panic":
            index = position
            break
    else:
        stop_seq = None
        if isinstance(fault, dict):
            stop_seq = fault.get("seq")
        if isinstance(stop_seq, int):
            index = stop_seq
    return max(0, index)


# ------------------------------------------------------------ row rules


EXPECTED_GUARDS = (
    "missing-product",
    "missing-manifest-properties",
    "missing-chrp",
    "missing-hash-method",
    "missing-amfi",
    "missing-image4",
    "missing-model",
    "missing-protected-data-access",
)


def stop_matches(expected, stop, load_state):
    require(isinstance(expected, str) and expected, "row-invalid: expected_stop")
    if expected in EXPECTED_GUARDS:
        return stop["outcome"] == "rejected" and stop["category"] == expected
    if expected in FAULT_CLASSES:
        return (
            stop["outcome"] == "exception"
            and stop["category"] == expected
            and stop["known_site"] is True
        )
    if expected == "exception":
        return stop["outcome"] == "exception"
    if expected == "timeout":
        return stop["outcome"] == "timeout"
    if expected == "loadModule 返回后 exception":
        # The paired return may be followed by the outer return before the
        # stop; both load states prove the exception came after the return.
        return stop["outcome"] == "exception" and load_state in (
            "module-returned",
            "outer-returned",
        )
    raise ValueError("row-invalid: expected_stop " + expected)


def evaluate_row(classified, row):
    """Apply the B-1 to B-14 first-hit order and derive row completion."""
    require(isinstance(classified, dict), "run-invalid")
    require(isinstance(row, dict), "row-invalid")
    module_return = row.get("module_return")
    require(
        module_return in ("must-not-return", "must-return", "none"),
        "row-invalid: module_return",
    )
    location = row.get("location")
    require(location in ("required", "optional", "n/a"), "row-invalid: location")
    calls = classified.get("calls") or []
    stop = classified.get("stop") or {}
    evidence_status = classified.get("evidence_status")
    phase = classified.get("phase")
    load_state = classified.get("load_state")
    reasons = classified.get("incomplete_reasons") or []
    conflicts = classified.get("conflict_reasons") or []
    result = {
        "row_complete": False,
        "incomplete_reason": None,
        "completed_by": None,
        "action": "continue",
        "first_hit": None,
    }

    def incomplete(code, reason, action="continue", stop_session=False):
        result.update(
            {
                "row_complete": False,
                "incomplete_reason": reason,
                "completed_by": None,
                "action": action,
                "first_hit": code,
                "stop_session": stop_session,
            }
        )
        return result

    if evidence_status == "conflict" or conflicts:
        reason = conflicts[0] if conflicts else "caller-conflict"
        return incomplete("B-1", reason, action="stop", stop_session=True)
    if "trace-truncated" in reasons:
        return incomplete("B-2", "trace-truncated")
    if "interrupted" in reasons:
        return incomplete("B-2", "interrupted")
    if "before-entry-timeout" in reasons:
        return incomplete("B-3", "before-entry-timeout")
    if "early-exit" in reasons:
        return incomplete("B-3", "early-exit")
    if "observer-interference" in reasons:
        return incomplete("B-2", "observer-interference")
    if any(
        call.get("closure") == "evidence-missing"
        and call.get("unknown_reason") == "callsite-evidence-missing"
        for call in calls
    ):
        return incomplete(
            "B-3a",
            "callsite-evidence-missing",
            action="stop-and-report",
            stop_session=True,
        )
    if "observation-gap" in reasons:
        return incomplete(
            "B-3b",
            "observation-gap",
            action="stop-and-report",
            stop_session=True,
        )
    if any(call.get("closure") == "evidence-missing" for call in calls):
        return incomplete(
            "B-4",
            "return-evidence-missing",
            action="aux-confirm-return",
        )
    if any(
        call.get("closure") == "returned"
        and call.get("unknown_reason") == "return-value-missing"
        for call in calls
    ):
        return incomplete(
            "B-5a",
            "return-value-missing",
            action="stop-and-report",
        )
    if any(
        call.get("closure") == "returned"
        and call.get("unknown_reason") == "unknown-code"
        for call in calls
    ):
        return incomplete("B-5b", "unknown-code", action="stop-and-report")
    # B-6 expectation mismatch
    if any(
        reason
        in (
            "panic-unregistered",
            "order-conflict",
            "handler-missing",
            "panic-missing",
            "run-mismatch",
        )
        for reason in reasons
    ):
        return incomplete("B-6", "expectation-mismatch")
    if "terminal-unknown" in reasons:
        return incomplete("B-6", "expectation-mismatch")
    expectation_ok = True
    if module_return == "must-not-return":
        expectation_ok = bool(calls) and all(
            call.get("closure") == "not-returned-proven" for call in calls
        )
    elif module_return == "must-return":
        expectation_ok = bool(calls) and all(
            call.get("closure") == "returned" for call in calls
        )
    matched = stop_matches(row.get("expected_stop"), stop, load_state)
    if not matched:
        expectation_ok = False
    if not expectation_ok:
        return incomplete("B-6", "expectation-mismatch")
    if (
        stop.get("outcome") == "exception"
        and classified.get("location_status") == "unresolved"
        and location == "required"
    ):
        return incomplete("B-7", "location-unresolved")
    if classified.get("private_id_missing"):
        return incomplete(
            "private-id-missing",
            "private-id-missing",
            action="stop-and-report",
            stop_session=True,
        )
    # B-8 to B-14 completion
    if module_return == "must-not-return":
        code = "B-8"
    elif module_return == "must-return":
        ok = all(
            call.get("closure") == "returned"
            and (call.get("decoded") or {}).get("error") is not None
            for call in calls
        )
        if not ok:
            return incomplete("B-6", "expectation-mismatch")
        success = any((call.get("decoded") or {}).get("error") == 0 for call in calls)
        code = "B-9" if success else "B-10"
    elif stop.get("outcome") == "timeout" and phase == "after-entry":
        code = "B-13"
        if row.get("expected_stop") != "timeout":
            return incomplete("B-6", "expectation-mismatch")
    else:
        code = "B-14"
    result.update(
        {
            "row_complete": True,
            "incomplete_reason": None,
            "completed_by": code,
            "first_hit": code,
            "action": "continue",
            "stop_session": False,
        }
    )
    return result


def run_coverage(run):
    """Coverage categories derived only from coverage_rules."""
    if not isinstance(run, dict):
        return []
    if run.get("matrix") is not True:
        return []
    if run.get("evidence_status") != "complete" or run.get("row_complete") is not True:
        return []
    if run.get("conflict_reasons"):
        return []
    categories = set()
    for call in run.get("calls") or []:
        if call.get("closure") != "returned":
            continue
        decoded = call.get("decoded")
        error = decoded.get("error") if isinstance(decoded, dict) else None
        if error == 0:
            categories.add("returned")
        elif (
            isinstance(error, int) and error != 0xFF and decoded.get("name") is not None
        ):
            categories.add("rejected")
    stop = run.get("stop") or {}
    if stop.get("outcome") == "rejected":
        categories.add("rejected")
    if stop.get("outcome") == "exception":
        categories.add("exception")
    if stop.get("outcome") == "timeout" and run.get("phase") == "after-entry":
        categories.add("timeout")
    return [name for name in COVERAGE_CATEGORIES if name in categories]


def coverage_sources(run):
    """Which sources produced the rejected class (tc-return and/or guard-panic)."""
    sources = set()
    for call in run.get("calls") or []:
        if call.get("closure") == "returned" and call.get("reject_kind") == "tc-return":
            sources.add("tc-return")
    stop = run.get("stop") or {}
    if stop.get("outcome") == "rejected":
        sources.add("guard-panic")
    return sorted(sources)


def coverage_missing(categories):
    return [name for name in COVERAGE_CATEGORIES if name not in categories]


def coverage(run):
    """Public helper: the coverage category set of one run record."""
    return run_coverage(run)


# ------------------------------------------------- comparison material


def stable_projection(run):
    require(isinstance(run, dict), "run-invalid")
    calls = []
    for call in run.get("calls") or []:
        decoded = call.get("decoded") if isinstance(call.get("decoded"), dict) else None
        calls.append(
            {
                "entered": call.get("entered"),
                "returned": call.get("returned"),
                "caller_ok": call.get("caller_ok"),
                "closure": call.get("closure"),
                "outcome": call.get("outcome"),
                "reject_kind": call.get("reject_kind"),
                "raw_return": call.get("raw_return"),
                "error": decoded.get("error") if decoded else None,
                "callsite_id": call.get("callsite_id"),
                "callsite_status": call.get("callsite_status"),
                "activation": call.get("activation"),
            }
        )
    checkpoints = []
    for item in run.get("checkpoints") or []:
        if isinstance(item, dict):
            checkpoints.append(
                {"name": item.get("name"), "offset_rel": item.get("offset_rel")}
            )
    stop = run.get("stop") or {}
    stop_projection = {
        "outcome": stop.get("outcome"),
        "function": stop.get("function"),
        "function_offset": stop.get("function_offset"),
        "offset_rel": stop.get("offset_rel"),
        "category": stop.get("category"),
        "fault_class": stop.get("fault_class"),
        "access": stop.get("access"),
        "known_site": stop.get("known_site"),
        "bound_source": stop.get("bound_source"),
    }
    return {
        "checkpoints": checkpoints,
        "calls": calls,
        "load_state": run.get("load_state"),
        "outer_status": run.get("outer_status"),
        "stop": stop_projection,
        "phase": run.get("phase"),
        "location_status": run.get("location_status"),
        "evidence_status": run.get("evidence_status"),
    }


def stable_sha256(run):
    """Recompute the stable digest from the record instead of trusting it."""
    return canonical_digest(stable_projection(run))


def input_fingerprint(run):
    """Canonical digest of the run inputs that must match across sessions."""
    require(isinstance(run, dict), "run-invalid")
    bundle = run.get("bundle") if isinstance(run.get("bundle"), dict) else {}
    return canonical_digest(
        {
            "project_base_sha": run.get("project_base_sha"),
            "experiment_commit": run.get("experiment_commit"),
            "row_spec_sha256": run.get("row_spec_sha256"),
            "matrix_sha256": run.get("matrix_sha256"),
            "callsites_sha256": run.get("callsites_sha256"),
            "observation_sha256": run.get("observation_sha256"),
            "bundle": {
                "role": bundle.get("role"),
                "member_sha256": bundle.get("member_sha256"),
                "collection_sha256": bundle.get("collection_sha256"),
                "manifest_sha256": bundle.get("manifest_sha256"),
            },
            "observer": run.get("observer"),
            "actual_spec": run.get("actual_spec"),
            "limits": run.get("limits"),
            "environment": run.get("environment_digest"),
        }
    )


def _checkpoints_prefix(short, long):
    if len(short) > len(long):
        return False
    for left, right in zip(short, long, strict=False):
        if (left.get("name"), left.get("offset_rel")) != (
            right.get("name"),
            right.get("offset_rel"),
        ):
            return False
    return True


def _normalised_stop_field(stop):
    projection = stable_projection({"stop": stop})["stop"]
    return projection


def compare(matrix, session_a, session_b):
    """Compare two independent sessions against the frozen matrix."""
    require(
        isinstance(session_a, dict) and isinstance(session_b, dict), "session-invalid"
    )
    report = {
        "schema_version": SCHEMA_VERSION,
        "kind": "repeat_report",
        "matrix_id": None,
        "matrix_sha256": None,
        "sessions": [session_a.get("session_id"), session_b.get("session_id")],
        "superseded_sessions": [],
        "integrity": {"matrix_valid": False, "problems": []},
        "independent": False,
        "fingerprints": {},
        "items": [],
        "coverage": {},
        "coverage_missing": {},
        "excluded": [],
        "differences": [],
        "verdict": "invalid-matrix",
        "exit_code": 5,
    }
    problems = []

    def invalid(reason):
        problems.append(reason)

    rows = None
    expected_digest = None
    if not isinstance(matrix, dict):
        invalid("matrix-missing")
    else:
        rows = matrix.get("rows")
        if not isinstance(rows, list) or not rows:
            invalid("matrix-rows-missing")
        else:
            try:
                expected_digest = matrix_digest(matrix)
            except ValueError:
                expected_digest = None
                invalid("matrix-rows-invalid")
            if matrix.get("matrix_sha256") != expected_digest:
                invalid("matrix-digest-mismatch")
        report["matrix_id"] = matrix.get("matrix_id")
        report["matrix_sha256"] = expected_digest
    row_map = {}
    if isinstance(rows, list):
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("row_id"), str):
                invalid("matrix-row-invalid")
                continue
            if row["row_id"] in row_map:
                invalid("matrix-row-duplicate")
                continue
            row_map[row["row_id"]] = row
    expected_ids = set(row_map)
    for session in (session_a, session_b):
        if session.get("matrix_sha256") != expected_digest:
            invalid("session-matrix-digest-mismatch")
    for session in (session_a, session_b):
        runs = session.get("runs")
        if not isinstance(runs, list):
            invalid("session-runs-missing")
            continue
        seen = set()
        for run in runs:
            if not isinstance(run, dict):
                invalid("run-invalid")
                continue
            row_id = run.get("row_id")
            if run.get("matrix") is not True:
                invalid("non-matrix-run")
                continue
            if not isinstance(row_id, str) or row_id not in row_map:
                invalid("unknown-row")
                continue
            if row_id in seen:
                invalid("duplicate-row")
                continue
            seen.add(row_id)
            row = row_map[row_id]
            if row.get("row_spec_sha256") != row_spec_digest(row):
                invalid("row-spec-digest-mismatch")
            if run.get("row_spec_sha256") != row.get("row_spec_sha256"):
                invalid("row-spec-digest-mismatch")
            actual = run.get("actual_spec")
            if not isinstance(actual, dict) or not _spec_matches(row, actual):
                invalid("actual-spec-mismatch")
            if run.get("matrix_sha256") != expected_digest:
                invalid("run-matrix-digest-mismatch")
    report["integrity"] = {"matrix_valid": not problems, "problems": problems}
    if session_a.get("session_id") == session_b.get("session_id"):
        report["integrity"]["problems"].append("session-id-duplicate")
        report["integrity"]["matrix_valid"] = False
        invalid("session-id-duplicate")
    if problems:
        report["verdict"] = "invalid-matrix"
        report["exit_code"] = 5
        return report

    # per-row presence and completeness
    rows_a = _rows_by_id(session_a)
    rows_b = _rows_by_id(session_b)
    missing = []
    incomplete = []
    items = []
    ordered_ids = sorted(expected_ids)
    for row_id in ordered_ids:
        left = rows_a.get(row_id)
        right = rows_b.get(row_id)
        item = {
            "row_id": row_id,
            "a": None if left is None else {"run_id": left.get("run_id")},
            "b": None if right is None else {"run_id": right.get("run_id")},
            "row_complete": [
                bool(left and left.get("row_complete") is True),
                bool(right and right.get("row_complete") is True),
            ],
            "coverage": [
                run_coverage(left) if left else [],
                run_coverage(right) if right else [],
            ],
            "consistent": False,
        }
        items.append(item)
        if left is None or right is None:
            missing.append(row_id)
        elif (
            left.get("row_complete") is not True
            or right.get("row_complete") is not True
        ):
            incomplete.append(row_id)
    report["items"] = items
    if missing or incomplete:
        report["verdict"] = "insufficient"
        report["exit_code"] = 4
        report["differences"] = [
            {"kind": "missing", "rows": missing},
            {"kind": "incomplete", "rows": incomplete},
        ]
        return report

    # independence across all runs of both sessions
    keys = ("run_id", "process_launch_id", "seed_sha256", "trace_sha256")
    observed = {key: [] for key in keys}
    independent = True
    if session_a.get("session_id") == session_b.get("session_id"):
        independent = False
    for session in (session_a, session_b):
        for run in session.get("runs") or []:
            private = run.get("private") if isinstance(run.get("private"), dict) else {}
            observed["run_id"].append(run.get("run_id"))
            observed["process_launch_id"].append(private.get("process_launch_id"))
            observed["seed_sha256"].append(private.get("seed_sha256"))
            observed["trace_sha256"].append(private.get("trace_sha256"))
    report["independent"] = independent
    for key in keys:
        values = observed[key]
        blank = any(not isinstance(value, str) or not value for value in values)
        if blank or len(set(values)) != len(values):
            independent = False
    report["independent"] = independent
    if not independent:
        report["differences"] = [{"kind": "not-independent"}]
        report["verdict"] = "not-independent"
        report["exit_code"] = 5
        return report

    # coverage per session (reported for every later verdict as well)
    for session, rows in ((session_a, rows_a), (session_b, rows_b)):
        categories = set()
        sources = set()
        for row_id in ordered_ids:
            run = rows.get(row_id)
            if run is None:
                continue
            categories.update(run_coverage(run))
            sources.update(coverage_sources(run))
        ordered = [name for name in COVERAGE_CATEGORIES if name in categories]
        report["coverage"][session["session_id"]] = {
            "categories": ordered,
            "sources": sorted(sources),
            "tc_return": "observed" if "tc-return" in sources else "not-observed",
        }
        report["coverage_missing"][session["session_id"]] = coverage_missing(ordered)

    # per-row comparability
    for item in items:
        row_id = item["row_id"]
        left, right = rows_a[row_id], rows_b[row_id]
        fp_left, fp_right = input_fingerprint(left), input_fingerprint(right)
        report["fingerprints"][row_id] = {
            "a": fp_left,
            "b": fp_right,
            "match": fp_left == fp_right,
        }
    differing = [
        row_id
        for row_id, entry in report["fingerprints"].items()
        if entry["match"] is False
    ]
    if differing:
        report["differences"] = [{"kind": "not-comparable", "rows": differing}]
        report["verdict"] = "not-comparable"
        report["exit_code"] = 5
        return report

    # per-row stable comparison
    divergent_rows = []
    for item in items:
        row_id = item["row_id"]
        left, right = rows_a[row_id], rows_b[row_id]
        projection_left = stable_projection(left)
        projection_right = stable_projection(right)
        timeout_row = (left.get("stop") or {}).get("outcome") == "timeout" or (
            right.get("stop") or {}
        ).get("outcome") == "timeout"
        if projection_left == projection_right:
            item["consistent"] = True
            continue
        if timeout_row:
            points_left = projection_left["checkpoints"]
            points_right = projection_right["checkpoints"]
            shorter, longer = (
                (points_left, points_right)
                if len(points_left) <= len(points_right)
                else (points_right, points_left)
            )
            if _checkpoints_prefix(shorter, longer):
                stripped_left = {**projection_left, "checkpoints": []}
                stripped_right = {**projection_right, "checkpoints": []}
                report["excluded"].append(
                    {
                        "row_id": row_id,
                        "field": "checkpoints",
                        "lengths": [len(points_left), len(points_right)],
                        "difference": len(longer) - len(shorter),
                    }
                )
                if stripped_left == stripped_right:
                    item["consistent"] = True
                    continue
        item["consistent"] = False
        divergent_rows.append(row_id)
        report["differences"].append({"kind": "divergent", "row": row_id})
    if divergent_rows:
        report["verdict"] = "divergent"
        report["exit_code"] = 5
        return report

    missing_any = any(report["coverage_missing"].values())
    if missing_any:
        report["verdict"] = "coverage-insufficient"
        report["exit_code"] = 4
        return report
    report["verdict"] = "repeatable"
    report["exit_code"] = 0
    return report


def _spec_matches(row, actual):
    fields = (
        "row_id",
        "bundle_role",
        "stage",
        "observer",
        "limits",
        "module_return",
        "callsites_sha256",
        "observation_sha256",
        "required",
        "expected_stop",
        "location",
    )
    for field in fields:
        if actual.get(field) != row.get(field):
            return False
    return True


def _rows_by_id(session):
    rows = {}
    for run in session.get("runs") or []:
        if isinstance(run, dict) and run.get("matrix") is True:
            row_id = run.get("row_id")
            if isinstance(row_id, str) and row_id not in rows:
                rows[row_id] = run
    return rows
