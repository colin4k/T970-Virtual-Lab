"""Read-only comparison of the pinned macOS collection with a local XNU build.

Use only a trusted lab build directory. The ABI probe reuses its Clang flags.
No extension is emitted, loaded or modified.
"""

import argparse
import hashlib
import json
import os
import plistlib
import re
import struct
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

from inventory import require
from tools.xnu.fetch_kc import pinned, profile
from tools.xnu.verify_provider import TARGET

IMAGE4 = "com.apple.security.AppleImage4"
AMFI = "com.apple.driver.AppleMobileFileIntegrity"
READER = "0ac4483f0ae82dda136c6fb831e43ddeb7924c30"
PINS = {
    "kc_image.py": "fb7a8bab0ed57a1c74ebe44476b518017d1d040031241e85abdb198c851f59dc",
    "fileset_names.py": "6c6bd6cdf8f4029c13afb8c116d8069fbd8ed8f408ef66dec0b90b51fdc3da80",
}
PROBE = """
#include <libkern/amfi/amfi.h>
#include <libkern/img4/interface.h>
const unsigned int probe[] = {
 IMG4_INTERFACE_VERSION, KERN_AMFI_INTERFACE_VERSION, TRUST_CACHE_INTERFACE_VERSION,
 OSENTITLEMENTS_INTERFACE_VERSION, __builtin_offsetof(amfi_t, TrustCache.version),
 __builtin_offsetof(amfi_t, OSEntitlements.version), sizeof(amfi_t),
 __builtin_offsetof(amfi_t, OSEntitlements.adjustContext)
};
"""
FIELDS = (
    "image4_version",
    "amfi_header_version",
    "trust_cache_version",
    "entitlements_version",
    "trust_cache_offset",
    "entitlements_offset",
    "amfi_bytes",
    "adjust_context_offset",
)


def readers(folder):
    # Import only these verified XnuPrelink readers, never the emitter.
    with tempfile.TemporaryDirectory() as temp:
        for name, sha in PINS.items():
            (Path(temp) / name).write_bytes(pinned(folder / name, sha))
        require(
            not ({"kc_image", "fileset_names"} & sys.modules.keys()),
            "unexpected preloaded reader",
        )
        sys.path.insert(0, temp)
        try:
            import fileset_names

            return fileset_names
        finally:
            sys.path.pop(0)
            for name in ("kc_image", "fileset_names"):
                sys.modules.pop(name, None)


def layout(work, unit):
    require(unit in ("ubc_subr", "kern_trustcache"), "unknown ABI consumer")
    obj = work / "ios-obj-kernel" / TARGET / "bsd/DEVELOPMENT"
    record = json.loads((obj / f"{unit}.o.json").read_text().strip().rstrip(","))
    args = record["arguments"]
    require(
        Path(args[0]).resolve() == (work / "local/llvm/bin/clang").resolve()
        and record["directory"] == str(obj)
        and args.count("-o") == 1
        and record["file"] == str(work / f"xnu-kernel/bsd/kern/{unit}.c")
        and "-fptrauth-function-pointer-type-discrimination" in args,
        "expected the local arm64e trust cache compile record",
    )
    args[args.index(record["file"])] = "-"
    args[args.index("-o") + 1] = "-"
    env = os.environ.copy()
    for key in ("CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH"):
        env.pop(key, None)
    result = subprocess.run(
        [*args, "-S", "-emit-llvm"],
        env=env,
        cwd=obj,
        input=PROBE,
        check=False,
        capture_output=True,
        text=True,
    )
    require(result.returncode == 0, "compiler probe failed: " + result.stderr[-450:])
    lines = [line for line in result.stdout.splitlines() if line.startswith("@probe =")]
    require(
        len(lines) == 1 and 'target triple = "arm64e-apple-ios' in result.stdout,
        "missing arm64e probe",
    )
    return dict(zip(FIELDS, map(int, re.findall(r"i32 (\d+)", lines[0])), strict=True))


def closure(records):
    table = {e["CFBundleIdentifier"]: e for e in records}
    require(len(table) == len(records), "duplicate bundle identifier")
    ordered = {}
    active = set()

    def visit(name):
        require(name in table, "missing dependency " + name)
        require(name not in active, "cyclic dependency " + name)
        if name in ordered:
            return
        active.add(name)
        for dep in sorted(table[name].get("OSBundleLibraries") or {}):
            visit(dep)
        active.remove(name)
        ordered[name] = table[name]

    for name in [IMAGE4, AMFI]:
        visit(name)
    return ordered


def address(image, name):
    hits = [va for va, names in image.symbols().items() if name in names]
    require(len(hits) == 1, "missing or ambiguous symbol " + name)
    return hits[0]


def field(image, fixups, at):
    # A relocation at a scalar offset is a layout conflict. Never interpret
    # pointer encoding bits as a version number.
    require(
        at % 4 == 0 and image.section(at)["name"] == "__const",
        "unexpected field location",
    )
    if at in fixups or at - 4 in fixups:
        return None
    return struct.unpack("<I", image.read(at, 4))[0]


def interfaces(native, imgs, fixups, early):
    image4, amfi = imgs[IMAGE4], imgs[AMFI]
    table = address(amfi, "_AMFI")
    init = address(amfi, "_amfi_register_mac_policy")
    require(early == f"{AMFI}={init:#x}", "profile initializer does not match AMFI")
    img = field(image4, fixups, address(image4, "___interface"))
    trust = field(amfi, fixups, table + native["trust_cache_offset"])
    ent = field(amfi, fixups, table + native["entitlements_offset"])
    advertised = field(amfi, fixups, address(amfi, "__ZL26trustCacheInterfaceVersion"))
    require(
        advertised is not None and trust == advertised,
        "inconsistent TrustCache version",
    )
    return {
        "local_clang": native,
        "amfi_initializer_matches_profile": True,
        "image4_version": img,
        "image4_version_equal": img == native["image4_version"],
        "trust_cache_version": trust,
        "trust_cache_version_equal": trust == native["trust_cache_version"],
        "adjust_context_field_is_fixup": table + native["adjust_context_offset"]
        in fixups,
        "entitlements_field_is_fixup": ent is None,
        "entitlements_version_at_local_offset": ent,
    }


def bindings(reader, cache, apple, local, images, fixups):
    # Limit the comparison to kernel references originating in this closure.
    ranges = apple.mapped()
    owner = reader.owner_of(cache, cache.data)
    refs = defaultdict(set)
    for site, record in fixups.items():
        target = record[0]
        if any(lo <= target < hi for lo, hi in ranges):
            name = owner(site)
            if name in images:
                refs[target].add(name)
    symbols = apple.symbols()
    definitions = reader.external_definitions(local)
    require(refs and definitions, "empty symbol comparison")
    unmatched = []
    for target, names in refs.items():
        aliases = sorted(symbols.get(target, ()))
        matches = {definitions[s] for s in aliases if s in definitions}
        if len(matches) != 1:
            unmatched.append(
                {
                    "symbols": aliases,
                    "required_by": sorted(names),
                    "reason": "ambiguous" if matches else "missing",
                }
            )
    return {
        "kernel_targets": len(refs),
        "name_matches": len(refs) - len(unmatched),
        "unmatched": sorted(unmatched, key=lambda row: row["symbols"]),
    }


def audit(work, cache_path, prelink, kernel):
    target = profile(work / "core")
    cfg = target["kernel"]["prelink"]
    raw = pinned(cache_path, cfg["kernelcache_sha256"])
    reader = readers(prelink)
    cache = reader.Image(raw)
    binary = kernel.read_bytes()
    local = reader.Image(binary)
    require(
        cache.kind == 12
        and local.kind == 2
        and struct.unpack_from("<I", binary, 8)[0] == 0x80000002,
        "expected fileset and arm64e standalone kernel",
    )
    segment = next(s for s in cache.segments if s["name"] == "__PRELINK_INFO")
    records = plistlib.loads(
        cache.read(segment["va"], segment["filesize"]).split(b"\0", 1)[0]
    )["_PrelinkInfoDictionary"]
    bundles = closure(records)
    images = {}
    for name, record in bundles.items():
        if name in cache.entries:
            images[name] = reader.Image(raw, cache.entries[name][1])
        else:
            require(record.get("OSKernelResource") is True, "absent executable " + name)
    apple = reader.Image(raw, cache.entries["com.apple.kernel"][1])
    fixups = cache.fixups()
    header = layout(work, "kern_trustcache")
    require(header == layout(work, "ubc_subr"), "local consumers disagree on AMFI ABI")
    versions = interfaces(header, images, fixups, cfg["early_security_init"])
    versions["compiler_probes"] = ["kern_trustcache", "ubc_subr"]
    pairs = bindings(reader, cache, apple, local, images, fixups)
    release = re.search(
        rb"Darwin Kernel Version ([0-9.]+):[^\0]{0,160}xnu-([0-9.]+)~", raw
    )
    require(release is not None, "unidentified Apple kernel")
    section = next(
        s
        for s in local.sections
        if s["segment"] == "__PRELINK_INFO" and s["name"] == "__info"
    )
    return {
        "ipsw_build": target["ipsw"]["build"],
        "cache_sha256": cfg["kernelcache_sha256"],
        "cache_bytes": len(raw),
        "fileset_entries": len(cache.entries),
        "prelink_records": len(records),
        "reader_commit": READER,
        "apple_xnu": release[2].decode(),
        "apple_darwin": release[1].decode(),
        "local_sha256": hashlib.sha256(binary).hexdigest(),
        "local_prelink_info_bytes": section["size"],
        "local_profile_xnu": target["os"]["xnu_version"],
        "dependency_order": [
            {
                "id": name,
                "version": row["CFBundleVersion"],
                "executable": name in images,
                "security_extension": row.get("AppleSecurityExtension", False),
                "requires": dict(sorted((row.get("OSBundleLibraries") or {}).items())),
            }
            for name, row in bundles.items()
        ],
        "interfaces": versions,
        "bindings": pairs,
        "abi_verified": False,
        "extensions_loaded": False,
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ["work", "cache", "prelink", "kernel", "json"]:
        p.add_argument("--" + name, required=True, type=Path)
    a = p.parse_args()
    require(not a.json.exists(), "use a new report path")
    report = audit(a.work.resolve(), a.cache, a.prelink, a.kernel)
    with a.json.open("x") as out:
        out.write(json.dumps(report, indent=2) + "\n")
    print("Unmatched targets", len(report["bindings"]["unmatched"]))
    print(
        "Entitlements version offset contains a pointer",
        report["interfaces"]["entitlements_field_is_fixup"],
    )
