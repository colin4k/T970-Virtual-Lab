"""Cross-check 25F71 against two local links. Never emit or load a fileset."""

import argparse
import json
from pathlib import Path

import extension_audit as audit
from inventory import HERE, require
from tools.xnu import macos265 as os26
from tools.xnu.fetch_kc import pinned

BASE = HERE / "reports/extensions-0.20/audit.json"
BASE_SHA = "c3b44ca2ba186ec5ffc9fecb74bbdc183fa1f69a2cbc46ae7654ac12c3391728"


def check_record(key, doc, link, header):
    fields = doc["interfaces"]
    pairs = doc["bindings"]
    require(
        doc["ipsw_build"] == os26.BUILD
        and doc["member"] == "kernelcache.release." + key
        and doc["cache_sha256"] == os26.CACHES[key][-1]
        and doc["local_sha256"] == link["control_sha256"]
        and doc["apple_xnu"] == doc["local_profile_xnu"] == os26.XNU
        and doc["apple_darwin"] == "25.5.0"
        and doc["reader_commit"] == audit.READER,
        "inconsistent release or kernel",
    )
    require(
        fields["local_clang"] == header
        and fields["image4_version"] == header["image4_version"]
        and fields["trust_cache_version"] == header["trust_cache_version"]
        and fields["entitlements_version_at_local_offset"]
        == header["entitlements_version"]
        and not fields["entitlements_field_is_fixup"]
        and fields["adjust_context_field_is_fixup"]
        and fields["amfi_initializer_matches_profile"] is None,
        "inconsistent interface samples",
    )
    require(
        pairs["name_matches"] == pairs["kernel_targets"] > 0
        and not pairs["unmatched"]
        and not doc["abi_verified"]
        and not doc["extensions_loaded"],
        "unexpected binding or runtime claim",
    )


def inspect_cache(reader, planner, native, path, doc, header, old_missing):
    raw = pinned(path, doc["cache_sha256"])
    cache = reader.Image(raw)
    require(
        cache.kind == 12 and len(cache.entries) == doc["fileset_entries"],
        "wrong fileset",
    )
    records, bundles, images, apple = audit.components(reader, cache)
    require(
        len(records) == doc["prelink_records"]
        and list(bundles) == [e["id"] for e in doc["dependency_order"]],
        "different closure",
    )
    fixups = cache.fixups()
    observed = audit.interfaces(header, images, fixups, None)
    require(
        all(doc["interfaces"][k] == v for k, v in observed.items()), "interface drift"
    )
    aliases = set()
    pairs = audit.bindings(
        reader, cache, apple, native, images, fixups, referenced=aliases
    )
    require(pairs == doc["bindings"], "chained link changes binding results")
    cache_page = planner.detect_page_size(cache)
    auto = planner.Layout(cache, native, set(bundles))
    explicit = planner.Layout(cache, native, set(bundles), page_size=cache_page)
    # Both constructors call validate(). Compare actual spans, not only counts.
    segments = [s["name"] for s in native.segments if s["size"]]
    changed = [
        s
        for s in segments
        if (auto.placements[s], auto.end(s))
        != (explicit.placements[s], explicit.end(s))
    ]
    return {
        "fileset_entries": len(cache.entries),
        "cache_bytes": len(cache.data),
        "dependencies_including_roots": len(bundles),
        "executables": len(images),
        "kernel_targets_matched": pairs["name_matches"],
        "old_unmatched_names_still_referenced": sorted(old_missing & aliases),
        "auto_layout_bytes": auto.page_size,
        "collection_layout_bytes": explicit.page_size,
        "nonempty_native_segments": len(segments),
        "changed_spans": changed,
        "both_layouts_valid": True,
    }, aliases


def compare(reports, caches, chained, prelink):
    old = json.loads(pinned(BASE, BASE_SHA))
    header = old["interfaces"]["local_clang"]
    missing = {name for row in old["bindings"]["unmatched"] for name in row["symbols"]}
    link = json.loads((reports / "link.json").read_text())
    require(
        link["threaded_relink_identical"]
        and link["undefined_symbols"] == 0
        and not link["chained_boot_verified"],
        "bad control",
    )
    rows = {}
    references = []
    with audit.reader_context(prelink, placement=True) as (reader, planner):
        native = reader.Image(pinned(chained, link["chained_sha256"]))
        require(native.kind == 2, "expected standalone kernel")
        fixups = len(native.fixups())
        split = sum(1 for _ in planner.split_references(native))
        require(fixups and split, "incomplete link metadata")
        for key in os26.CACHES:
            doc = json.loads((reports / (key + ".json")).read_text())
            check_record(key, doc, link, header)
            rows[key], names = inspect_cache(
                reader,
                planner,
                native,
                caches / key / "kernelcache.decompressed",
                doc,
                header,
                missing,
            )
            references.append(names)
    return {
        "build": os26.BUILD,
        "xnu": os26.XNU,
        "chained_sha256": link["chained_sha256"],
        "native_fixups": fixups,
        "native_split_references": split,
        "prior_unmatched_names": len(missing),
        "same_referenced_aliases": all(x == references[0] for x in references),
        "candidates": rows,
        "abi_verified": False,
        "fileset_emitted": False,
        "extensions_loaded": False,
        "boot_verified": False,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("reports", "caches", "chained", "prelink", "json"):
        parser.add_argument("--" + key, required=True, type=Path)
    a = parser.parse_args()
    result = compare(a.reports, a.caches, a.chained, a.prelink)
    with a.json.open("x") as stream:
        stream.write(json.dumps(result, indent=2) + "\n")
