"""A metadata replay and a read-only first-block projection. Neither is flashable."""

import hashlib
import struct

from inventory import BLOCK, require


def plan(layout, images):
    items, mapped, warnings, errors = [], {}, [], []
    for img in images:
        name = img["name"]
        hits = [r for r in layout["rows"] if r["flash_file"] == name]
        require(hits, "no PIT match: " + name)
        ids = [r["identifier"] for r in hits]
        partition = hits[0]["partition"]
        sizes = {r["block_count"] * BLOCK for r in hits}
        require(
            len(sizes) == 1 and all(r["partition"] == partition for r in hits),
            "ambiguous layout",
        )
        size = sizes.pop() or None
        if len(ids) > 1:
            require(partition in ("XBL", "XBL_CONFIG"), "unhandled duplicate partition")
            warnings.append(
                f"{partition} {ids}: one logical event, no hardware copy policy inferred"
            )
        if partition in mapped:
            prior = mapped[partition]
            require(
                partition == "VBMETA"
                and {prior["slot"], img["slot"]} == {"BL", "AP"}
                and prior["sha256"] == img["sha256"]
                and "duplicate" not in prior,
                "conflicting or repeated image: " + partition,
            )
            # The incident log reached VK then BOOT without a BL VBMETA event.
            # Place the one identical VBMETA at its AP position in this model.
            items.remove(prior)
            prior["duplicate"] = prior["slot"]
            prior["slot"] = img["slot"]
            items.append(prior)
            continue
        if not size:
            warnings.append(partition + ": capacity unknown, PIT block_count=0")
        elif img["logical"] > size:
            errors.append(f"{partition}: {img['logical']} > {size}")
        ref = next(
            (
                r
                for r in layout["images"]
                if (r["slot"], r["name"]) == (img["slot"], name)
            ),
            None,
        )
        item = dict(
            **img,
            partition=partition,
            candidates=ids,
            capacity=size,
            matches_reference=bool(ref and ref["sha256"] == img["sha256"]),
        )
        if not ref:
            errors.append("unexpected file/slot: " + img["slot"] + "/" + name)
        items.append(item)
        mapped[partition] = item
    return {"items": items, "warnings": warnings, "errors": errors}


def replay(plan_data, fail_at=None):
    """One 4 KiB digest page per logical image, in memory. Undo restores the snapshot."""
    require(not plan_data["errors"], "cannot replay invalid plan")
    items = plan_data["items"]
    require(
        not fail_at or fail_at in [i["partition"] for i in items],
        "fault target not present",
    )
    pages = {i["partition"]: bytes(BLOCK) for i in items}

    def digest():
        h = hashlib.sha256()
        for k in sorted(pages):
            h.update(k.encode() + b"\0" + pages[k])
        return h.hexdigest()

    snapshot = pages.copy()
    before = digest()
    events = []
    for i in items:
        key = i["partition"]
        record = {"partition": key, "candidates": i["candidates"]}
        if key == fail_at:
            events.append(dict(record, status="injected_failure", code=-5))
            break
        pages[key] = struct.pack(
            "<Q32s", i["logical"], bytes.fromhex(i["sha256"])
        ).ljust(BLOCK, b"\0")
        events.append(dict(record, status="modeled"))
    staged = digest()
    pages = snapshot.copy()
    after = digest()
    return {
        "mode": "digest pages, no hardware writes",
        "events": events,
        "before": before,
        "staged": staged,
        "after": after,
        "rollback_verified": after == before,
        "skipped_after_fault": len(items) - len(events),
    }


def projection(path, rows, heads=None, corrupt=False):
    # A compact lab-only descriptor at offset zero; no raw PIT, no partition table.
    require(len(rows) == 87, "expected T970 layout")
    data = bytearray(
        struct.pack("<8sII", b"T970LAB1", int(heads is not None), len(rows))
    )
    locations = {}
    for r in rows:
        group, start, count = (
            r["file_offset"],
            r["block_size_or_offset"],
            r["block_count"],
        )
        data += struct.pack("<4I", r["identifier"], group, start, count)
        if r["partition"] in ("BOOT", "DTBO"):
            require(
                group == 0 and 0 < start < 262144 and count,
                "unexpected projection bounds",
            )
            locations[r["partition"]] = start * BLOCK
    require(len(set(locations.values())) == 2, "missing or overlapping headers")
    with path.open("xb") as f:
        f.truncate(1 << 30)
        f.write(data)
        for key, offset in locations.items():
            head = (
                ("LAB-" + key).encode()
                if heads is None
                else heads.get(key.lower() + ".img", b"")
            )
            require(0 < len(head) <= BLOCK, "AP must supply both BOOT and DTBO")
            f.seek(offset)
            f.write(bytes(BLOCK) if corrupt and key == "DTBO" else head)
