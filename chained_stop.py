"""Read-only attribution of the specific standalone ARM64e QEMU stop."""

import argparse
import json
import struct
from pathlib import Path

from extension_audit import address, readers
from inventory import require
from tools.xnu.fetch_kc import pinned


def load_address(pc, adrp, add, reg):
    # Accept only ADRP Xn, page followed by ADD Xn, Xn, #imm12.
    require(
        adrp & 0x9F00001F == 0x90000000 | reg
        and add & 0xFFC003FF == 0x91000000 | (reg << 5) | reg,
        "unexpected address calculation",
    )
    pages = ((adrp >> 5 & 0x7FFFF) << 2) | (adrp >> 29 & 3)
    if pages & 0x100000:
        pages -= 0x200000
    return (pc & ~4095) + (pages << 12) + (add >> 10 & 4095)


def explain(reports, chained, prelink):
    run = json.loads((reports / "standalone.json").read_text())
    sha = json.loads((reports / "link.json").read_text())["chained_sha256"]
    stop = run["stop"]
    require(
        run["case"] == run["kernel"]["link_format"] == "chained"
        and run["kernel"]["sha256"] == sha
        and stop["kind"] == "exception"
        and stop["esr"] == "0x96000004"
        and stop["nearest_symbol"] == "_static_if_init"
        and not run["arm_vm_init_entered"],
        "unexpected standalone trace",
    )
    image = readers(prelink).Image(pinned(chained, sha))
    pc = address(image, "_static_if_init")
    require(
        pc + 0x40 == int(stop["elr"], 16) and int(stop["offset"], 16) == 0x40,
        "different PC",
    )
    w = struct.unpack("<11I", image.read(pc + 0x18, 44))
    end = load_address(pc + 0x18, w[0], w[1], 8)
    start = load_address(pc + 0x24, w[3], w[4], 9)
    # SUB X8,#16. CMP and B.LO skip the loop on an empty table.
    # LDR X10,[X8,#8]. Save and clear low flags. LDR X12,[X10,#8].
    require(
        w[2] == 0xD1004108
        and w[5:]
        == (0xEB09011F, 0x540001C3, 0xF940050A, 0x9240054B, 0x927EF54A, 0xF940054C),
        "different static_if instruction sequence",
    )
    slot = end - 8
    section = image.section(slot)
    require(
        section
        and section["name"] == "__static_if"
        and start == section["va"]
        and end - start == section["size"]
        and end - start >= 16
        and (end - start) % 16 == 0,
        "unexpected table",
    )
    (raw,) = struct.unpack("<Q", image.read(slot, 8))
    fixup = image.fixups().get(slot)
    require(fixup and fixup[1] == 0, "expected plain chained rebase")
    calculated = (raw & ~3) + 8
    resolved = (fixup[0] & ~3) + 8
    target = image.section(resolved)
    require(
        calculated == int(stop["far"], 16)
        and calculated != resolved
        and target
        and image.section(calculated) is None,
        "fault not explained by encoded word",
    )
    frame = stop["static_if_frame"]
    require(
        int(frame["slot"], 16) == slot
        and int(frame["table_start"], 16) == start
        and frame["base_plus_8_is_far"] is True
        and frame["low_flags"] == raw & 3,
        "exception frame disagrees with static_if table",
    )
    return {
        "kernel_sha256": sha,
        "function": "_static_if_init+0x40",
        "table": section["name"],
        "records": (end - start) // 16,
        "slot_from_end_bytes": 8,
        "observed_far": stop["far"],
        "predicted_from_disk": hex(calculated),
        "decoded_load_section": target["segment"] + "," + target["name"],
        "consistent_with_unapplied_fixup": True,
        "exception_frame_checked": True,
        "memory_modified": False,
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("reports", "chained", "prelink", "json"):
        p.add_argument("--" + key, required=True, type=Path)
    a = p.parse_args()
    result = explain(a.reports, a.chained, a.prelink)
    with a.json.open("x") as stream:
        stream.write(json.dumps(result, indent=2) + "\n")
