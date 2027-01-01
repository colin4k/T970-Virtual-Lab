"""Compare compiled function bodies and named direct calls in two local objects."""

import argparse
import hashlib
import json
import re
import struct
import subprocess
from pathlib import Path

FUNCTIONS = ("_machine_timeout_init", "_machine_timeout_init_with_suffix")


def extract(obj, functions=FUNCTIONS, *, allow_leaf=False):
    symbols = subprocess.check_output(["llvm-nm", obj], text=True)
    listing = subprocess.check_output(["llvm-objdump", "-dr", obj], text=True)
    bodies = {}
    for name in functions:
        matches = re.findall(rf"^([a-f0-9]+) [Tt] {name}$", symbols, re.MULTILINE)
        if len(matches) != 1:
            raise ValueError(f"missing or duplicate {name}")
        # The first function may be shown as ltmp0, so match its start address.
        parts = re.split(rf"^{matches[0]} <[^>]+>:\n", listing, flags=re.MULTILINE)
        if len(parts) != 2:
            raise ValueError(f"missing body for {name}")
        block = parts[1].partition("\n\n")[0]
        ops = re.findall(r"^\s*([0-9a-f]+):\s+([0-9a-f]{8})\s", block, re.MULTILINE)
        if not ops or any(
            int(addr, 16) != int(matches[0], 16) + 4 * i
            for i, (addr, _) in enumerate(ops)
        ):
            raise ValueError("missing or noncontiguous instructions")
        calls = re.findall(r"ARM64_RELOC_BRANCH26\s+(\w+)", block)
        if not calls and not allow_leaf:
            raise ValueError("missing direct call relocations")
        raw = b"".join(struct.pack("<I", int(word, 16)) for _, word in ops)
        bodies[name] = {
            "instructions": len(ops),
            "code_sha256": hashlib.sha256(raw).hexdigest(),
            "direct_calls": calls,
        }
    return bodies


def compare(work):
    def path(stage):
        return (
            work
            / ("ios-obj-" + stage)
            / "DEVELOPMENT_ARM64_BCM2837/osfmk/DEVELOPMENT/machine.o"
        )

    full, guest = path("kernel"), path("timeouts")
    functions = extract(full)
    if functions != extract(guest):
        raise ValueError("timeout functions differ")
    return {
        "kernel_machine_sha256": hashlib.sha256(full.read_bytes()).hexdigest(),
        "guest_machine_sha256": hashlib.sha256(guest.read_bytes()).hexdigest(),
        "same_instructions_and_branch26_targets": True,
        "functions": functions,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--work", type=Path, default=Path(__file__).resolve().parents[2] / "out/xnu"
    )
    print(json.dumps(compare(parser.parse_args().work), indent=2))
