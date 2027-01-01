"""Select only the boot processor's load callback for the isolated CPU probe."""

import hashlib
import sys
from pathlib import Path


def excerpt(data):
    if (
        hashlib.sha256(data).hexdigest()
        != "f994d2df5064bdd62a4df48c3c4a6890ea60da0ff9672c1cefe87ee293a11fc9"
    ):
        raise ValueError("unexpected sched_prim.c")
    lines = data.splitlines(keepends=True)
    fixture = Path(__file__).resolve().parents[2] / "guest/cpuid/dispatch.inc"
    return (
        b"".join(lines[:67] + [b"\n#line 9464\n"] + lines[9463:9467])
        + fixture.read_bytes()
    )


def adapt(data):
    if (
        hashlib.sha256(data).hexdigest()
        != "304bdfb8e426d1e49605f18ff9633c99a7a3a3f432209fedd080e2411419ef0c"
    ):
        raise ValueError("unexpected machine_cpuid.c")
    body = Path(__file__).resolve().parents[2] / "guest/cpuid/ccidx.inc"
    return data.replace(b"return (uint32_t)ccsidr;", body.read_bytes())


if __name__ == "__main__":
    root = Path(sys.argv[1])
    sched = root / "kern/sched_prim.c"
    sched.write_bytes(excerpt(sched.read_bytes()))
    if sys.argv[2] == "ccidx":
        machine = root / "arm/machine_cpuid.c"
        machine.write_bytes(adapt(machine.read_bytes()))
