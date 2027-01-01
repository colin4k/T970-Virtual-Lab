"""Select the XNU timeout code without pulling in unrelated machine subsystems."""

import hashlib
import sys
from pathlib import Path

DIGEST = "217d6ac38046983c2c4489955adddc024c27d1d860ffc3ba406c2f95e9de4157"


def excerpt(source):
    if hashlib.sha256(source).hexdigest() != DIGEST:
        raise ValueError("unexpected machine.c")
    lines = source.splitlines(keepends=True)
    # Includes, original wdt tunable, then both early timeout routines.
    # Preserve __LINE__ in the six original diagnostic paths.
    return b"".join(lines[:131] + [b"#line 1484\n"] + lines[1483:1678])


if __name__ == "__main__":
    path = Path(sys.argv[1])
    path.write_bytes(excerpt(path.read_bytes()))
