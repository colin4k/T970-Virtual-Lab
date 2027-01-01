#!/usr/bin/env python3
"""The Linux SETUP programs are ELF executables. No signatures are produced."""

import sys
from pathlib import Path

if len(sys.argv) != 4 or sys.argv[1:3] != ["-s", "-"]:
    sys.exit("unexpected arguments for Linux SETUP")
path = Path(sys.argv[-1]).resolve(strict=True)
if "SETUP" not in path.parts or not path.is_file():
    sys.exit("expected a Linux SETUP executable")
with path.open("rb") as stream:
    if stream.read(4) != b"\x7fELF":
        sys.exit("refusing a non-ELF file")
print("Linux SETUP ELF verified, unsigned", path.name)
