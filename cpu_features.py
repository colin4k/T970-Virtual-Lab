"""Evidence from a virtual boot core or a saved Linux CPU feature listing."""

import re

from inventory import require

REGS = re.compile(
    r"^PE: ISAR1=([0-9a-f]{16}) ISAR2=([0-9a-f]{16}) MMFR0=([0-9a-f]{16})$",
    re.MULTILINE,
)


def registers(log):
    matches = REGS.findall(log)
    if len(matches) != 1 or log.count("PE: ISAR1=") != 1:
        return None
    a, b, _ = (int(v, 16) for v in matches[0])
    fields = {
        name: (reg >> shift) & 15
        for name, reg, shift in (
            ("APA", a, 4),
            ("API", a, 8),
            ("GPA", a, 24),
            ("GPI", a, 28),
            ("APA3", b, 12),
            ("GPA3", b, 8),
        )
    }
    return {
        "scope": "qemu_boot_cpu",
        "fields": fields,
        "address_reported": any(fields[k] for k in ("APA", "API", "APA3")),
        "generic_reported": any(fields[k] for k in ("GPA", "GPI", "GPA3")),
    }


def cpuinfo(data):
    require(
        0 < len(data) <= 1 << 20 and b"\0" not in data,
        "expected up to 1 MiB of cpuinfo text",
    )
    text = data.decode("utf8")
    rows = [
        set(v.lower().split())
        for v in re.findall(r"^Features[ \t]*:([^\n]*)", text, re.MULTILINE)
    ]
    require(rows and all(rows), "no usable Features lines")
    shared = set.intersection(*rows)
    names = ("paca", "pacg")
    return {
        "scope": "linux_userspace_features_only",
        "feature_lines": len(rows),
        "reported_on_lines": {k: sum(k in row for row in rows) for k in names},
        "both_reported_on_all_lines": all(k in shared for k in names),
        "hardware_support": "unverified",
        "arm64e_boot_verified": False,
    }
