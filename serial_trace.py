"""Inspect existing serial output without publishing identifiers or arbitrary log text."""

import re

from handoff import APP, EXIT, LOADER, PASS, PE_PASS, PE_REJECT, clean
from inventory import require

EVENTS = [
    ("unixnu", re.escape(APP)),
    ("darwinboot", re.escape(LOADER)),
    ("boot_attempt", r"UNIXNU: boot: entry "),
    ("refused", r"DARWINBOOT: boot refused:"),
    ("exit_requested", re.escape(EXIT)),
    ("parser_entry", r"^PE: ENTER$"),
    ("parser_pass", re.escape(PE_PASS)),
    ("parser_reject", re.escape(PE_REJECT)),
    ("parser_failure", r"^PE: FAIL"),
    ("synthetic_pass", re.escape(PASS)),
    ("synthetic_failure", r"DARWINBOOT-FIXTURE: FAIL"),
    ("validation_failure", r"DARWINBOOT-(?:VIDEO-)?VALIDATION: FAIL"),
    ("kernel_banner", r"\bDarwin Kernel Version \d+\.\d+\.\d+:"),
    ("panic", r"(?i)\bpanic\(cpu\s+\d+|\bkernel panic\b"),
    ("exception", r"(?i)\bASSERT(?:_EFI_ERROR)?\b|Synchronous Exception"),
]


def analyze(raw):
    require(0 < len(raw) <= 16 << 20, "expected 1 byte to 16 MiB serial log")
    attempts = []
    events = []
    for number, line in enumerate(clean(raw).splitlines(), 1):
        for key, pattern in EVENTS:
            if re.search(pattern, line):
                if key == "unixnu" and events:
                    attempts.append(events)
                    events = []
                require(
                    len(events) < 1024 and len(attempts) < 128, "too many boot markers"
                )
                events.append({"line": number, "event": key})
    if events:
        attempts.append(events)
    require(attempts, "no recognized boot markers")
    sessions = []
    for events in attempts:
        names = [e["event"] for e in events]
        faults = [
            e
            for e in events
            if e["event"]
            in (
                "panic",
                "exception",
                "parser_failure",
                "validation_failure",
                "synthetic_failure",
            )
        ]
        # Upstream validation invokes deliberately invalid requests before the real menu entry.
        start = names.index("boot_attempt") if "boot_attempt" in names else 0
        observed = names[start:]
        state = "incomplete"
        if faults:
            state = "fault"
        elif "parser_reject" in observed:
            state = "parser_rejection"
        elif "parser_pass" in observed:
            state = "xnu_components_only"
        elif "parser_entry" in observed:
            state = "parser_incomplete"
        elif "synthetic_pass" in observed:
            state = "synthetic_only"
        elif "kernel_banner" in observed:
            state = "kernel_banner_only"
        elif "refused" in observed:
            state = "loader_refusal"
        elif "exit_requested" in observed:
            state = "waiting_for_entry"
        sessions.append(
            {
                "events": events,
                "state": state,
                "first_fault": faults[0] if faults else None,
            }
        )
    return {"sessions": sessions, "macos_verified": False}
