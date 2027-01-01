"""Keep the eight-core ADT and run the same guest with only seven vCPUs."""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from boards import boards
from handoff import TABLET, run_case


def experiment(bundle):
    run = run_case("bsd-970", boards(), seconds=150, base=bundle, omit_cpu7=True)
    serial = run["serial_excerpt"]
    errors = [s for s in serial if s.startswith("SMP:")]
    # QEMU virt returns PSCI_INVALID_PARAMS for the absent target.
    expected = "SMP: CPU_ON id=7 rc=fffffffffffffffe"
    rejected = (
        run["cpus"] == 7
        and not run["passed"]
        and not run["smp_verified"]
        and not run["parser_pass_marker"]
        and run["stop"] == "guest-error"
        and errors == [expected]
        and TABLET[-1] in serial
        and serial.index(TABLET[-1]) < serial.index(expected)
        and any(
            line.startswith("PE: FAIL") for line in serial[serial.index(expected) + 1 :]
        )
    )
    return {
        "expected_rejection_observed": rejected,
        "cpus": run["cpus"],
        "inputs": run["inputs"],
        "stop": run["stop"],
        "qemu": run["qemu"],
        "serial": serial,
        "xnu_booted": run["xnu_booted"],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    report = experiment(parser.parse_args().bundle)
    print(json.dumps(report, indent=2))
    sys.exit(0 if report["expected_rejection_observed"] else 1)
