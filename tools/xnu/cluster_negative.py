"""Regroup CPU7 in a disposable copy and require an actual topology rejection."""

import argparse
import json
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from boards import boards
from handoff import hashes, run_case
from inventory import require
from tools.xnu.topology import _prop


def wrong_cluster(data):
    old = _prop(b"die-cluster-id", (2).to_bytes(4, "little"))
    new = _prop(b"die-cluster-id", (1).to_bytes(4, "little"))
    require(
        data.count(old) == 1
        and data.rfind(b"cpu7\0") < data.index(old)
        and b"cpu7\0" in data,
        "expected CPU7 to be the only Prime core",
    )
    return data.replace(old, new)


def experiment(bundle):
    esp = bundle / "esp"
    require(not any(p.is_symlink() for p in esp.rglob("*")), "unexpected symlink")
    original = hashes(esp)
    require(
        original == json.loads((bundle / "manifest.json").read_text()),
        "unexpected input bundle",
    )
    require(
        json.loads((bundle / "build-info.json").read_text()).get("osfmk_mode")
        == "tablet",
        "tablet probe required",
    )
    name = "EFI/UniXNU/Payloads/kernel.macho.adt"
    with tempfile.TemporaryDirectory() as temp:
        base = Path(temp)
        shutil.copytree(esp, base / "esp")
        shutil.copyfile(bundle / "build-info.json", base / "build-info.json")
        adt = base / "esp" / name
        adt.write_bytes(wrong_cluster(adt.read_bytes()))
        modified = hashes(base / "esp")
        require(
            [k for k in modified if modified[k] != original[k]] == [name],
            "unexpected fixture change",
        )
        (base / "manifest.json").write_text(json.dumps(modified))
        result = run_case("bsd-970", boards(), seconds=150, base=base)
    serial = result["serial_excerpt"]
    expected = "OSFMK: cpus=0000000000000008 clusters=0000000000000002"
    rejected = (
        not result["passed"]
        and not result["topology_verified"]
        and not result["parser_pass_marker"]
        and result["stop"] == "guest-error"
        and expected in serial
        and any(
            line.startswith("PE: FAIL") for line in serial[serial.index(expected) + 1 :]
        )
    )
    return {
        "expected_rejection_observed": rejected,
        "change": "CPU7 die-cluster-id 2 -> 1",
        "original_adt_sha256": original[name],
        "modified_adt_sha256": modified[name],
        "image_sha256": result["build"]["image_sha256"],
        "stop": result["stop"],
        "cpus": result["cpus"],
        "serial": serial,
        "xnu_booted": result["xnu_booted"],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    report = experiment(parser.parse_args().bundle)
    print(json.dumps(report, indent=2))
    sys.exit(0 if report["expected_rejection_observed"] else 1)
