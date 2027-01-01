"""Read-only comparison of OS and board inputs. Never evaluates upstream scripts."""

import hashlib
import tomllib
from pathlib import Path

from inventory import require

PROFILE = "macos-27.3-26C5035r"


def merge(values, overlay):
    for key, value in overlay.items():
        if isinstance(value, dict):
            merge(values.setdefault(key, {}), value)
        else:
            values[key] = value


def compare(doc, target, configs):
    name = target["os"]["name"]
    require(
        name == PROFILE and target["os"]["target"] == "macosx", "unexpected OS profile"
    )
    override = doc.get("os_overrides", {}).get(name, {})
    data = {}
    for layer in (target, doc, override):
        merge(data, layer)
    for dotted in override.get("remove", []):
        *parts, leaf = dotted.split(".")
        node = data
        for part in parts:
            node = node.get(part, {})
        node.pop(leaf, None)
    cfg = data.get("package", {}).get("defconfig", {}).get(name)
    kernel = data.get("kernel", {})
    issues = []
    if not override:
        issues.append("no_macos_override")
    if not cfg or Path(cfg).name != cfg or not (configs / cfg).is_file():
        issues.append("missing_macos_defconfig")
    elif kernel.get("defconfig") != cfg:
        issues.append("kernel_config_mismatch")
    if "os:configs/macos.config" not in kernel.get("config_fragments", []):
        issues.append("missing_macos_fragment")
    for key in ("product", "version", "build"):
        if data["ipsw"].get(key) != target["ipsw"].get(key):
            issues.append("ipsw_" + key + "_mismatch")
    if (
        kernel.get("prelink", {}).get("kernelcache_sha256")
        != target["kernel"]["prelink"]["kernelcache_sha256"]
    ):
        issues.append("kernelcache_pin_mismatch")
    return {
        "board": doc["board"]["name"],
        "effective_build": data["ipsw"].get("build"),
        "mapped_config": cfg,
        "issues": issues,
        "hardware_verified": False,
    }


def audit(core, tablet, qemu):
    path = core / "profiles/os" / PROFILE / "profile.toml"
    raw = path.read_bytes()
    target = tomllib.loads(raw.decode())
    pairs = []
    for folder in (tablet, qemu):
        doc = tomllib.loads((folder / "board.toml").read_text())
        pairs.append(compare(doc, target, folder / "configs"))
    return {
        "scope": "static OS + board + OS override keys only; no compilation or device inference",
        "profile_sha256": hashlib.sha256(raw).hexdigest(),
        "profile": PROFILE,
        "xnu": target["os"]["xnu_version"],
        "arch": target["os"]["arch"],
        "required_build": target["ipsw"]["build"],
        "targets": pairs,
    }
