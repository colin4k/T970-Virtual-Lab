"""Read-only gates, trust cache ABI audit and layout parity for v0.28.

This module never boots a virtual machine and never modifies the input tree.
Private inputs live outside git; check reports only their status and digests.
"""

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import extension_audit
from inventory import HERE
from tools.xnu import macos265

SCHEMA = "3.0"
EXIT_OK = 0
EXIT_INTERNAL = 1
EXIT_USAGE = 2
EXIT_NOT_RUN = 3
EXIT_INCONCLUSIVE = 4
EXIT_NOT_ISOLATED = 5

STORAGE_SYMBOL = "_trust_cache_mut_rt_storage"
LOCK_SYMBOL = "_trust_cache_rt_lock"
SEARCH_SYMBOL = "_searchChainForUUID"
FAULT_OFFSET = 0x20
FAULT_ESR = 0x96000005
OBJECT_SIZE = 64
ZERO_BYTES = 56
TRACE_LIMIT = 8 << 20
COLLECTION_SAMPLE_BYTES = 73334784

ARCHIVED = {
    "member_sha256": (
        "e614db2546c51426586c662d51da773adbc36313f02457321f619a766e69332c"
    ),
    "collection_sha256": (
        "2bd8f644f2268f5f8947e0165f48a04c05f2fc99e14e7ea89bb8bf534a86ecbb"
    ),
    "cache_sha256": macos265.CACHES["vma2"][-1],
    "efi_sha256": "86493b7dc94bb917347116c600e7e94c12ee9b295aef990bed00a101237e0d69",
    "loader_sha256": "020a2daede77b0875a8e3ac21b36fdf6f21bb1d6a0a3d8abd3bcd9b67f49b778",
    "qemu_prefix": "QEMU emulator version 10.0.13",
    "xnu_version": "12377.121.6",
    "build": "25F71",
}
STOP_CLASSES = (
    "same-fault",
    "other-fault",
    "rejected",
    "no-input",
    "module-loaded",
    "timeout",
    "unclassified",
)
INCONCLUSIVE_REASONS = (
    "pointer-mismatch",
    "size-unknown",
    "load-unknown",
    "coverage-gap",
    "padding",
    "other-symbol",
    "partial-lock",
    "bytes-mismatch",
    "flow-gap",
    "far-unexplained",
    "repeat-invalid",
    "observer-drift",
    "fault-not-reproduced",
)
TRACE_KEYS = (
    "run_id",
    "group",
    "bundle_sha256",
    "collection_sha256",
    "member_sha256",
    "amfi_sha256",
    "input_sha256",
    "qemu",
    "efi_sha256",
    "loader_sha256",
    "args",
    "cache_sha256",
    "adt_canonical_sha256",
    "trace_sha256",
    "observation_switch",
    "window_complete",
)
FINGERPRINT_KEYS = (
    "group",
    "bundle_sha256",
    "collection_sha256",
    "member_sha256",
    "amfi_sha256",
    "input_sha256",
    "qemu",
    "efi_sha256",
    "loader_sha256",
    "args",
    "cache_sha256",
    "adt_canonical_sha256",
)
STABLE_FIELDS = (
    "callbacks",
    "last_success",
    "first_stop",
    "next_stop",
    "stop_class",
    "query_reached",
    "passed_old_site",
    "old_fault",
    "static_entered",
    "static_returned",
    "modules",
    "cache",
)
ENV_FINGERPRINT_KEYS = (
    "qemu",
    "efi_sha256",
    "loader_sha256",
    "args",
    "cache_sha256",
    "adt_canonical_sha256",
)
ENV_KEYS = (
    "qemu",
    "machine",
    "cpu",
    "tcg",
    "efi_sha256",
    "loader_sha256",
    "args",
    "cache_sha256",
    "adt_canonical_sha256",
)
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")


class InputInvalid(ValueError):
    """Input, binding or environment is missing or inconsistent."""


def canonical(data):
    return json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def canonical_sha256(data):
    return sha256_hex(canonical(data))


def file_sha256(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def manifest_sha256(manifest):
    body = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    return canonical_sha256(body)


def display_path(path):
    if path is None:
        return None
    text = os.fspath(path)
    if not text:
        return None
    if os.path.isabs(text) or text.startswith(("~", "\\")):
        return "<absolute>/" + Path(text).name
    norm = os.path.normpath(text).replace(os.sep, "/")
    if norm.startswith(".."):
        return "<outside>"
    return norm


def read_json(path, label):
    try:
        text = Path(path).read_text()
    except FileNotFoundError as exc:
        raise InputInvalid(f"missing {label}") from exc
    except OSError as exc:
        raise InputInvalid(f"unreadable or invalid {label}") from exc
    try:
        return json.loads(text)
    except ValueError:
        pass
    stripped = text.strip()
    if not stripped.endswith(","):
        raise InputInvalid(f"unreadable or invalid {label}")
    try:
        return json.loads(stripped[:-1])
    except ValueError as exc:
        raise InputInvalid(f"unreadable or invalid {label}") from exc


def write_json_new(path, data):
    path = Path(path)
    if path.exists():
        raise ValueError("use a new report path in an existing directory")
    if not path.parent.is_dir():
        raise ValueError("report parent directory does not exist")
    with path.open("x") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")


def environment_record():
    return {
        "os": platform.system(),
        "arch": platform.machine(),
        "python": platform.python_version(),
    }


def experiment_sha():
    """Return the experiment commit when it has been recorded by the caller."""
    value = os.environ.get("T970_EXPERIMENT_SHA") or ""
    return value if HEX40.fullmatch(value) else None


def safe_name(name):
    if not isinstance(name, str) or not name or "\\" in name:
        raise InputInvalid("invalid relative file name")
    if name.startswith("/") or ":" in name:
        raise InputInvalid("absolute path in bundle file list")
    parts = Path(name).parts
    if any(part in ("..", "") for part in parts) or name.startswith("../"):
        raise InputInvalid("path traversal in bundle file list")
    return name


def item(name, required, expected, actual, status, reason=None):
    return {
        "name": name,
        "required": required,
        "expected": expected,
        "actual": actual,
        "status": status,
        "reason": reason,
    }


def _path_info(path):
    if path is None:
        return None
    p = Path(path)
    if not p.exists():
        return "missing"
    if p.is_dir():
        return "directory"
    if p.is_file():
        return "file"
    return "other"


def _read_pinned(prelink):
    """Return prelink identity without exposing the host path."""
    files = {}
    for name, expected in extension_audit.PINS.items():
        p = Path(prelink) / name
        if not p.is_file():
            return None, f"prelink/{name} missing"
        digest = file_sha256(p)
        if digest != expected:
            return None, f"prelink/{name} digest mismatch"
        files[name] = digest
    return files, None


def _cache_identity(cache):
    p = Path(cache)
    if not p.is_file():
        return None, "missing", "cache file missing"
    digest = file_sha256(p)
    if digest != ARCHIVED["cache_sha256"]:
        return digest, "mismatch", "cache digest differs from fixed 25F71 VMA2"
    return digest, "present", None


def _detect_xnu_version(work):
    candidates = []
    info = Path(work) / "running/build-info.json"
    if info.is_file():
        candidates.append(info.read_text(errors="replace"))
    rec = (
        Path(work)
        / "ios-obj-kernel"
        / "DEVELOPMENT_ARM64_BCM2837"
        / "bsd/DEVELOPMENT/kern_trustcache.o.json"
    )
    if rec.is_file():
        candidates.append(rec.read_text(errors="replace"))
    for text in candidates:
        match = re.search(r"12377\.\d+\.\d+", text)
        if match:
            return match.group(0)
    return _profile_xnu_version(work)


def _profile_xnu_version(work):
    """Read the XNU version from the archived UniXNU build profile records."""
    root = Path(work) / "core/profiles/os"
    if not root.is_dir():
        return None
    rec = (
        Path(work)
        / "ios-obj-kernel"
        / "DEVELOPMENT_ARM64_BCM2837"
        / "bsd/DEVELOPMENT/kern_trustcache.o.json"
    )
    target = None
    if rec.is_file():
        match = re.search(r"apple-ios(\d+)(?:\.\d+)?", rec.read_text(errors="replace"))
        if match:
            target = match.group(1)
    wanted, others = set(), set()
    for path in sorted(root.glob("*/profile.toml")):
        text = path.read_text(errors="replace")
        version = re.search(r'"xnu_version"\s*=\s*"([^"]+)"', text)
        if not version:
            continue
        ios = re.search(r'"ios_version"\s*=\s*"(\d+)(?:\.\d+)?"', text)
        if target is not None and ios and ios.group(1) == target:
            wanted.add(version.group(1))
        else:
            others.add(version.group(1))
    if len(wanted) == 1:
        return wanted.pop()
    if not wanted and len(others) == 1:
        return others.pop()
    return None


def _first_line(cmd):
    try:
        out = subprocess.run(
            cmd, capture_output=True, text=True, timeout=15, check=False
        )
        text = (out.stdout or out.stderr or "").strip().splitlines()
        return out.returncode, text[0] if text else ""
    except (OSError, subprocess.SubprocessError):
        return None, ""


def _elf_class(path):
    try:
        with Path(path).open("rb") as f:
            head = f.read(20)
    except OSError:
        return None
    if len(head) < 20 or head[:4] != b"\x7fELF" or head[4] != 2 or head[5] != 1:
        return "not-elf64-le"
    machine = struct.unpack_from("<H", head, 18)[0]
    return "x86-64" if machine == 0x3E else hex(machine)


def _gnu_tools():
    status = {}
    for name in ("nproc", "sha256sum", "sed", "chmod"):
        exe = shutil.which(name)
        status[name] = bool(exe)
        if exe and name in ("sed", "chmod"):
            rc, line = _first_line([exe, "--version"])
            status[name] = bool(rc == 0 and "GNU" in line)
    return status


def _command_output(cmd):
    try:
        out = subprocess.run(
            cmd, capture_output=True, text=True, timeout=15, check=False
        )
        text = (out.stdout or "") + "\n" + (out.stderr or "")
        return out.returncode, text
    except (OSError, subprocess.SubprocessError):
        return None, ""


def _qemu_info():
    exe = shutil.which("qemu-system-aarch64")
    if not exe:
        return {"present": False}
    rc, version = _command_output([exe, "--version"])
    lines = version.strip().splitlines()
    first = lines[0] if rc == 0 and lines else None
    help_rc, help_text = _command_output([exe, "-help"])
    accel_rc, accel_text = _command_output([exe, "-accel", "help"])
    return {
        "present": True,
        "version": first,
        "sha256": file_sha256(exe),
        "gdbstub": help_rc == 0 and "-gdb" in help_text,
        "tcg": accel_rc == 0 and "tcg" in accel_text.split(),
    }


def cache_source(work):
    """Describe the loader supplied TrustCache segment, or unknown."""
    base = {"source": "unknown", "length": None, "module_count": None, "sha256": None}
    if work is None:
        base["reason"] = "work tree not provided"
        return base
    side = Path(work) / "running/esp/EFI/UniXNU/Payloads/kernel.macho.trustcache"
    if not side.is_file():
        base["reason"] = "loader trust cache sidecar not found"
        return base
    data = side.read_bytes()
    base.update(length=len(data), sha256=sha256_hex(data))
    if len(data) < 24:
        base["reason"] = "short loader trust cache segment"
        return base
    version = struct.unpack_from("<I", data, 0)[0]
    entries = struct.unpack_from("<I", data, 20)[0]
    widths = {0: 20, 1: 22, 2: 24}
    if version not in widths:
        base["reason"] = "unknown trust cache module version"
        return base
    expected = 24 + entries * widths[version]
    if len(data) < expected:
        base["reason"] = "truncated trust cache module"
        return base
    base["module_count"] = 1
    base["entry_count"] = entries
    body = data[24:expected]
    if body and not any(body):
        base["source"] = "placeholder"
        base["reason"] = "loader segment entries are all zero"
    else:
        base["reason"] = "loader module parsed but provenance is not verified"
    return base


def disk_report(work, groups=("baseline", "rebuild", "shift", "reserve")):
    """Compute disk headroom from measured tree and documented sample sizes."""
    work = Path(work) if work is not None else None
    target = work if work is not None and work.exists() else HERE
    usage = shutil.disk_usage(target)
    record = {
        "volume_free_bytes": usage.free,
        "tree_bytes": None,
        "added_full_copies": 3,
        "bundle_estimates": {},
        "trace_budget_bytes": 8 * TRACE_LIMIT,
        "trace_budget_basis": "8 cold boots x 8 MiB trace capture limit",
        "temp_peak_bytes": None,
        "reused_bytes": 0,
        "required_increment_bytes": None,
        "formula": (
            "tree_bytes * added_full_copies + sum(kept_bundles) + "
            "trace_budget + temp_peak - reused_bytes"
        ),
        "basis": [],
        "gaps": [],
    }
    gaps = record["gaps"]
    if work is None or not work.is_dir():
        gaps.append("build tree not present: tree size unknown")
        return record
    total = 0
    for root, _, names in os.walk(work):
        for name in names:
            p = Path(root) / name
            if p.is_file() and not p.is_symlink():
                total += p.stat().st_size
    record["tree_bytes"] = total
    record["basis"].append(f"tree_bytes measured from {display_path(work)}")
    member_file = (
        work
        / "ios-obj-kernel"
        / "DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837.unstripped"
    )
    kern_obj = (
        work
        / "ios-obj-kernel/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/kern_trustcache.o"
    )
    oskext_obj = (
        work / "ios-obj-kernel/DEVELOPMENT_ARM64_BCM2837/libkern/DEVELOPMENT/OSKext.cpo"
    )
    if member_file.is_file():
        member_bytes = member_file.stat().st_size
        record["basis"].append("member size measured from local kernel image")
    else:
        member_bytes = None
        gaps.append("member image missing: member size unknown")
    if kern_obj.is_file() and oskext_obj.is_file():
        object_bytes = kern_obj.stat().st_size + oskext_obj.stat().st_size
        record["basis"].append("object sizes measured from local object files")
    else:
        object_bytes = None
        gaps.append("kern_trustcache or OSKext object missing: object bytes unknown")
    record["basis"].append(
        "collection sample bytes from v0.27 handoff section 6.3 (73,334,784)"
    )
    for group in groups:
        if member_bytes is None or object_bytes is None:
            record["bundle_estimates"][group] = None
        else:
            record["bundle_estimates"][group] = (
                COLLECTION_SAMPLE_BYTES + member_bytes + object_bytes
            )
    if gaps:
        record["bundle_estimates"] = {g: None for g in groups}
        return record
    bundles = sum(record["bundle_estimates"].values())
    peak = max(record["bundle_estimates"].values())
    record["temp_peak_bytes"] = peak
    required = total * record["added_full_copies"] + bundles
    required += record["trace_budget_bytes"] + peak
    record["required_increment_bytes"] = max(0, required)
    return record


def check(profile, work=None, prelink=None, cache=None, efi=None):
    """Read-only environment and input gate for build or boot."""
    if profile not in ("build", "boot"):
        raise ValueError("unknown check profile")
    host = environment_record()
    items = []
    items.append(
        item(
            "python",
            True,
            ">=3.11",
            host["python"],
            "present" if sys.version_info >= (3, 11) else "mismatch",
            None if sys.version_info >= (3, 11) else "Python 3.11 or newer required",
        )
    )
    work_p = Path(work) if work is not None else None
    items.append(
        item(
            "work-tree",
            True,
            "readable directory",
            display_path(work),
            "present" if work_p is not None and work_p.is_dir() else "missing",
            None if work_p is not None and work_p.is_dir() else "work tree missing",
        )
    )
    running = work_p / "running" if work_p is not None else None
    running_ok = bool(running and running.is_dir())
    needed_running = ("manifest.json", "build-info.json", "clock.adt")
    if not running_ok:
        items.append(
            item("work-running", True, "running directory", None, "missing", "missing")
        )
    else:
        absent = [n for n in needed_running if not (running / n).is_file()]
        items.append(
            item(
                "work-running",
                True,
                ", ".join(needed_running),
                "present" if not absent else "incomplete",
                "present" if not absent else "mismatch",
                None if not absent else "missing " + ", ".join(absent),
            )
        )
    if prelink is None or not Path(prelink).is_dir():
        items.append(
            item(
                "prelink-reader",
                True,
                "pinned kc_image.py and fileset_names.py",
                display_path(prelink),
                "missing",
                "prelink directory missing",
            )
        )
    else:
        pins, why = _read_pinned(prelink)
        items.append(
            item(
                "prelink-reader",
                True,
                "pinned kc_image.py and fileset_names.py",
                "present" if pins else None,
                "present" if pins else "mismatch",
                why,
            )
        )
    if cache is None or not Path(cache).is_file():
        items.append(
            item(
                "cache-input",
                True,
                ARCHIVED["cache_sha256"],
                display_path(cache),
                "missing",
                "25F71 cache missing",
            )
        )
    else:
        digest, status, why = _cache_identity(cache)
        items.append(
            item(
                "cache-input",
                True,
                ARCHIVED["cache_sha256"],
                digest,
                status,
                why,
            )
        )
    disk = disk_report(work)
    if disk["required_increment_bytes"] is None:
        disk_status, disk_reason = "missing", "; ".join(disk["gaps"])
    elif disk["volume_free_bytes"] < disk["required_increment_bytes"]:
        disk_status, disk_reason = "mismatch", "free space below required increment"
    else:
        disk_status, disk_reason = "present", None
    items.append(
        item(
            "disk-space",
            True,
            "free >= required increment with measured basis",
            f"free={disk['volume_free_bytes']} required={disk['required_increment_bytes']}",
            disk_status,
            disk_reason,
        )
    )
    ruff = shutil.which("ruff")
    if ruff:
        rc, line = _first_line([ruff, "--version"])
        items.append(
            item(
                "ruff",
                False,
                "offline lint/format tool",
                line if rc == 0 else None,
                "present" if rc == 0 else "mismatch",
                None if rc == 0 else "ruff not runnable",
            )
        )
    else:
        items.append(
            item(
                "ruff",
                False,
                "offline lint/format tool",
                None,
                "missing",
                "ruff not installed; offline delivery check only",
            )
        )
    efi_digest = None
    if profile == "build":
        supported_host = host["os"] == "Linux" and host["arch"] in ("x86_64", "amd64")
        if host["os"] != "Linux":
            items.append(
                item(
                    "linux-host",
                    True,
                    "Linux x86_64",
                    f"{host['os']} {host['arch']}",
                    "missing",
                    "build profile requires Linux x86_64; native macOS build "
                    "is refused",
                )
            )
            items.append(
                item(
                    "linux-elf-toolchain",
                    True,
                    "Linux x86_64 ELF build toolchain",
                    f"{host['os']} {host['arch']} native",
                    "missing",
                    "native Linux ELF toolchain unavailable on macOS; build is "
                    "refused without downgrade, and check installs nothing and "
                    "creates no virtual machine",
                )
            )
        elif not supported_host:
            items.append(
                item(
                    "linux-host",
                    True,
                    "Linux x86_64",
                    f"{host['os']} {host['arch']}",
                    "mismatch",
                    "build profile requires Linux x86_64; other Linux "
                    "architectures are not supported",
                )
            )
            items.append(
                item(
                    "linux-elf-toolchain",
                    True,
                    "Linux x86_64 ELF build toolchain",
                    f"{host['os']} {host['arch']} native",
                    "mismatch",
                    "build profile requires an x86_64 Linux host",
                )
            )
        else:
            items.append(
                item(
                    "linux-host",
                    True,
                    "Linux x86_64",
                    f"{host['os']} {host['arch']}",
                    "present",
                )
            )
            items.append(
                item(
                    "linux-elf-toolchain",
                    True,
                    "Linux x86_64 ELF build toolchain",
                    f"{host['os']} {host['arch']} native",
                    "present",
                )
            )
            gnu = _gnu_tools()
            bad = [n for n, ok in gnu.items() if not ok]
            items.append(
                item(
                    "gnu-tools",
                    True,
                    "nproc, sha256sum, sed, chmod",
                    "present" if not bad else None,
                    "present" if not bad else "missing",
                    None if not bad else "missing or non-GNU: " + ", ".join(bad),
                )
            )
        clang = work_p / "local/llvm/bin/clang" if work_p is not None else None
        if clang is None or not clang.is_file():
            items.append(
                item(
                    "llvm-clang",
                    True,
                    "ELF x86-64 clang",
                    None,
                    "missing",
                    "local clang toolchain missing",
                )
            )
        else:
            magic = _elf_class(clang)
            if magic != "x86-64":
                items.append(
                    item(
                        "llvm-clang",
                        True,
                        "ELF x86-64 clang",
                        magic,
                        "mismatch",
                        "clang binary is not ELF64 x86-64",
                    )
                )
            elif not supported_host:
                items.append(
                    item(
                        "llvm-clang",
                        True,
                        "ELF x86-64 clang runnable",
                        magic,
                        "mismatch",
                        "host cannot execute an ELF x86-64 clang; build refused",
                    )
                )
            else:
                rc, line = _first_line([str(clang), "--version"])
                items.append(
                    item(
                        "llvm-clang",
                        True,
                        "ELF x86-64 clang runnable",
                        "present" if rc == 0 else magic,
                        "present" if rc == 0 else "mismatch",
                        None
                        if rc == 0
                        else "local ELF x86-64 clang is not runnable on this host",
                    )
                )
        linker = None
        if work_p is not None:
            for rel in (
                "local/CommandLineTools/usr/bin/ld",
                "local/XcodeDefault.xctoolchain/usr/bin/ld",
                "local/bin/ld",
            ):
                if (work_p / rel).is_file():
                    linker = rel
                    break
        items.append(
            item(
                "linker",
                True,
                "Apple ld64 toolchain",
                linker,
                "present" if linker else "missing",
                None if linker else "linker missing",
            )
        )
        source = (
            work_p / "xnu-kernel/bsd/kern/kern_trustcache.c"
            if work_p is not None
            else None
        )
        items.append(
            item(
                "xnu-source",
                True,
                "xnu-kernel/bsd/kern/kern_trustcache.c",
                display_path(source) if source else None,
                "present" if source and source.is_file() else "missing",
                None if source and source.is_file() else "XNU source missing",
            )
        )
        version = _detect_xnu_version(work_p) if work_p is not None else None
        if version == ARCHIVED["xnu_version"]:
            items.append(
                item(
                    "xnu-version",
                    True,
                    ARCHIVED["xnu_version"],
                    version,
                    "present",
                )
            )
        else:
            items.append(
                item(
                    "xnu-version",
                    True,
                    ARCHIVED["xnu_version"],
                    version,
                    "mismatch",
                    "required XNU version not confirmed in build records",
                )
            )
        headers_ok = False
        if work_p is not None:
            headers_ok = all(
                (work_p / "xnu-kernel/EXTERNAL_HEADERS/TrustCache" / n).is_file()
                for n in ("Types.h", "API.h")
            )
        items.append(
            item(
                "trustcache-headers",
                True,
                "EXTERNAL_HEADERS/TrustCache/Types.h and API.h",
                "present" if headers_ok else None,
                "present" if headers_ok else "missing",
                None if headers_ok else "TrustCache headers missing",
            )
        )
        record_ok = False
        if work_p is not None:
            record_ok = (
                work_p
                / "ios-obj-kernel/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/kern_trustcache.o.json"
            ).is_file() and (
                work_p
                / "ios-obj-kernel/DEVELOPMENT_ARM64_BCM2837/libkern/DEVELOPMENT/OSKext.cpo.json"
            ).is_file()
        items.append(
            item(
                "compile-records",
                True,
                "kern_trustcache and OSKext compile records",
                "present" if record_ok else None,
                "present" if record_ok else "missing",
                None if record_ok else "compile records missing",
            )
        )
        arm64e = False
        if record_ok:
            text = (
                work_p
                / "ios-obj-kernel/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/kern_trustcache.o.json"
            ).read_text(errors="replace")
            arm64e = "arm64e" in text
        items.append(
            item(
                "target-arm64e",
                True,
                "arm64e compile arguments",
                "present" if arm64e else None,
                "present" if arm64e else "mismatch",
                None if arm64e else "arm64e target not confirmed in compile record",
            )
        )
        original_ok = None
        if record_ok:
            try:
                rec = json.loads(
                    (
                        work_p
                        / "ios-obj-kernel/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/"
                        "kern_trustcache.o.json"
                    )
                    .read_text()
                    .strip()
                    .rstrip(",")
                )
                original_ok = Path(rec.get("directory", "")).is_dir()
            except (ValueError, OSError):
                original_ok = False
        items.append(
            item(
                "original-path",
                True,
                "recorded compile directory resolvable",
                "present" if original_ok else None,
                "present" if original_ok else "mismatch",
                None if original_ok else "recorded compile directory not resolvable",
            )
        )
    else:
        boot_host_ok = host["os"] == "Linux" and host["arch"] in (
            "x86_64",
            "amd64",
        )
        items.append(
            item(
                "linux-host",
                True,
                "Linux x86_64",
                f"{host['os']} {host['arch']}",
                "present"
                if boot_host_ok
                else ("missing" if host["os"] != "Linux" else "mismatch"),
                None
                if boot_host_ok
                else (
                    "boot profile requires the Debian 13 x86_64 lab VM; "
                    "native macOS boot is refused"
                    if host["os"] != "Linux"
                    else "boot profile requires an x86_64 Linux host"
                ),
            )
        )
        qemu = _qemu_info()
        if not qemu["present"]:
            items.append(
                item(
                    "qemu",
                    True,
                    ARCHIVED["qemu_prefix"],
                    None,
                    "missing",
                    "qemu-system-aarch64 not found in PATH",
                )
            )
        else:
            version = qemu["version"] or ""
            ok = version.startswith(ARCHIVED["qemu_prefix"])
            items.append(
                item(
                    "qemu",
                    True,
                    ARCHIVED["qemu_prefix"],
                    version or None,
                    "present" if ok else "mismatch",
                    None if ok else "QEMU version differs from archived v0.27 baseline",
                )
            )
            items.append(
                item(
                    "qemu-tcg",
                    True,
                    "tcg accelerator",
                    "present" if qemu["tcg"] else None,
                    "present" if qemu["tcg"] else "mismatch",
                    None if qemu["tcg"] else "TCG accelerator unavailable",
                )
            )
            items.append(
                item(
                    "observation-gdbstub",
                    True,
                    "QEMU gdbstub (-gdb)",
                    "present" if qemu["gdbstub"] else None,
                    "present" if qemu["gdbstub"] else "mismatch",
                    None if qemu["gdbstub"] else "QEMU gdbstub unavailable",
                )
            )
        efi_path = (
            Path(efi)
            if efi
            else (Path(os.environ["T970_EFI"]) if os.environ.get("T970_EFI") else None)
        )
        if efi_path is None or not efi_path.is_file():
            items.append(
                item(
                    "efi-firmware",
                    True,
                    ARCHIVED["efi_sha256"],
                    display_path(efi_path),
                    "missing",
                    "T970_EFI not set or firmware missing",
                )
            )
        else:
            efi_digest = file_sha256(efi_path)
            ok = efi_digest == ARCHIVED["efi_sha256"]
            items.append(
                item(
                    "efi-firmware",
                    True,
                    ARCHIVED["efi_sha256"],
                    efi_digest,
                    "present" if ok else "mismatch",
                    None if ok else "firmware digest differs from archived v0.27",
                )
            )
        loader_ok = False
        if work_p is not None:
            manifest = work_p / "running/manifest.json"
            if manifest.is_file():
                try:
                    data = json.loads(manifest.read_text())
                    loader_ok = (
                        data.get("EFI/UniXNU/Payloads/DarwinBoot.efi")
                        == ARCHIVED["loader_sha256"]
                    )
                except (ValueError, OSError):
                    loader_ok = False
        items.append(
            item(
                "loader",
                True,
                ARCHIVED["loader_sha256"],
                "present" if loader_ok else None,
                "present" if loader_ok else "mismatch",
                None if loader_ok else "loader digest not confirmed in manifest",
            )
        )
        adt_ok = False
        if work_p is not None:
            adt_file = work_p / "running/clock.adt"
            info_file = work_p / "running/build-info.json"
            if adt_file.is_file() and info_file.is_file():
                try:
                    info = json.loads(info_file.read_text())
                    adt_ok = info.get("trees", {}).get("clock") == file_sha256(adt_file)
                except (ValueError, OSError):
                    adt_ok = False
        items.append(
            item(
                "adt-template",
                True,
                "clock.adt matching build-info tree digest",
                "present" if adt_ok else None,
                "present" if adt_ok else "mismatch",
                None if adt_ok else "ADT template digest not confirmed",
            )
        )
        args_ok = False
        if work_p is not None:
            cfg = work_p / "running/esp/EFI/UniXNU/unixnu.toml"
            if cfg.is_file():
                try:
                    args_ok = cfg.read_text().count("t970lab=970") == 1
                except OSError:
                    args_ok = False
        items.append(
            item(
                "boot-args",
                True,
                "t970lab=970 in loader configuration",
                "present" if args_ok else None,
                "present" if args_ok else "mismatch",
                None if args_ok else "loader arguments not confirmed",
            )
        )
        path_ok = shutil.which("python3") is not None or shutil.which("python3.13")
        items.append(
            item(
                "path",
                True,
                "PATH with python and tools",
                "present" if path_ok else None,
                "present" if path_ok else "missing",
                None if path_ok else "python not on PATH",
            )
        )
    required_bad = [i for i in items if i["required"] and i["status"] != "present"]
    status = "ready" if not required_bad else "not-run"
    exit_code = EXIT_OK if not required_bad else EXIT_NOT_RUN
    reasons = [f"{i['name']}:{i['status']}" for i in required_bad]
    record = {
        "schema_version": SCHEMA,
        "base_sha": None,
        "experiment_sha": experiment_sha(),
        "stage": "check",
        "status": status,
        "exit_code": exit_code,
        "reason": None if not required_bad else "; ".join(reasons),
        "profile": profile,
        "os": host["os"],
        "arch": host["arch"],
        "environment": host,
        "inputs": {
            "work": display_path(work),
            "prelink": display_path(prelink),
            "cache": display_path(cache),
            "efi": display_path(efi) or display_path(os.environ.get("T970_EFI")),
        },
        "items": items,
        "disk": disk_report(work),
        "cache_source": cache_source(work),
        "unverified": [],
    }
    return record


def _load_manifest(bundle_dir):
    bundle = Path(bundle_dir)
    manifest_path = bundle / "manifest.json"
    manifest = read_json(manifest_path, "bundle manifest")
    if not isinstance(manifest, dict) or manifest.get("kind") != "trustcache_bundle":
        raise InputInvalid("invalid bundle manifest kind")
    for field in ("group", "files", "manifest_sha256"):
        if field not in manifest:
            raise InputInvalid(f"manifest missing {field}")
    if manifest["group"] not in ("baseline", "rebuild", "shift", "reserve"):
        raise InputInvalid("unknown bundle group")
    expected = manifest_sha256(manifest)
    if manifest["manifest_sha256"] != expected:
        raise InputInvalid("bundle manifest digest mismatch")
    files = manifest["files"]
    if not isinstance(files, list) or not files:
        raise InputInvalid("bundle file list empty")
    seen_roles = set()
    verified = []
    for entry in files:
        if not isinstance(entry, dict):
            raise InputInvalid("malformed bundle file entry")
        name = safe_name(entry.get("relative_name"))
        role = entry.get("role")
        if not isinstance(role, str) or role in seen_roles:
            raise InputInvalid("duplicate or invalid bundle file role")
        seen_roles.add(role)
        path = bundle / name
        if path.is_symlink() or not path.is_file():
            raise InputInvalid("bundle file missing: " + name)
        size = path.stat().st_size
        digest = file_sha256(path)
        if size != entry.get("size") or digest != entry.get("sha256"):
            raise InputInvalid("bundle file digest mismatch: " + name)
        if not HEX64.match(str(entry.get("sha256"))):
            raise InputInvalid("malformed bundle file digest")
        verified.append({"role": role, "relative_name": name, "size": size})
    return manifest, verified


def verify_bundle(bundle_dir):
    manifest, verified = _load_manifest(bundle_dir)
    return manifest, verified


def _require_trace_binding(run, manifest, digest):
    """Validate required trace manifest bindings; raise InputInvalid on drift."""
    if not isinstance(run, dict):
        raise InputInvalid("malformed run record")
    run_id = run.get("run_id")
    if not isinstance(run_id, str) or not run_id:
        raise InputInvalid("run missing run_id")
    tm = run.get("trace_manifest")
    if not isinstance(tm, dict):
        raise InputInvalid("run missing trace manifest")
    for key in TRACE_KEYS:
        if key not in tm:
            raise InputInvalid("trace manifest missing " + key)
    collection = manifest.get("collection", {})
    members = manifest.get("members", {})
    amfi = manifest.get("amfi_range", {})
    inputs = manifest.get("inputs", {})
    expected = {
        "run_id": run_id,
        "group": manifest.get("group"),
        "bundle_sha256": digest,
        "collection_sha256": collection.get("sha256"),
        "member_sha256": members.get("member_sha256"),
        "amfi_sha256": amfi.get("assembled_sha256"),
        "input_sha256": inputs.get("input_sha256"),
    }
    for key, value in expected.items():
        if not isinstance(value, str) or not value:
            raise InputInvalid("manifest missing binding field " + key)
        if tm.get(key) != value:
            raise InputInvalid("trace manifest binding mismatch: " + key)
    for key in ("trace_sha256",):
        if not HEX64.match(str(tm.get(key))):
            raise InputInvalid("malformed trace digest")
    for key in (
        "qemu",
        "efi_sha256",
        "loader_sha256",
        "args",
        "cache_sha256",
        "adt_canonical_sha256",
    ):
        if tm.get(key) in (None, ""):
            raise InputInvalid("trace manifest missing environment " + key)
    if tm.get("observation_switch") not in ("normal", "observe"):
        raise InputInvalid("invalid observation switch")
    if not isinstance(tm.get("window_complete"), bool):
        raise InputInvalid("trace window flag invalid")


def _manifest_binding(manifest, digest):
    collection = manifest.get("collection", {})
    members = manifest.get("members", {})
    amfi = manifest.get("amfi_range", {})
    inputs = manifest.get("inputs", {})
    for label, value in (
        ("collection.sha256", collection.get("sha256")),
        ("members.member_sha256", members.get("member_sha256")),
        ("amfi_range.assembled_sha256", amfi.get("assembled_sha256")),
        ("inputs.input_sha256", inputs.get("input_sha256")),
    ):
        if not isinstance(value, str) or not HEX64.match(value):
            raise InputInvalid("manifest binding invalid: " + label)
    return {
        "bundle_sha256": digest,
        "collection_sha256": collection["sha256"],
        "member_sha256": members["member_sha256"],
        "amfi_sha256": amfi["assembled_sha256"],
        "input_sha256": inputs["input_sha256"],
    }


def _load_runs_file(path, role, digest, manifest):
    data = read_json(path, role + " record")
    if not isinstance(data, dict) or data.get("kind") != "trustcache_runs":
        raise InputInvalid("invalid " + role + " record kind")
    if data.get("bundle_sha256") != digest:
        raise InputInvalid(role + " record bundle digest mismatch")
    runs = data.get("runs")
    if not isinstance(runs, list):
        raise InputInvalid(role + " record missing runs")
    for run in runs:
        _require_trace_binding(run, manifest, digest)
        if run["trace_manifest"]["group"] != manifest["group"]:
            raise InputInvalid("trace manifest group mismatch")
    binding = _manifest_binding(manifest, digest)
    return data, runs, binding


def _events_sequence(run):
    events = run.get("events")
    if not isinstance(events, list):
        return None
    seqs = [e.get("seq") for e in events if isinstance(e, dict)]
    if len(seqs) != len(events) or seqs != list(range(len(events))):
        return None
    return events


def _common_events(run):
    events = _events_sequence(run)
    if events is None:
        return None
    out = []
    for event in events:
        if event.get("observer_only") or event.get("kind") == "observation":
            continue
        out.append(
            {
                "symbol": event.get("symbol"),
                "offset": event.get("offset"),
                "kind": event.get("kind"),
                "caller_ok": event.get("caller_ok"),
                "arg_ok": event.get("arg_ok"),
                "return_value": event.get("return_value"),
            }
        )
    return out


def _fingerprint(run):
    tm = run.get("trace_manifest", {})
    return {k: tm.get(k) for k in FINGERPRINT_KEYS}


def _env_fingerprint(run):
    tm = run.get("trace_manifest", {})
    return {k: tm.get(k) for k in ENV_FINGERPRINT_KEYS}


def _stable_view(run):
    view = {k: run.get(k) for k in STABLE_FIELDS}
    view["events"] = _common_events(run)
    return view


VOLATILE_OBSERVATION_KEYS = (
    "seq",
    "init_seq",
    "read_seq",
    "start_seq",
    "end_seq",
    "elapsed_seconds",
    "time_limit_seconds",
)


def _observation_core(value):
    """Drop run-local numbering and elapsed time before comparing repeats."""
    if isinstance(value, dict):
        return {
            key: _observation_core(item)
            for key, item in value.items()
            if key not in VOLATILE_OBSERVATION_KEYS
        }
    if isinstance(value, list):
        return [_observation_core(item) for item in value]
    return value


def _stop_signature(run):
    stop = run.get("first_stop")
    if not isinstance(stop, dict):
        return None
    return {
        "symbol": stop.get("symbol"),
        "offset": stop.get("offset"),
        "class": stop.get("class"),
        "esr": stop.get("esr"),
    }


def _is_old_fault(run):
    if run.get("stop_class") != "same-fault":
        return False
    stop = _stop_signature(run)
    if stop is None:
        return False
    esr = stop.get("esr")
    if isinstance(esr, str):
        try:
            esr = int(esr, 16)
        except ValueError:
            return False
    return (
        stop.get("symbol") == SEARCH_SYMBOL
        and stop.get("offset") == FAULT_OFFSET
        and esr == FAULT_ESR
        and run.get("query_reached") is True
        and run.get("old_fault") is True
        and run.get("static_entered") is True
    )


def _registration_ok(run):
    callbacks = run.get("callbacks")
    events = _events_sequence(run)
    if not isinstance(callbacks, list) or len(callbacks) != 6:
        return False
    if any(c.get("return_value") != 0 for c in callbacks):
        return False
    if events is None:
        return False
    symbols = {(e.get("symbol"), e.get("kind")) for e in events}
    return ("image4.return", "return") in symbols and (
        "amfi.return",
        "return",
    ) in symbols


def _e6(manifest, normal_runs, observed_runs, normal_present):
    reasons = set()
    if not normal_present:
        return (
            {
                "id": "E6",
                "status": "unknown",
                "reason": "missing normal group consistency basis",
                "run_refs": [],
                "evidence_refs": ["observed.runs"],
                "expected": "normal_ref baseline.json with independent repeats",
                "actual": None,
            },
            {"repeat-invalid"},
            False,
        )
    if len(normal_runs) < 2 or len(observed_runs) < 2:
        reasons.add("repeat-invalid")
    all_runs = [*normal_runs, *observed_runs]
    ids = {
        "run_id": [r.get("run_id") for r in all_runs],
        "process_launch_id": [r.get("process_launch_id") for r in all_runs],
        "trace_ref": [r.get("trace_ref") for r in all_runs],
    }
    for values in ids.values():
        if any(not isinstance(v, str) or not v for v in values) or len(
            set(values)
        ) != len(values):
            reasons.add("repeat-invalid")
    for run in all_runs:
        if run.get("fresh_process") is not True or run.get("fresh_nvram") is not True:
            reasons.add("repeat-invalid")
        if _events_sequence(run) is None:
            reasons.add("repeat-invalid")
        if not _registration_ok(run):
            reasons.add("fault-not-reproduced")
    fingerprints = {canonical(_fingerprint(r)) for r in all_runs}
    if len(fingerprints) != 1:
        reasons.add("repeat-invalid")
    normal_mode = {
        r.get("trace_manifest", {}).get("observation_switch") for r in normal_runs
    }
    observed_mode = {
        r.get("trace_manifest", {}).get("observation_switch") for r in observed_runs
    }
    if normal_mode != {"normal"} or observed_mode != {"observe"}:
        reasons.add("observer-drift")
    for group in (normal_runs, observed_runs):
        views = {canonical(_stable_view(r)) for r in group}
        if len(views) != 1:
            reasons.add("repeat-invalid")
        if any(not _is_old_fault(r) for r in group):
            reasons.add("fault-not-reproduced")
    if all_runs and len({canonical(_stable_view(r)) for r in all_runs}) != 1:
        reasons.add("observer-drift")
    observed_cores = set()
    for run in observed_runs:
        obs = run.get("observation")
        if not isinstance(obs, dict):
            reasons.add("coverage-gap")
            continue
        if obs.get("read_only") is not True:
            reasons.add("observer-drift")
        if obs.get("guest_writes"):
            reasons.add("observer-drift")
        if obs.get("instrumentation") not in (
            "gdbstub-breakpoint-watchpoint",
            "single-instruction-trace",
        ):
            reasons.add("observer-drift")
        observed_cores.add(canonical(_observation_core(obs)))
        if any(
            e.get("observer_only") and e.get("kind") != "observation"
            for e in _events_sequence(run) or []
        ):
            reasons.add("observer-drift")
    if len(observed_cores) > 1:
        reasons.add("repeat-invalid")
    for run in normal_runs:
        if "observation" in run:
            reasons.add("observer-drift")
    if reasons:
        status = "fail"
        if not reasons & {
            "repeat-invalid",
            "observer-drift",
            "fault-not-reproduced",
        }:
            status = "unknown"
        return (
            {
                "id": "E6",
                "status": status,
                "reason": ", ".join(sorted(reasons)),
                "run_refs": [r.get("run_id") for r in all_runs],
                "evidence_refs": ["observed.runs", "normal.runs"],
                "expected": "independent repeats, stable evidence and matching common sequence",
                "actual": sorted(reasons),
            },
            reasons,
            False,
        )
    return (
        {
            "id": "E6",
            "status": "pass",
            "reason": None,
            "run_refs": [r.get("run_id") for r in all_runs],
            "evidence_refs": ["observed.runs", "normal.runs"],
            "expected": "independent repeats, stable evidence and matching common sequence",
            "actual": "consistent",
        },
        set(),
        True,
    )


def _lock_ranges(manifest):
    table = manifest.get("symbol_table")
    ranges = []
    if isinstance(table, list):
        for entry in table:
            if not isinstance(entry, dict):
                continue
            name = entry.get("name")
            start = entry.get("offset_rel")
            size = entry.get("size")
            if (
                isinstance(name, str)
                and isinstance(start, int)
                and isinstance(size, int)
                and size > 0
            ):
                ranges.append((start, start + size, name))
    return ranges


def _object_contains(ranges, address):
    for start, end, name in ranges:
        if start <= address < end:
            return name
    return None


def _load_operand(opcode):
    """Return (width, displacement) for a supported AArch64 load, else None."""
    if not isinstance(opcode, int) or opcode < 0 or opcode > 0xFFFFFFFF:
        return None
    family = (opcode >> 24) & 0x3F
    opc = (opcode >> 22) & 0x3
    size_bits = (opcode >> 30) & 0x3
    if family == 0x39 and opc == 1:
        return 1 << size_bits, ((opcode >> 10) & 0xFFF) << size_bits
    if family == 0x38 and opc == 1 and ((opcode >> 10) & 0x3) == 0:
        imm9 = (opcode >> 12) & 0x1FF
        return 1 << size_bits, imm9 - 0x200 if imm9 & 0x100 else imm9
    if (
        family == 0x38
        and opc == 2
        and ((opcode >> 21) & 1) == 1
        and ((opcode >> 16) & 0x1F) == 0x1F
        and ((opcode >> 10) & 0x3F) == 0x30
    ):
        return 1 << size_bits, 0
    return None


def _derived_from(pointer, size, base):
    """True when base is the mutableRT pointer or a whole-element step past it."""
    if not isinstance(pointer, int) or not isinstance(base, int):
        return False
    if base == pointer:
        return True
    if not isinstance(size, int) or size <= 0 or base < pointer:
        return False
    return (base - pointer) % size == 0


def _evaluate_observation(run, manifest, abi):
    """Evaluate E2-E5 for one observed run and return items plus reasons."""
    obs = run.get("observation")
    out = {}
    reasons = set()
    symbols = manifest.get("symbols") or {}
    types = (abi or {}).get("types") or {}
    objects = (abi or {}).get("objects") or {}
    ranges = _lock_ranges(manifest)
    if not isinstance(obs, dict):
        for key in ("E2", "E3", "E4", "E5"):
            out[key] = {
                "id": key,
                "status": "unknown",
                "reason": "missing observation",
                "run_refs": [run.get("run_id")],
                "evidence_refs": ["observation"],
                "expected": "complete observation fields",
                "actual": None,
            }
        reasons.update({"pointer-mismatch", "load-unknown", "coverage-gap"})
        return out, reasons, None

    e2 = obs.get("E2")
    storage_expected = symbols.get(STORAGE_SYMBOL)
    mutable_type = types.get("TrustCacheMutableRuntime_t") or {}
    declared = mutable_type.get("sizeof")
    e2_problem = None
    if not isinstance(e2, dict):
        e2_problem = ("unknown", "pointer-mismatch", "missing E2")
    else:
        storage = e2.get("storage_symbol")
        s_addr = e2.get("S")
        pointer = e2.get("mutableRT")
        size = e2.get("sizeof")
        if storage != STORAGE_SYMBOL:
            e2_problem = ("fail", "pointer-mismatch", "wrong storage symbol")
        elif not isinstance(storage_expected, int) or not isinstance(s_addr, int):
            e2_problem = ("unknown", "pointer-mismatch", "storage mapping unknown")
        elif s_addr != storage_expected:
            e2_problem = ("fail", "pointer-mismatch", "storage mapping mismatch")
        elif not isinstance(pointer, int):
            e2_problem = ("unknown", "pointer-mismatch", "mutableRT pointer missing")
        elif pointer != s_addr:
            e2_problem = ("fail", "pointer-mismatch", "mutableRT does not equal S")
        elif not isinstance(size, int) or size <= 0:
            e2_problem = ("unknown", "size-unknown", "declared size missing")
        elif not isinstance(declared, int) or declared <= 0:
            e2_problem = ("unknown", "size-unknown", "ABI sizeof missing")
        elif size != declared:
            e2_problem = ("fail", "size-unknown", "declared size differs from ABI")
    if e2_problem is None:
        out["E2"] = {
            "id": "E2",
            "status": "pass",
            "reason": None,
            "run_refs": [run.get("run_id")],
            "evidence_refs": ["observation.E2", "abi"],
            "expected": "mutableRT == S == storage symbol, sizeof matches ABI",
            "actual": {
                "storage_symbol": STORAGE_SYMBOL,
                "sizeof": declared,
                "mutableRT_eq_S": True,
            },
        }
    else:
        status, subreason, why = e2_problem
        reasons.add(subreason)
        out["E2"] = {
            "id": "E2",
            "status": status,
            "reason": f"{subreason}: {why}",
            "run_refs": [run.get("run_id")],
            "evidence_refs": ["observation.E2", "abi"],
            "expected": "mutableRT == S == storage symbol, sizeof matches ABI",
            "actual": why,
        }

    e3 = obs.get("E3")
    e3_status = "unknown"
    e3_sub = set()
    e3_reason = "missing E3"
    e3_in_bounds = False
    e3_value = None
    e3_seq = None
    if isinstance(e2, dict) and e2.get("storage_symbol") == STORAGE_SYMBOL:
        if isinstance(e3, dict):
            pc_rel = e3.get("pc_rel")
            opcode = e3.get("opcode")
            base = e3.get("base")
            index = e3.get("index")
            disp = e3.get("displacement")
            a_recorded = e3.get("A")
            w = e3.get("w")
            value = e3.get("value")
            seq = e3.get("seq")
            s_addr = e2.get("S")
            size = e2.get("sizeof")
            pointer = e2.get("mutableRT")
            problem = None
            values = (pc_rel, opcode, base, index, disp, a_recorded, w, value, seq)
            event_seqs = {
                e.get("seq") for e in run.get("events", []) if isinstance(e, dict)
            }
            if any(not isinstance(v, int) for v in values):
                problem = ("unknown", "load-unknown", "missing load fields")
            elif seq < 0 or seq not in event_seqs:
                problem = ("unknown", "load-unknown", "load seq not in trace")
            elif any(v < 0 for v in (base, index, disp, a_recorded, w, value)):
                problem = ("fail", "load-unknown", "negative load operand")
            elif w not in (1, 2, 4, 8):
                problem = ("fail", "load-unknown", "invalid load width")
            elif _load_operand(opcode) is None:
                problem = ("fail", "load-unknown", "opcode is not an AArch64 load")
            else:
                op_w, op_disp = _load_operand(opcode)
                if op_w != w or disp != op_disp:
                    problem = ("fail", "load-unknown", "width or displacement mismatch")
                elif not _derived_from(pointer, size, base):
                    problem = ("fail", "load-unknown", "base register is not mutableRT")
                elif base + index + disp >= 1 << 64:
                    problem = ("fail", "load-unknown", "unsigned address wrapped")
                elif base + index + disp != a_recorded:
                    problem = ("fail", "load-unknown", "effective address mismatch")
                elif value >= 1 << (8 * w):
                    problem = ("fail", "load-unknown", "value exceeds width")
                elif not isinstance(s_addr, int) or not isinstance(size, int):
                    problem = ("unknown", "size-unknown", "object bounds unknown")
                elif a_recorded + w > 1 << 64:
                    problem = ("fail", "load-unknown", "unsigned range wrapped")
                elif s_addr <= a_recorded and a_recorded + w <= s_addr + size:
                    problem = ("fail", "in-bounds", "access is inside declared object")
                    e3_in_bounds = True
                else:
                    e3_value = value
                    e3_seq = seq
            if problem is None:
                e3_status = "pass"
                e3_reason = None
                e3_sub = set()
            else:
                e3_status, sub, e3_reason = problem
                e3_sub = {sub}
                if sub != "in-bounds":
                    reasons.add(sub)
        else:
            e3_sub = {"load-unknown"}
            reasons.add("load-unknown")
    else:
        e3_status = "unknown"
        e3_reason = "E2 not established"
        e3_sub = {"coverage-gap"}
        reasons.add("coverage-gap")
    out["E3"] = {
        "id": "E3",
        "status": e3_status,
        "reason": None
        if e3_reason is None
        else (f"{min(e3_sub)}: {e3_reason}" if e3_sub else e3_reason),
        "run_refs": [run.get("run_id")],
        "evidence_refs": ["observation.E3"],
        "expected": "load from mutableRT outside [S, S+sizeof)",
        "actual": "in-bounds"
        if e3_in_bounds
        else (e3_reason if e3_status != "pass" else "out-of-bounds"),
    }

    e4 = obs.get("E4")
    e4_status = "unknown"
    e4_reason = "missing E4"
    e4_landing = None
    if isinstance(e3, dict) and e3_status in ("pass", "fail") and not e3_in_bounds:
        if not isinstance(e4, dict):
            e4_sub = {"coverage-gap"}
            reasons.add("coverage-gap")
        else:
            lock_symbol = e4.get("lock_symbol")
            l_addr = e4.get("L")
            lock_size = e4.get("lock_size")
            init_seq = e4.get("init_seq")
            init_slice = e4.get("init_slice")
            read_seq = e4.get("read_seq")
            read_slice = e4.get("read_slice")
            expected_lock = symbols.get(LOCK_SYMBOL)
            expected_size = (objects.get(LOCK_SYMBOL) or {}).get("size")
            a_rec = e3.get("A") if isinstance(e3, dict) else None
            w_rec = e3.get("w") if isinstance(e3, dict) else None
            value = e3.get("value") if isinstance(e3, dict) else None
            problem = None
            if lock_symbol != LOCK_SYMBOL:
                problem = ("fail", "other-symbol", "target lock is not " + LOCK_SYMBOL)
            elif not isinstance(expected_lock, int) or not isinstance(l_addr, int):
                problem = ("unknown", "other-symbol", "lock mapping unknown")
            elif l_addr != expected_lock:
                problem = ("fail", "other-symbol", "lock mapping mismatch")
            elif not isinstance(expected_size, int) or expected_size <= 0:
                problem = ("unknown", "size-unknown", "lock object size unknown")
            elif not isinstance(lock_size, int):
                problem = ("unknown", "size-unknown", "lock size missing")
            elif lock_size != expected_size:
                problem = ("fail", "size-unknown", "lock size not confirmed by object")
            elif any(
                not isinstance(v, int)
                for v in (a_rec, w_rec, value, init_seq, read_seq)
            ):
                problem = ("unknown", "load-unknown", "missing access fields")
            elif init_seq >= read_seq:
                problem = ("fail", "load-unknown", "lock initialization order invalid")
            elif not isinstance(init_slice, str) or not isinstance(read_slice, str):
                problem = ("unknown", "bytes-mismatch", "missing lock byte slices")
            else:
                try:
                    init_bytes = bytes.fromhex(init_slice)
                    read_bytes = bytes.fromhex(read_slice)
                except ValueError:
                    init_bytes = read_bytes = None
                offset = a_rec - l_addr
                if init_bytes is None or read_bytes is None:
                    problem = ("unknown", "bytes-mismatch", "invalid lock byte slices")
                elif a_rec >= l_addr:
                    if a_rec >= l_addr + lock_size:
                        name = _object_contains(ranges, a_rec)
                        problem = (
                            "fail",
                            "other-symbol" if name else "padding",
                            "access outside lock object",
                        )
                    elif a_rec + w_rec > l_addr + lock_size or (
                        offset >= 0 and offset + w_rec > lock_size
                    ):
                        problem = ("fail", "partial-lock", "partial lock crossing")
                    elif (
                        len(init_bytes) != w_rec
                        or len(read_bytes) != w_rec
                        or init_bytes != read_bytes
                        or int.from_bytes(read_bytes, "little") != value
                    ):
                        problem = ("fail", "bytes-mismatch", "lock bytes mismatch")
                    else:
                        e4_landing = "lock"
                elif a_rec + w_rec > l_addr:
                    problem = ("fail", "partial-lock", "partial lock crossing")
                else:
                    name = _object_contains(ranges, a_rec)
                    problem = (
                        "fail",
                        "other-symbol" if name else "padding",
                        "access before lock object",
                    )
                if problem is None and not isinstance(init_bytes, bytes):
                    problem = ("fail", "bytes-mismatch", "invalid slice")
            if problem is None:
                e4_status = "pass"
                e4_reason = None
                e4_sub = set()
                if isinstance(a_rec, int) and isinstance(l_addr, int):
                    landing_name = _object_contains(ranges, a_rec)
                    if landing_name != LOCK_SYMBOL:
                        if (
                            l_addr <= a_rec
                            and isinstance(w_rec, int)
                            and a_rec + w_rec <= l_addr + lock_size
                        ):
                            landing_name = LOCK_SYMBOL
                        e4_landing = landing_name or "padding"
            else:
                e4_status, sub, e4_reason = problem
                e4_sub = {sub}
                reasons.add(sub)
                if sub == "other-symbol":
                    name = (
                        _object_contains(ranges, a_rec)
                        if isinstance(a_rec, int)
                        else None
                    )
                    e4_landing = name or "other"
                elif sub == "padding":
                    e4_landing = "padding"
                elif sub == "partial-lock":
                    e4_landing = "partial-lock"
    else:
        e4_sub = set()
        if e3_in_bounds:
            e4_reason = "access inside declared object"
            e4_status = "fail"
        else:
            e4_reason = "E3 not established"
            e4_sub = {"coverage-gap"}
            reasons.add("coverage-gap")
    out["E4"] = {
        "id": "E4",
        "status": e4_status,
        "reason": None
        if e4_reason is None
        else (f"{min(e4_sub)}: {e4_reason}" if e4_sub else e4_reason),
        "run_refs": [run.get("run_id")],
        "evidence_refs": ["observation.E4"],
        "expected": "load lands inside _trust_cache_rt_lock with matching bytes",
        "actual": e4_landing,
    }

    e5 = obs.get("E5")
    e5_status = "unknown"
    e5_reason = "missing E5"
    if isinstance(e5, dict):
        flow = e5.get("flow")
        fault_pc = e5.get("fault_pc_rel")
        fault_base = e5.get("fault_base")
        far = e5.get("FAR")
        esr = e5.get("ESR")
        operand = e5.get("fault_operand")
        expected_pc = None
        if isinstance(symbols.get(SEARCH_SYMBOL), int):
            expected_pc = symbols[SEARCH_SYMBOL] + FAULT_OFFSET
        problem = None
        if not isinstance(flow, list) or not flow:
            problem = ("unknown", "flow-gap", "missing data flow")
        elif any(not isinstance(step, dict) for step in flow):
            problem = ("unknown", "flow-gap", "malformed data flow")
        elif e3_value is None:
            problem = ("unknown", "flow-gap", "load value unavailable")
        elif flow[0].get("before") != e3_value:
            problem = ("fail", "flow-gap", "flow does not start at loaded value")
        elif isinstance(e3_seq, int) and (
            not isinstance(flow[0].get("seq"), int) or flow[0].get("seq") < e3_seq
        ):
            problem = ("fail", "flow-gap", "flow starts before load")
        elif any(
            not isinstance(step.get("before"), int)
            or not isinstance(step.get("after"), int)
            for step in flow
        ):
            problem = ("unknown", "flow-gap", "missing flow values")
        elif any(
            flow[i].get("after") != flow[i + 1].get("before")
            for i in range(len(flow) - 1)
        ):
            problem = ("fail", "flow-gap", "flow overwritten or discontinuous")
        elif flow[-1].get("after") != fault_base:
            problem = ("fail", "flow-gap", "flow does not reach fault base")
        elif not isinstance(expected_pc, int):
            problem = ("unknown", "flow-gap", "fault pc mapping missing")
        elif fault_pc != expected_pc:
            problem = ("fail", "flow-gap", "fault pc is not searchChain+0x20")
        else:
            esr_val = esr
            if isinstance(esr, str):
                try:
                    esr_val = int(esr, 16)
                except ValueError:
                    esr_val = None
            if esr_val != FAULT_ESR:
                problem = ("fail", "far-unexplained", "unexpected exception syndrome")
            elif not isinstance(operand, dict):
                problem = ("unknown", "far-unexplained", "fault operand missing")
            elif operand.get("load") is not True:
                problem = ("fail", "far-unexplained", "fault operand missing")
            elif not isinstance(fault_base, int) or not isinstance(far, int):
                problem = ("unknown", "far-unexplained", "missing fault base or FAR")
            else:
                idx = operand.get("index") or 0
                disp = operand.get("displacement")
                width = operand.get("width")
                if (
                    not isinstance(disp, int)
                    or not isinstance(idx, int)
                    or width not in (1, 2, 4, 8)
                ):
                    if isinstance(disp, int) and isinstance(idx, int):
                        problem = ("fail", "far-unexplained", "invalid fault operand")
                    else:
                        problem = (
                            "unknown",
                            "far-unexplained",
                            "invalid fault operand",
                        )
                elif fault_base + idx + disp != far:
                    problem = (
                        "fail",
                        "far-unexplained",
                        "operand does not yield FAR",
                    )
                elif far - fault_base != 9:
                    problem = ("fail", "far-unexplained", "FAR delta is not 9")
                else:
                    e5_status = "pass"
                    e5_reason = None
                    e5_sub = set()
        if problem is None:
            if e5_status != "pass":
                e5_status = "pass"
                e5_reason = None
                e5_sub = set()
        else:
            e5_status, sub, e5_reason = problem
            e5_sub = {sub}
            if sub in ("flow-gap", "far-unexplained"):
                reasons.add(sub)
    else:
        e5_sub = {"flow-gap"}
        reasons.add("flow-gap")
    out["E5"] = {
        "id": "E5",
        "status": e5_status,
        "reason": None
        if e5_reason is None
        else (f"{min(e5_sub)}: {e5_reason}" if e5_sub else e5_reason),
        "run_refs": [run.get("run_id")],
        "evidence_refs": ["observation.E5"],
        "expected": "loaded value reaches fault base and explains FAR-base=9",
        "actual": e5_reason or "ok",
    }

    coverage = obs.get("coverage")
    cov_info = _evaluate_coverage(coverage, e2, e3)
    if cov_info["problems"]:
        reasons.update(cov_info["problems"])
    return out, reasons, cov_info


def _evaluate_coverage(coverage, e2, e3):
    info = {
        "complete": False,
        "all_in_bounds": False,
        "problems": set(),
        "max_end": None,
    }
    if not isinstance(coverage, dict):
        info["problems"].add("coverage-gap")
        return info
    accesses = coverage.get("accesses")
    gaps = coverage.get("gaps")
    branches = coverage.get("branch_paths")
    truncated = coverage.get("truncated")
    start_seq = coverage.get("start_seq")
    end_seq = coverage.get("end_seq")
    if (
        not isinstance(accesses, list)
        or not accesses
        or not isinstance(gaps, list)
        or gaps
        or truncated is not False
        or not isinstance(branches, list)
        or not branches
        or any(
            not isinstance(b, dict) or b.get("complete") is not True for b in branches
        )
        or not isinstance(start_seq, int)
        or not isinstance(end_seq, int)
    ):
        info["problems"].add("coverage-gap")
        return info
    if not isinstance(e2, dict) or not isinstance(e2.get("S"), int):
        info["problems"].add("coverage-gap")
        return info
    s_addr = e2["S"]
    n = e2.get("sizeof")
    if not isinstance(n, int) or n <= 0:
        info["problems"].add("size-unknown")
        return info
    all_in = True
    max_end = None
    seen_seq = []
    for entry in accesses:
        if not isinstance(entry, dict):
            info["problems"].add("coverage-gap")
            return info
        a = entry.get("A")
        w = entry.get("w")
        seq = entry.get("seq")
        if not all(isinstance(v, int) for v in (a, w, seq)) or w <= 0:
            info["problems"].add("coverage-gap")
            return info
        if seq < start_seq or seq > end_seq:
            info["problems"].add("coverage-gap")
            return info
        seen_seq.append(seq)
        end = a + w - s_addr
        max_end = end if max_end is None else max(max_end, end)
        if not (s_addr <= a and a + w <= s_addr + n):
            all_in = False
    if (
        isinstance(e3, dict)
        and isinstance(e3.get("A"), int)
        and isinstance(e3.get("w"), int)
    ):
        a = e3["A"]
        w = e3["w"]
        end = a + w - s_addr
        max_end = end if max_end is None else max(max_end, end)
        if not (s_addr <= a and a + w <= s_addr + n):
            all_in = False
        if e3.get("seq") not in (None, *seen_seq):
            # The faulting access may be covered by its own entry or the table.
            pass
    if seen_seq != sorted(seen_seq):
        info["problems"].add("coverage-gap")
    if (
        isinstance(e3, dict)
        and isinstance(e3.get("seq"), int)
        and not (start_seq <= e3["seq"] <= end_seq)
    ):
        info["problems"].add("coverage-gap")
    info.update(
        complete=not info["problems"],
        all_in_bounds=all_in,
        max_end=max_end,
    )
    return info


def _abi_probe_source():
    return (HERE / "tools/xnu/trustcache_abi.c").read_text()


ABI_FIELDS = (
    "has_types",
    "mutable_size",
    "mutable_align",
    "mutable_loadable_offset",
    "runtime_size",
    "runtime_align",
    "runtime_image4rt",
    "runtime_allow_second",
    "runtime_allow_engineering",
    "runtime_allow_legacy",
    "runtime_static",
    "runtime_engineering",
    "runtime_mutable",
    "cache_size",
    "cache_align",
    "cache_next",
    "cache_prev",
    "cache_type",
    "cache_module_size",
    "cache_module",
)


def _parse_abi_ir(text):
    lines = [line for line in text.splitlines() if "t970_trustcache_probe" in line]
    if not lines:
        raise InputInvalid("ABI probe constants missing")
    nums = re.findall(r"i32 (-?\d+)", lines[0])
    if len(nums) < len(ABI_FIELDS):
        raise InputInvalid("ABI probe returned too few constants")
    values = dict(zip(ABI_FIELDS, map(int, nums), strict=False))
    return {
        "types": {
            "TrustCacheMutableRuntime_t": {
                "sizeof": values["mutable_size"],
                "alignof": values["mutable_align"],
                "offsetof": {
                    "loadableTCHead": values["mutable_loadable_offset"],
                },
            },
            "TrustCacheRuntime_t": {
                "sizeof": values["runtime_size"],
                "alignof": values["runtime_align"],
                "offsetof": {
                    "image4RT": values["runtime_image4rt"],
                    "allowSecondStaticTC": values["runtime_allow_second"],
                    "allowEngineeringTC": values["runtime_allow_engineering"],
                    "allowLegacyTC": values["runtime_allow_legacy"],
                    "staticTCHead": values["runtime_static"],
                    "engineeringTCHead": values["runtime_engineering"],
                    "mutableRT": values["runtime_mutable"],
                },
            },
            "TrustCache_t": {
                "sizeof": values["cache_size"],
                "alignof": values["cache_align"],
                "offsetof": {
                    "next": values["cache_next"],
                    "prev": values["cache_prev"],
                    "type": values["cache_type"],
                    "moduleSize": values["cache_module_size"],
                    "module": values["cache_module"],
                },
            },
        },
        "has_types": bool(values["has_types"]),
    }


def _header_origin(path_text, work):
    text = path_text.replace("\\", "/")
    work_text = str(Path(work).resolve()).replace("\\", "/")
    if text.startswith(work_text):
        text = text[len(work_text) :].lstrip("/")
        root = "work"
    else:
        root = "external"
    marker = "TrustCache/"
    if marker in text:
        text = text[text.index(marker) :]
    else:
        text = Path(text).name
    return {"root": root, "path": text}


def _probe_flags(record):
    args = list(record.get("arguments", []))
    source = record.get("file")
    if not args or not isinstance(source, str):
        raise InputInvalid("unexpected compile record")
    flags = [args[0]]
    skip = False
    for arg in args[1:]:
        if skip:
            skip = False
            continue
        if arg in ("-o", "-MF", "-MT", "-MQ"):
            skip = True
            continue
        if arg in ("-c", "-S", "-E", "-emit-llvm", "-M", "-MM"):
            continue
        flags.append(arg)
    flags = [f for f in flags if f != source]
    return flags, args, source


def probe_abi(work):
    """Compile the independent probe with kern_trustcache's own Clang flags."""
    work = Path(work).resolve()
    obj_dir = work / "ios-obj-kernel/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT"
    record_path = obj_dir / "kern_trustcache.o.json"
    record = read_json(record_path, "kern_trustcache compile record")
    if record.get("directory") != str(obj_dir):
        raise InputInvalid("unexpected kern_trustcache compile record")
    flags, args, source = _probe_flags(record)
    if args.count("-o") != 1:
        raise InputInvalid("unexpected kern_trustcache compile record")
    env = dict(os.environ)
    for key in ("CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH"):
        env.pop(key, None)
    env["LC_ALL"] = "C"
    probe = HERE / "tools/xnu/trustcache_abi.c"
    result = subprocess.run(
        [*flags, str(probe), "-S", "-emit-llvm", "-o", "-"],
        cwd=obj_dir,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise InputInvalid("ABI probe compile failed")
    parsed = _parse_abi_ir(result.stdout)
    if not parsed["has_types"]:
        raise InputInvalid("TrustCache headers unavailable to probe")
    headers = []
    dep_result = subprocess.run(
        [*flags, "-E", "-M", str(probe)],
        cwd=obj_dir,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if dep_result.returncode == 0:
        tokens = dep_result.stdout.replace("\\\n", " ").split()
        for token in tokens[1:]:
            if "TrustCache" in token:
                headers.append(_header_origin(token, work))
    headers = sorted(
        {(h["root"], h["path"]): h for h in headers}.values(),
        key=lambda h: (h["root"], h["path"]),
    )
    pre_cmd = [*flags, "-E", source]
    pre_result = subprocess.run(
        pre_cmd, cwd=obj_dir, env=env, capture_output=True, text=True, check=False
    )
    branch = "unknown"
    if pre_result.returncode == 0:
        text = pre_result.stdout
        if (
            "trust_cache_mut_rt_storage" in text
            and "ppl_trust_cache_mut_rt" not in text
        ):
            branch = "storage-declared"
        elif "ppl_trust_cache_mut_rt" in text:
            branch = "ppl-monitor"
    obj = obj_dir / "kern_trustcache.o"
    objects = {}
    for symbol in (STORAGE_SYMBOL, LOCK_SYMBOL):
        info = object_symbol(obj, symbol) if obj.is_file() else None
        objects[symbol] = info
    parsed.update(
        {
            "headers": headers,
            "branch": branch,
            "objects": objects,
            "compile_record_sha256": canonical_sha256(
                {"args": args, "file": display_path(source), "dir": "bsd/DEVELOPMENT"}
            ),
        }
    )
    return parsed


_DWARF_CACHE = {}


def _dwarf_dies(obj):
    """Parse `llvm-dwarfdump --debug-info` into offset-indexed DIEs."""
    key = str(obj)
    if key in _DWARF_CACHE:
        return _DWARF_CACHE[key]
    try:
        out = subprocess.run(
            ["llvm-dwarfdump", "--debug-info", key],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        out = None
    if out is None or out.returncode != 0:
        _DWARF_CACHE[key] = None
        return None
    order = []
    current = None
    for line in out.stdout.splitlines():
        header = re.match(r"^\s*(0x[0-9a-f]+):\s+(DW_TAG_\w+)\s*$", line)
        if header:
            current = {
                "offset": int(header.group(1), 16),
                "tag": header.group(2),
                "attrs": {},
            }
            order.append(current)
            continue
        if current is None:
            continue
        attr = re.match(r"^\s+(DW_AT_\w+)\s+\((.*)\)\s*$", line)
        if attr:
            current["attrs"][attr.group(1)] = attr.group(2).strip()
    dies = {die["offset"]: die for die in order}
    _DWARF_CACHE[key] = (dies, order)
    return _DWARF_CACHE[key]


def _dwarf_int(value):
    if not isinstance(value, str):
        return None
    text = value.strip().split()[0] if value.strip() else ""
    try:
        return int(text, 0) if text else None
    except ValueError:
        try:
            return int(text, 16)
        except ValueError:
            return None


def _dwarf_ref(value):
    if not isinstance(value, str):
        return None
    match = re.match(r"^(0x[0-9a-f]+)", value.strip())
    return int(match.group(1), 16) if match else None


def _dwarf_name(value):
    if not isinstance(value, str):
        return None
    match = re.match(r'^"(.*)"$', value.strip())
    return match.group(1) if match else None


def _dwarf_type_size(state, offset, depth=0):
    dies, order = state
    if depth > 16 or offset not in dies:
        return None
    die = dies[offset]
    tag = die["tag"]
    attrs = die["attrs"]
    if tag in (
        "DW_TAG_pointer_type",
        "DW_TAG_reference_type",
        "DW_TAG_rvalue_reference_type",
    ):
        return 8
    size = _dwarf_int(attrs.get("DW_AT_byte_size"))
    if tag == "DW_TAG_array_type":
        element = _dwarf_type_size(
            state, _dwarf_ref(attrs.get("DW_AT_type")), depth + 1
        )
        if element is None:
            return None
        total = 1
        start = next(i for i, d in enumerate(order) if d["offset"] == offset)
        for child in order[start + 1 :]:
            if child["tag"] != "DW_TAG_subrange_type":
                break
            count = _dwarf_int(child["attrs"].get("DW_AT_count"))
            if count is None:
                upper = _dwarf_int(child["attrs"].get("DW_AT_upper_bound"))
                count = None if upper is None else upper + 1
            if count is None:
                return None
            total *= count
        return element * total
    if tag in (
        "DW_TAG_typedef",
        "DW_TAG_const_type",
        "DW_TAG_volatile_type",
        "DW_TAG_restrict_type",
        "DW_TAG_atomic_type",
    ):
        if isinstance(size, int) and size > 0:
            return size
        return _dwarf_type_size(state, _dwarf_ref(attrs.get("DW_AT_type")), depth + 1)
    return size


def _dwarf_object_size(obj, name):
    """Measure a variable's object size from the object's own DWARF record."""
    state = _dwarf_dies(obj)
    if state is None:
        return None
    order = state[1]
    for candidate in (name, name.lstrip("_")):
        for die in order:
            if die["tag"] != "DW_TAG_variable":
                continue
            if _dwarf_name(die["attrs"].get("DW_AT_name")) != candidate:
                continue
            target = _dwarf_ref(die["attrs"].get("DW_AT_type"))
            size = _dwarf_type_size(state, target)
            if isinstance(size, int) and size > 0:
                return size
    return None


def object_symbol(obj, name):
    """Read size, binding, section and alignment hints from a Mach-O object."""
    try:
        out = subprocess.run(
            ["llvm-nm", "-S", "-m", str(obj)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    pattern = re.compile(r"^([0-9a-f]+)\s+\(([^)]+)\)\s+(\S+)\s+(\S+)$")
    for line in out.stdout.splitlines():
        match = pattern.match(line.strip())
        if not match:
            continue
        addr, section, binding, sym = match.groups()
        if sym != name:
            continue
        # llvm-nm -S -m does not show size in every version; parse -S output too.
        size = None
        try:
            plain = subprocess.run(
                ["llvm-nm", "-S", str(obj)],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            if plain.returncode == 0:
                for row in plain.stdout.splitlines():
                    parts = row.split()
                    if len(parts) == 4 and parts[3] == name:
                        size = int(parts[1], 16)
                    elif len(parts) == 3 and parts[2] == name and addr == "0":
                        size = None
        except (OSError, subprocess.SubprocessError):
            size = None
        if not isinstance(size, int) or size <= 0:
            measured = _dwarf_object_size(obj, name)
            if isinstance(measured, int) and measured > 0:
                size = measured
        return {
            "name": name,
            "size": size,
            "binding": "external" if binding.startswith("external") else binding,
            "section": section,
            "address": int(addr, 16),
        }
    return None


def symbol_table_from_member(member_path, extra_names=()):
    """Return symbol ranges relative to the image base using llvm-nm."""
    out = subprocess.run(
        ["llvm-nm", "-S", "-n", str(member_path)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if out.returncode != 0:
        raise InputInvalid("llvm-nm failed on member")
    symbols = {}
    table = []
    extra = set(extra_names)
    for line in out.stdout.splitlines():
        parts = line.split()
        if len(parts) != 4:
            continue
        addr_s, size_s, kind, name = parts
        if kind not in "SsTtBbDd":
            continue
        try:
            addr = int(addr_s, 16)
            size = int(size_s, 16)
        except ValueError:
            continue
        table.append({"name": name, "offset_rel": addr, "size": size})
        if name in extra:
            symbols[name] = addr
    table.sort(key=lambda e: (e["offset_rel"], e["name"]))
    return symbols, table


def _e1(manifest, digest, observed_runs, normal_runs, normal_present):
    missing = []
    reasons = []
    consistency = manifest.get("consistency") or {}
    for key in ("code_identical", "integrity_fields_identical", "fixups_roundtrip"):
        if key not in consistency:
            missing.append(f"consistency.{key}")
        elif consistency.get(key) is not True:
            reasons.append(f"consistency.{key}")
    for run in [*observed_runs, *normal_runs]:
        tm = run["trace_manifest"]
        if "window_complete" not in tm:
            missing.append("trace window flag: " + str(run.get("run_id")))
        elif tm.get("window_complete") is not True:
            reasons.append("trace window incomplete: " + str(run.get("run_id")))
    if reasons:
        status = "fail"
    elif missing:
        status = "unknown"
    else:
        status = "pass"
    if status == "pass" and not normal_present:
        actual = "observed bindings verified; normal group not linked"
    else:
        actual = "bindings match" if status == "pass" else ", ".join(reasons + missing)
    return {
        "id": "E1",
        "status": status,
        "reason": None
        if status == "pass"
        else "; ".join(reasons + [m + " missing" for m in missing]),
        "run_refs": [r.get("run_id") for r in [*observed_runs, *normal_runs]],
        "evidence_refs": ["bundle.manifest", "trace_manifest"],
        "expected": "all digests and trace bindings match the frozen bundle",
        "actual": actual,
    }


def audit(bundle, evidence, work=None, prelink=None, cache=None):
    """Recompute digests on the bundle and evidence, then judge E1-E6."""
    env = environment_record()
    base = {
        "schema_version": SCHEMA,
        "base_sha": None,
        "experiment_sha": experiment_sha(),
        "stage": "audit",
        "status": "not-run",
        "exit_code": EXIT_NOT_RUN,
        "reason": None,
        "environment": env,
        "inputs": {},
        "unverified": [],
    }
    try:
        manifest, files = _load_manifest(bundle)
        digest = manifest["manifest_sha256"]
        if cache is not None:
            cache_digest, cache_state, cache_reason = _cache_identity(cache)
            if cache_state != "present":
                raise InputInvalid(
                    "cache input invalid: " + (cache_reason or cache_state)
                )
            if cache_digest != (manifest.get("inputs") or {}).get("cache_sha256"):
                raise InputInvalid("cache digest differs from bundle inputs")
        if prelink is not None:
            pins, pin_reason = _read_pinned(prelink)
            if not pins:
                raise InputInvalid(pin_reason or "prelink reader invalid")
            if pins != (manifest.get("inputs") or {}).get("prelink"):
                raise InputInvalid("prelink digests differ from bundle inputs")
        base["base_sha"] = manifest.get("base_sha")
        binding = _manifest_binding(manifest, digest)
        evidence_path = Path(evidence)
        observed_bytes = evidence_path.read_bytes() if evidence_path.is_file() else None
        if observed_bytes is None:
            raise InputInvalid("missing observed evidence file")
        observed_sha = sha256_hex(observed_bytes)
        observed, observed_runs, _ = _load_runs_file(
            evidence_path, "observed", digest, manifest
        )
        if observed.get("mode") != "observed":
            raise InputInvalid("evidence file is not observed mode")
        if not observed_runs:
            raise InputInvalid("observed record has no runs")
        normal = None
        normal_runs = []
        normal_present = False
        normal_sha = None
        normal_ref = observed.get("normal_ref")
        if normal_ref is not None:
            if not isinstance(normal_ref, dict):
                raise InputInvalid("malformed normal_ref")
            name = normal_ref.get("file")
            if name != "baseline.json":
                raise InputInvalid("normal_ref must name baseline.json")
            ref_sha = normal_ref.get("sha256")
            if not isinstance(ref_sha, str) or not HEX64.match(ref_sha):
                raise InputInvalid("normal_ref digest invalid")
            if normal_ref.get("bundle_sha256") != digest:
                raise InputInvalid("normal_ref bundle digest mismatch")
            ref_path = evidence_path.parent / name
            try:
                ref_resolved = ref_path.resolve()
                parent_resolved = evidence_path.parent.resolve()
            except OSError as exc:
                raise InputInvalid("normal_ref cannot be resolved") from exc
            if ref_resolved.parent != parent_resolved or not ref_resolved.is_file():
                raise InputInvalid("normal_ref escapes evidence directory or missing")
            ref_bytes = ref_resolved.read_bytes()
            normal_sha = sha256_hex(ref_bytes)
            if normal_sha != ref_sha:
                raise InputInvalid("normal_ref digest mismatch")
            try:
                normal = json.loads(ref_bytes)
            except ValueError as exc:
                raise InputInvalid("normal record invalid") from exc
            if (
                not isinstance(normal, dict)
                or normal.get("kind") != "trustcache_runs"
                or normal.get("mode") != "normal"
            ):
                raise InputInvalid("normal record kind or mode invalid")
            if normal.get("bundle_sha256") != digest:
                raise InputInvalid("normal record bundle digest mismatch")
            normal_runs = normal.get("runs")
            if not isinstance(normal_runs, list) or not normal_runs:
                raise InputInvalid("normal record has no runs")
            for run in normal_runs:
                _require_trace_binding(run, manifest, digest)
                if run["trace_manifest"]["group"] != manifest["group"]:
                    raise InputInvalid("normal trace group mismatch")
            normal_ids = [r.get("run_id") for r in normal_runs]
            if normal_ref.get("run_ids") != normal_ids:
                raise InputInvalid("normal_ref run_ids mismatch")
            normal_present = True
        base["inputs"] = {
            "bundle_manifest_sha256": digest,
            "bundle_files_verified": len(files),
            "observed_sha256": observed_sha,
            "observed_run_ids": [r.get("run_id") for r in observed_runs],
            "normal_sha256": normal_sha,
            "normal_run_ids": [r.get("run_id") for r in normal_runs]
            if normal_present
            else None,
            "normal_ref_present": normal_ref is not None,
        }
        abi = manifest.get("abi")
        abi_source = "bundle-recorded"
        if work is not None:
            if not Path(work).is_dir():
                raise InputInvalid("work tree missing for ABI probe")
            probed = probe_abi(work)
            if not isinstance(abi, dict) or canonical(probed) != canonical(abi):
                raise InputInvalid("ABI probe differs from frozen bundle record")
            abi_source = "work-probe"
        else:
            base["unverified"].append(
                "ABI probe was not re-executed because no work tree was supplied"
            )
        base["inputs"]["abi_source"] = abi_source
        base["abi"] = abi
        e1 = _e1(manifest, digest, observed_runs, normal_runs, normal_present)
        e6, e6_reasons, e6_ok = _e6(
            manifest, normal_runs, observed_runs, normal_present
        )
        per_run = []
        reasons = set(e6_reasons)
        criteria = {"E1": e1, "E6": e6}
        e2_runs = []
        e3_runs = []
        e4_runs = []
        e5_runs = []
        coverage_runs = []
        max_end = None
        for run in observed_runs:
            items, run_reasons, cov = _evaluate_observation(run, manifest, abi)
            reasons.update(run_reasons)
            if cov is None:
                cov = {
                    "complete": False,
                    "all_in_bounds": False,
                    "problems": {"coverage-gap"},
                    "max_end": None,
                }
            for key in ("E2", "E3", "E4", "E5"):
                criteria.setdefault(key + ":" + str(run.get("run_id")), items[key])
            e2_runs.append(items["E2"])
            e3_runs.append(items["E3"])
            e4_runs.append(items["E4"])
            e5_runs.append(items["E5"])
            coverage_runs.append(
                {
                    "run_id": run.get("run_id"),
                    "complete": cov["complete"],
                    "all_in_bounds": cov["all_in_bounds"],
                    "max_end": cov["max_end"],
                    "problems": sorted(cov["problems"]),
                }
            )
            per_run.append(
                {
                    "run_id": run.get("run_id"),
                    "criteria": items,
                    "coverage": {
                        "complete": cov["complete"],
                        "all_in_bounds": cov["all_in_bounds"],
                        "max_end": cov["max_end"],
                    },
                }
            )
            if isinstance(cov["max_end"], int):
                max_end = (
                    cov["max_end"] if max_end is None else max(max_end, cov["max_end"])
                )

        def aggregate(items, ident):
            statuses = {i["status"] for i in items}
            if not items:
                return {
                    "id": ident,
                    "status": "unknown",
                    "reason": "missing observation",
                    "run_refs": [],
                    "evidence_refs": [],
                    "expected": None,
                    "actual": None,
                }
            if "fail" in statuses:
                status = "fail"
            elif "unknown" in statuses:
                status = "unknown"
            else:
                status = "pass"
            reasons_text = [i["reason"] for i in items if i["reason"]]
            return {
                "id": ident,
                "status": status,
                "reason": "; ".join(dict.fromkeys(reasons_text))
                if reasons_text
                else None,
                "run_refs": [r.get("run_id") for r in observed_runs],
                "evidence_refs": ["observation." + ident],
                "expected": items[0].get("expected"),
                "actual": [i.get("actual") for i in items],
            }

        for key, items in (
            ("E2", e2_runs),
            ("E3", e3_runs),
            ("E4", e4_runs),
            ("E5", e5_runs),
        ):
            criteria[key] = aggregate(items, key)
        if not normal_present:
            reasons.add("repeat-invalid")
        # Determine verdict.
        all_pass = all(
            criteria[k]["status"] == "pass"
            for k in ("E1", "E2", "E3", "E4", "E5", "E6")
        )
        coverage_complete = bool(coverage_runs) and all(
            c["complete"] and c["all_in_bounds"] for c in coverage_runs
        )
        refuted = (
            not all_pass
            and criteria["E1"]["status"] == "pass"
            and criteria["E2"]["status"] == "pass"
            and criteria["E6"]["status"] == "pass"
            and coverage_complete
            and e6_ok
            and all(
                item["status"] in ("pass", "fail") and item.get("actual") == "in-bounds"
                for item in e3_runs
            )
        )
        if all_pass:
            verdict = "supported"
            exit_code = EXIT_OK
            reasons = set()
            status = "supported"
            reason_text = None
        elif refuted:
            verdict = "refuted"
            exit_code = EXIT_OK
            reasons = set()
            status = "refuted"
            reason_text = None
        else:
            verdict = "inconclusive"
            exit_code = EXIT_INCONCLUSIVE
            status = "inconclusive"
            reasons = {r for r in reasons if r in INCONCLUSIVE_REASONS}
            if not reasons:
                reasons = {"coverage-gap"}
            reason_text = ", ".join(sorted(reasons))
        origin = {
            **base,
            "status": status,
            "exit_code": exit_code,
            "reason": reason_text,
            "bundle": {
                "manifest_sha256": digest,
                "group": manifest.get("group"),
                "collection_sha256": binding["collection_sha256"],
                "member_sha256": binding["member_sha256"],
                "amfi_sha256": binding["amfi_sha256"],
                "input_sha256": binding["input_sha256"],
                "files_verified": len(files),
            },
            "normal": {
                "sha256": normal_sha,
                "run_ids": [r.get("run_id") for r in normal_runs]
                if normal_present
                else None,
                "present": normal_present,
            },
            "observed": {
                "sha256": observed_sha,
                "run_ids": [r.get("run_id") for r in observed_runs],
            },
            "E1": criteria["E1"],
            "E2": criteria["E2"],
            "E3": criteria["E3"],
            "E4": criteria["E4"],
            "E5": criteria["E5"],
            "E6": criteria["E6"],
            "coverage": {
                "runs": coverage_runs,
                "complete": bool(coverage_runs)
                and all(c["complete"] for c in coverage_runs),
                "all_in_bounds": bool(coverage_runs)
                and all(c["complete"] and c["all_in_bounds"] for c in coverage_runs),
                "max_end": max_end,
            },
            "max_end": max_end,
            "run_details": per_run,
            "origin_verdict": verdict,
            "reasons": sorted(reasons) if verdict == "inconclusive" else [],
        }
        return origin
    except InputInvalid as exc:
        base.update(
            {
                "status": "not-run",
                "exit_code": EXIT_NOT_RUN,
                "reason": str(exc),
                "origin_verdict": None,
                "reasons": [],
            }
        )
        return base


def _patch_file_check(name, kind):
    path = HERE / "tools/xnu" / name
    problems = []
    if not path.is_file():
        return ["missing patch " + name]
    text = path.read_text()
    lines = text.splitlines()
    added = [l[1:] for l in lines if l.startswith("+") and not l.startswith("+++")]
    removed = [l[1:] for l in lines if l.startswith("-") and not l.startswith("---")]
    if len(added) != len(removed):
        problems.append("patch changes source line count")
    if not any("trust_cache_mut_rt_storage" in l for l in added):
        problems.append("patch does not declare storage symbol")
    if any(re.search(r"\bstatic\b", l) for l in added):
        problems.append("patch makes storage static")
    if "[56]" not in "".join(added):
        problems.append("patch missing 56 byte zero region")
    return problems


def _segment_list(manifest):
    return manifest.get("loaded_segments")


def _diff_ranges(base_bytes, other_bytes):
    ranges = []
    limit = min(len(base_bytes), len(other_bytes))
    if len(base_bytes) != len(other_bytes):
        ranges.append(
            {"offset": limit, "length": abs(len(base_bytes) - len(other_bytes))}
        )
    i = 0
    while i < limit:
        if base_bytes[i] != other_bytes[i]:
            start = i
            while i < limit and base_bytes[i] != other_bytes[i]:
                i += 1
            ranges.append({"offset": start, "length": i - start})
        else:
            i += 1
    return ranges


def _collection_diff_check(base_path, other_path, declared):
    try:
        a = Path(base_path).read_bytes()
        b = Path(other_path).read_bytes()
    except OSError:
        return ["collection unreadable"]
    actual = _diff_ranges(a, b)
    problems = []
    covered = []
    for entry in declared or []:
        if not isinstance(entry, dict):
            problems.append("malformed declared difference")
            continue
        offset = entry.get("offset")
        length = entry.get("length")
        reason = entry.get("reason")
        if (
            not isinstance(offset, int)
            or not isinstance(length, int)
            or offset < 0
            or length <= 0
            or not isinstance(reason, str)
            or not re.search(
                r"mutableRT|derived-identity|pointer", reason, re.IGNORECASE
            )
        ):
            problems.append("declared difference lacks mutableRT-related reason")
            continue
        covered.append((offset, offset + length))
    for diff in actual:
        start = diff["offset"]
        end = start + diff["length"]
        if not any(lo <= start and end <= hi for lo, hi in covered):
            problems.append(f"unlisted collection difference at offset {start}")
        if len(problems) > 3:
            break
    if actual and not declared:
        problems.append("collection differs without declared list")
    return problems


def _missing(value):
    return value is None or value == "" or value == [] or value == {}


def _criterion(ident, problems, unknown, expected, actual, evidence_refs, run_refs=()):
    problems = list(dict.fromkeys(problems))
    unknown = list(dict.fromkeys(unknown))
    if problems:
        status = "fail"
        reason = "; ".join(problems)
        actual_value = problems
    elif unknown:
        status = "unknown"
        reason = "; ".join(unknown)
        actual_value = None
    else:
        status = "pass"
        reason = None
        actual_value = actual
    return {
        "id": ident,
        "status": status,
        "reason": reason,
        "run_refs": list(run_refs),
        "evidence_refs": list(evidence_refs),
        "expected": expected,
        "actual": actual_value,
    }


def parity(base, rebuild, shift, reserve):
    """Compare the four bundles and evaluate C1-C6 before any boot."""
    env = environment_record()
    result = {
        "schema_version": SCHEMA,
        "base_sha": None,
        "experiment_sha": experiment_sha(),
        "stage": "parity",
        "status": "not-run",
        "exit_code": EXIT_NOT_RUN,
        "reason": None,
        "environment": env,
        "inputs": {},
        "unverified": [],
        "ready": False,
    }
    try:
        paths = {
            "baseline": Path(base),
            "rebuild": Path(rebuild),
            "shift": Path(shift),
            "reserve": Path(reserve),
        }
        bundles = {}
        manifests = {}
        for group, path in paths.items():
            manifest, _ = _load_manifest(path)
            if manifest["group"] != group:
                raise InputInvalid(f"{group} bundle has wrong group label")
            bundles[group] = path
            manifests[group] = manifest
        mbase = manifests["baseline"]
        result["base_sha"] = mbase.get("base_sha")
        digests = {g: m.get("manifest_sha256") for g, m in manifests.items()}
        result["inputs"] = {
            "bundles": digests,
            "patches": {
                g: (manifests[g].get("patches") or [{}])[0].get("name")
                if manifests[g].get("patches")
                else None
                for g in ("shift", "reserve")
            },
        }
        # C1: object reuse and link inputs.
        c1_problems = []
        c1_unknown = []
        base_oskext = mbase.get("oskext") or {}
        base_link = mbase.get("link") or {}
        base_kern = mbase.get("kern_trustcache") or {}
        base_filelist = base_link.get("filelist")
        expected_entry = base_kern.get("filelist_entry")
        if not base_oskext.get("sha256"):
            c1_unknown.append("base OSKext object digest missing")
        if "reused_from_b0" not in base_oskext:
            c1_unknown.append("base OSKext reuse flag missing")
        elif base_oskext.get("reused_from_b0") is not False:
            c1_problems.append("base OSKext must record its single compile")
        if "compile_count" not in base_oskext:
            c1_unknown.append("base OSKext compile count missing")
        elif base_oskext.get("compile_count") != 1:
            c1_problems.append("base OSKext compile count is not 1")
        for key in ("compile_record_sha256", "source_sha256", "arguments_sha256"):
            if not base_oskext.get(key):
                c1_unknown.append(f"base OSKext {key} missing")
        if not isinstance(base_filelist, list) or not base_filelist:
            c1_unknown.append("base link filelist missing")
        if not isinstance(expected_entry, str) or expected_entry not in (
            base_filelist if isinstance(base_filelist, list) else []
        ):
            c1_unknown.append("base kern_trustcache filelist entry missing")
        for group in ("rebuild", "shift", "reserve"):
            m = manifests[group]
            link = m.get("link") or {}
            oskext = m.get("oskext") or {}
            kern = m.get("kern_trustcache") or {}
            if not oskext.get("sha256") or not base_oskext.get("sha256"):
                c1_unknown.append(f"{group} or baseline OSKext digest missing")
            elif oskext.get("sha256") != base_oskext.get("sha256"):
                c1_problems.append(f"{group} OSKext object differs from B0")
            if "reused_from_b0" not in oskext:
                c1_unknown.append(f"{group} OSKext reuse flag missing")
            elif oskext.get("reused_from_b0") is not True:
                c1_problems.append(f"{group} OSKext not reused from B0")
            if "compile_count" not in oskext:
                c1_unknown.append(f"{group} OSKext compile count missing")
            elif oskext.get("compile_count") != 0:
                c1_problems.append(f"{group} OSKext was compiled again")
            if _missing(link.get("args")) or _missing(base_link.get("args")):
                c1_unknown.append(f"{group} or baseline link args missing")
            elif link.get("args") != base_link.get("args"):
                c1_problems.append(f"{group} link args differ")
            if _missing(link.get("order")) or _missing(base_link.get("order")):
                c1_unknown.append(f"{group} or baseline link order missing")
            elif link.get("order") != base_link.get("order"):
                c1_problems.append(f"{group} link order differs")
            filelist = link.get("filelist")
            if not isinstance(filelist, list):
                c1_unknown.append(f"{group} normalized filelist missing")
            elif isinstance(base_filelist, list):
                if len(filelist) != len(base_filelist):
                    c1_problems.append(f"{group} normalized filelist length differs")
                else:
                    diffs = [
                        (index, old, new)
                        for index, (old, new) in enumerate(
                            zip(base_filelist, filelist, strict=False)
                        )
                        if old != new
                    ]
                    if len(diffs) != 1:
                        c1_problems.append(
                            f"{group} link filelist must replace only kern_trustcache"
                        )
                    else:
                        index, old, new = diffs[0]
                        if (
                            not isinstance(expected_entry, str)
                            or old != expected_entry
                            or base_filelist.index(old) != index
                            or not isinstance(new, str)
                            or not new
                            or new.startswith(("/", "<work>", "<base>", ".."))
                        ):
                            c1_problems.append(
                                f"{group} link filelist replaces the wrong entry"
                            )
            replaced = link.get("replaced")
            if not isinstance(replaced, list) or not replaced:
                c1_unknown.append(f"{group} link replaced list missing")
            elif (
                len(replaced) != 1
                or not isinstance(replaced[0], dict)
                or replaced[0].get("base_entry") != expected_entry
                or replaced[0].get("role") != "kern_trustcache_object"
            ):
                c1_problems.append(
                    f"{group} link filelist must replace only kern_trustcache"
                )
            if "reused_objects" not in kern:
                c1_unknown.append(f"{group} kern_trustcache reuse flag missing")
            elif kern.get("reused_objects") is not True:
                c1_problems.append(f"{group} did not reuse all other objects")
            before, after = m.get("tree_digest_before"), m.get("tree_digest_after")
            if not before or not after:
                c1_unknown.append(f"{group} tree digest missing")
            elif before != after:
                c1_problems.append(f"{group} original tree changed during build")
            if not oskext.get("compile_record_sha256") or not base_oskext.get(
                "compile_record_sha256"
            ):
                c1_unknown.append(f"{group} or baseline OSKext compile log missing")
            elif oskext.get("compile_record_sha256") != base_oskext.get(
                "compile_record_sha256"
            ):
                c1_problems.append(f"{group} OSKext compile log differs")
        if not mbase.get("tree_digest_before") or not mbase.get("tree_digest_after"):
            c1_unknown.append("baseline tree digest missing")
        elif mbase.get("tree_digest_before") != mbase.get("tree_digest_after"):
            c1_problems.append("baseline original tree changed during build")
        c1 = _criterion(
            "C1",
            c1_problems,
            c1_unknown,
            "OSKext compiled once and reused; only kern_trustcache link entry may differ",
            "all groups reuse B0 objects",
            [
                f"{group}.{key}"
                for group in ("baseline", "rebuild", "shift", "reserve")
                for key in (
                    "oskext",
                    "link",
                    "kern_trustcache",
                    "tree_digest_before",
                    "tree_digest_after",
                )
            ],
        )
        # C2: rebuild loaded content identical to B0.
        c2_problems = []
        c2_unknown = []
        base_segments = _segment_list(mbase)
        rebuild_segments = _segment_list(manifests["rebuild"])
        if not isinstance(base_segments, list) or not base_segments:
            c2_unknown.append("baseline segment list missing")
        if not isinstance(rebuild_segments, list):
            c2_unknown.append("rebuild segment list missing")
        elif isinstance(base_segments, list):
            if len(base_segments) != len(rebuild_segments):
                c2_problems.append("segment count differs")
            else:
                for a, b in zip(base_segments, rebuild_segments, strict=False):
                    for key in ("name", "va_rel", "size", "sha256"):
                        if _missing(a.get(key)) or _missing(b.get(key)):
                            c2_unknown.append(
                                f"segment {a.get('name')} missing {key} evidence"
                            )
                        elif a.get(key) != b.get(key):
                            c2_problems.append(
                                f"segment {a.get('name')} differs in {key}"
                            )
                            break
        rebuild_first_diff = manifests["rebuild"].get("first_diff", "missing")
        if rebuild_first_diff == "missing":
            c2_unknown.append("rebuild first_diff field missing")
        elif rebuild_first_diff is not None:
            c2_problems.append("rebuild records a first difference")
        c2 = _criterion(
            "C2",
            c2_problems,
            c2_unknown,
            "rebuild loaded segments equal B0 byte for byte, including zero fill",
            "identical segment digests",
            [
                "baseline.loaded_segments",
                "rebuild.loaded_segments",
                "rebuild.first_diff",
            ],
        )
        # C3: paired patches preserve attributes and 64-byte size.
        c3_problems = []
        c3_unknown = []
        patch_info = {}
        for group, kind in (("shift", "shift"), ("reserve", "reserve")):
            m = manifests[group]
            patches = m.get("patches")
            if not isinstance(patches, list) or not patches:
                c3_unknown.append(f"{group} patch evidence missing")
                continue
            if len(patches) != 1:
                c3_problems.append(f"{group} must apply exactly one local patch")
                continue
            p = patches[0]
            patch_info[group] = p
            expected_name = f"trustcache-{kind}.patch"
            if _missing(p.get("name")):
                c3_unknown.append(f"{group} patch name missing")
            elif p.get("name") != expected_name:
                c3_problems.append(f"{group} patch name mismatch")
            patch_file = HERE / "tools/xnu" / expected_name
            if not patch_file.is_file():
                c3_unknown.append(f"{expected_name} missing from repository")
            else:
                if _missing(p.get("patch_sha256")):
                    c3_unknown.append(f"{group} patch digest missing")
                elif p.get("patch_sha256") != file_sha256(patch_file):
                    c3_problems.append(f"{group} patch digest mismatch")
                c3_problems.extend(
                    f"{group} {msg}" for msg in _patch_file_check(expected_name, kind)
                )
            base_object = base_kern.get("object_symbol") or {}
            base_symbol = base_object.get("name") or (
                base_kern.get("filelist_entry") and STORAGE_SYMBOL
            )
            if _missing(p.get("symbol")):
                c3_unknown.append(f"{group} patch symbol missing")
            elif not base_symbol or p.get("symbol") not in (
                base_symbol,
                str(base_symbol).lstrip("_"),
            ):
                c3_problems.append(f"{group} symbol renamed")
            if _missing(p.get("binding")):
                c3_unknown.append(f"{group} linkage missing")
            elif p.get("binding") != "external":
                c3_problems.append(f"{group} linkage not external")
            if _missing(base_object.get("section")):
                c3_unknown.append(f"{group} baseline object section missing")
            elif _missing(p.get("section")):
                c3_unknown.append(f"{group} patch section missing")
            elif p.get("section") != base_object.get("section"):
                c3_problems.append(f"{group} section differs from B0")
            if _missing(p.get("size")):
                c3_unknown.append(f"{group} patch size missing")
            elif p.get("size") != OBJECT_SIZE:
                c3_problems.append(f"{group} size is not 64 bytes")
            if _missing(p.get("alignment")):
                c3_unknown.append(f"{group} patch alignment missing")
            elif p.get("alignment") != base_object.get("alignment", 8):
                c3_problems.append(f"{group} alignment changed")
            before, after = p.get("lines_before"), p.get("lines_after")
            if not isinstance(before, int) or not isinstance(after, int):
                c3_unknown.append(f"{group} source line count missing")
            elif before != after:
                c3_problems.append(f"{group} source line count changed")
            zero = p.get("zero_range")
            expected_zero = [0, 56] if kind == "shift" else [8, 64]
            if _missing(zero):
                c3_unknown.append(f"{group} zero range missing")
            elif zero != expected_zero:
                c3_problems.append(f"{group} zero range is not {expected_zero}")
            expected_payload = 56 if kind == "shift" else 0
            if "payload_offset" not in p:
                c3_unknown.append(f"{group} payload offset missing")
            elif p.get("payload_offset") != expected_payload:
                c3_problems.append(f"{group} payload offset mismatch")
            if _missing(p.get("source_sha256")) or _missing(
                base_kern.get("source_sha256")
            ):
                c3_unknown.append(f"{group} or baseline source digest missing")
            elif p.get("source_sha256") != base_kern.get("source_sha256"):
                c3_problems.append(f"{group} source base differs from B0")
            object_digest = (m.get("kern_trustcache") or {}).get("object_sha256")
            if _missing(p.get("object_sha256")) or _missing(object_digest):
                c3_unknown.append(f"{group} object digest evidence missing")
            elif p.get("object_sha256") != object_digest:
                c3_problems.append(f"{group} object digest mismatch")
            if p.get("text_size") is None:
                c3_unknown.append(f"{group} code length missing")
            elif base_kern.get("text_size") is not None and p.get(
                "text_size"
            ) != base_kern.get("text_size"):
                c3_problems.append(f"{group} code length differs from B0")
        if len(patch_info) == 2:
            a, b = patch_info["shift"], patch_info["reserve"]
            for key in (
                "symbol",
                "binding",
                "section",
                "size",
                "alignment",
                "lines_before",
                "lines_after",
                "text_size",
            ):
                if _missing(a.get(key)) or _missing(b.get(key)):
                    c3_unknown.append(f"patch pair {key} evidence missing")
                elif a.get(key) != b.get(key):
                    c3_problems.append(f"patch pair differs in {key}")
            if _missing(a.get("patch_sha256")) or _missing(b.get("patch_sha256")):
                c3_unknown.append("patch pair digest evidence missing")
            elif a.get("patch_sha256") == b.get("patch_sha256"):
                c3_problems.append("shift and reserve patches are identical")
        obj_symbols = {}
        for group in ("shift", "reserve"):
            sym = (manifests[group].get("kern_trustcache") or {}).get("object_symbol")
            obj_symbols[group] = sym
            if not isinstance(sym, dict):
                c3_unknown.append(f"{group} object symbol evidence missing")
                continue
            base_object = base_kern.get("object_symbol") or {}
            base_symbol = base_object.get("name")
            if not base_symbol:
                c3_unknown.append(f"{group} baseline object symbol missing")
            elif _missing(sym.get("name")):
                c3_unknown.append(f"{group} object symbol name missing")
            elif sym.get("name") != base_symbol:
                c3_problems.append(f"{group} object symbol name mismatch")
            if _missing(sym.get("binding")):
                c3_unknown.append(f"{group} object symbol linkage missing")
            elif sym.get("binding") != "external":
                c3_problems.append(f"{group} object symbol not external")
            if _missing(base_object.get("section")) or _missing(sym.get("section")):
                c3_unknown.append(f"{group} object symbol section evidence missing")
            elif sym.get("section") != base_object.get("section"):
                c3_problems.append(f"{group} object symbol section differs")
            if _missing(sym.get("alignment")):
                c3_unknown.append(f"{group} object symbol alignment missing")
            elif sym.get("alignment") != base_object.get("alignment", 8):
                c3_problems.append(f"{group} object symbol alignment differs")
            if _missing(sym.get("size")):
                c3_unknown.append(f"{group} object symbol size missing")
            elif sym.get("size") != OBJECT_SIZE:
                c3_problems.append(f"{group} object symbol size mismatch")
        if len(obj_symbols) == 2 and all(
            isinstance(v, dict) for v in obj_symbols.values()
        ):
            for key in ("binding", "section", "size", "alignment"):
                if _missing(obj_symbols["shift"].get(key)) or _missing(
                    obj_symbols["reserve"].get(key)
                ):
                    c3_unknown.append(f"object symbols {key} evidence missing")
                elif obj_symbols["shift"].get(key) != obj_symbols["reserve"].get(key):
                    c3_problems.append(f"object symbols differ in {key}")
        c3 = _criterion(
            "C3",
            c3_problems,
            c3_unknown,
            "paired patches keep symbol, external linkage, section, alignment, lines and 64 bytes",
            "patch attributes match",
            [
                "shift.patches[0]",
                "reserve.patches[0]",
                "tools/xnu/trustcache-shift.patch",
                "tools/xnu/trustcache-reserve.patch",
                "baseline.kern_trustcache.object_symbol",
                "shift.kern_trustcache.object_symbol",
                "reserve.kern_trustcache.object_symbol",
            ],
        )
        # C4: symbol drift and collection differences.
        c4_problems = []
        c4_unknown = []
        base_symbols = mbase.get("symbols") or {}
        object_start = (mbase.get("layout") or {}).get("object_start_rel")
        shift_symbols = manifests["shift"].get("symbols")
        reserve_symbols = manifests["reserve"].get("symbols")
        if not isinstance(base_symbols, dict) or not base_symbols:
            c4_unknown.append("baseline symbol table missing")
            base_symbols = {}
        if not isinstance(shift_symbols, dict) or not shift_symbols:
            c4_unknown.append("shift symbol table missing")
            shift_symbols = {}
        if not isinstance(reserve_symbols, dict) or not reserve_symbols:
            c4_unknown.append("reserve symbol table missing")
            reserve_symbols = {}
        if shift_symbols and reserve_symbols and shift_symbols != reserve_symbols:
            c4_problems.append("shift and reserve symbol addresses differ")

        def boundaries(segs):
            return [
                (s.get("name"), s.get("va_rel"), s.get("size"))
                for s in segs or []
                if isinstance(s, dict)
            ]

        base_segments = mbase.get("segments")
        base_bounds = boundaries(base_segments)
        if not base_bounds:
            c4_unknown.append("baseline segment boundaries missing")
        for group, symbols in (("shift", shift_symbols), ("reserve", reserve_symbols)):
            group_segments = manifests[group].get("segments")
            group_bounds = boundaries(group_segments)
            if not group_bounds:
                c4_unknown.append(f"{group} segment boundaries missing")
            elif base_bounds and group_bounds != base_bounds:
                c4_problems.append(f"{group} segment boundaries differ from B0")
            if not symbols or not base_symbols:
                continue
            if set(symbols) != set(base_symbols):
                missing = set(base_symbols) ^ set(symbols)
                c4_problems.append(
                    f"{group} symbol set differs from B0: {sorted(missing)[:3]}"
                )
                continue
            for name, new in symbols.items():
                old = base_symbols[name]
                if not isinstance(old, int) or not isinstance(new, int):
                    c4_problems.append(f"{group} symbol {name} is not an offset")
                    break
                delta = new - old
                if delta == 0:
                    continue
                if delta == 56:
                    continue
                if delta == 64:
                    align = (manifests[group].get("symbol_alignments") or {}).get(name)
                    if align == 16:
                        continue
                c4_problems.append(f"{group} symbol {name} drift {delta} unexplained")
                break
            if not isinstance(object_start, int):
                c4_unknown.append("baseline object start missing")
            else:
                for name, old in base_symbols.items():
                    if (
                        isinstance(old, int)
                        and old < object_start
                        and isinstance(symbols.get(name), int)
                        and symbols[name] != old
                    ):
                        c4_problems.append(
                            f"{group} symbol {name} before object drifted"
                        )
                        break
            base_entry = next(
                (f for f in mbase.get("files") or [] if f.get("role") == "collection"),
                None,
            )
            group_file = next(
                (
                    f
                    for f in manifests[group].get("files") or []
                    if f.get("role") == "collection"
                ),
                None,
            )
            if base_entry is None:
                c4_unknown.append("baseline collection file entry missing")
            elif group_file is None:
                c4_unknown.append(f"{group} collection file entry missing")
            else:
                base_collection = bundles["baseline"] / base_entry["relative_name"]
                group_collection = bundles[group] / group_file["relative_name"]
                if not base_collection.is_file() or not group_collection.is_file():
                    c4_unknown.append(f"{group} collection file missing")
                elif "collection_differences" not in manifests[group]:
                    c4_unknown.append(f"{group} collection difference list missing")
                else:
                    declared = manifests[group].get("collection_differences")
                    for problem in _collection_diff_check(
                        base_collection, group_collection, declared
                    ):
                        if problem == "collection unreadable":
                            c4_unknown.append(f"{group} {problem}")
                        else:
                            c4_problems.append(f"{group} {problem}")
        shift_bounds = boundaries(manifests["shift"].get("segments"))
        reserve_bounds = boundaries(manifests["reserve"].get("segments"))
        if shift_bounds and reserve_bounds and shift_bounds != reserve_bounds:
            c4_problems.append("shift and reserve segment boundaries differ")
        c4 = _criterion(
            "C4",
            c4_problems,
            c4_unknown,
            "symbol and segment boundaries pinned; only listed mutableRT pointer diffs",
            "symbol drift explained by 56 bytes and alignment",
            [
                "baseline.symbols",
                "rebuild.symbols",
                "shift.symbols",
                "reserve.symbols",
                "baseline.segments",
                "shift.segments",
                "reserve.segments",
                "shift.collection_differences",
                "reserve.collection_differences",
                "baseline.files[collection]",
                "shift.files[collection]",
                "reserve.files[collection]",
                "shift.symbol_alignments",
                "reserve.symbol_alignments",
                "baseline.layout.object_start_rel",
            ],
        )
        # C5: layout adjacency, zero init and reserve coverage.
        c5_problems = []
        c5_unknown = []
        reserve_layout = manifests["reserve"].get("layout") or {}
        origin_max_end = reserve_layout.get("max_access_end")
        for group, kind in (("shift", "shift"), ("reserve", "reserve")):
            layout = manifests[group].get("layout") or {}
            p = (manifests[group].get("patches") or [{}])[0]
            obj_ref = (manifests[group].get("kern_trustcache") or {}).get(
                "object_symbol"
            ) or {}
            if _missing(layout.get("object_size")):
                c5_unknown.append(f"{group} object size missing")
            elif layout.get("object_size") != OBJECT_SIZE:
                c5_problems.append(f"{group} object size is not 64")
            start = layout.get("object_start_rel")
            if not isinstance(start, int):
                c5_unknown.append(f"{group} object start missing")
            else:
                if _missing(layout.get("lock_symbol")):
                    c5_unknown.append(f"{group} lock symbol missing")
                elif layout.get("lock_symbol") != LOCK_SYMBOL:
                    c5_problems.append(f"{group} lock symbol mismatch")
                if _missing(layout.get("lock_offset_rel")):
                    c5_unknown.append(f"{group} lock offset missing")
                elif layout.get("lock_offset_rel") != start + OBJECT_SIZE:
                    c5_problems.append(f"{group} lock not at object start + 64")
                if _missing(layout.get("next_symbol")):
                    c5_unknown.append(f"{group} next symbol missing")
                elif layout.get("next_symbol") != LOCK_SYMBOL:
                    c5_problems.append(f"{group} symbol after object is not lock")
            zero = layout.get("zero_regions")
            expected = (
                [{"start_rel": 0, "end_rel": 56, "all_zero": True}]
                if kind == "shift"
                else [{"start_rel": 8, "end_rel": 64, "all_zero": True}]
            )
            if not isinstance(zero, list) or not zero:
                c5_unknown.append(f"{group} zero region evidence missing")
            elif zero != expected:
                c5_problems.append(f"{group} initial zero region invalid")
            if "zero_verified" not in layout:
                c5_unknown.append(f"{group} zero verification flag missing")
            elif layout.get("zero_verified") is not True:
                c5_problems.append(f"{group} initial zero bytes not verified")
            expected_zero = [0, 56] if kind == "shift" else [8, 64]
            if _missing(p.get("zero_range")):
                c5_unknown.append(f"{group} patch zero range missing")
            elif p.get("zero_range") != expected_zero:
                c5_problems.append(f"{group} patch zero range disagree")
            if _missing(obj_ref.get("alignment")):
                c5_unknown.append(f"{group} object alignment missing")
            elif obj_ref.get("alignment") != 8:
                c5_problems.append(f"{group} object alignment not 8")
            if kind == "reserve":
                if not isinstance(origin_max_end, int):
                    c5_unknown.append("reserve max access end missing")
                elif origin_max_end <= 0:
                    c5_problems.append("reserve max access end invalid")
                elif origin_max_end > OBJECT_SIZE:
                    c5_problems.append("reserve max access end exceeds 64 bytes")
                elif (
                    isinstance(start, int)
                    and zero == [{"start_rel": 8, "end_rel": 64, "all_zero": True}]
                    and origin_max_end > zero[0]["end_rel"]
                ):
                    c5_problems.append("reserve zero region does not cover max end")
        c5 = _criterion(
            "C5",
            c5_problems,
            c5_unknown,
            "lock follows 64-byte object, zero region covers reserve access end",
            "layout verified; reserve coverage within 64",
            [
                "shift.layout",
                "reserve.layout",
                "shift.layout.zero_regions",
                "reserve.layout.zero_regions",
                "reserve.layout.max_access_end",
                "shift.patches[0].zero_range",
                "reserve.patches[0].zero_range",
                "shift.kern_trustcache.object_symbol",
                "reserve.kern_trustcache.object_symbol",
            ],
        )
        # C6: environment consistency across all four bundles.
        c6_problems = []
        c6_unknown = []
        envs = {}
        for group in ("baseline", "rebuild", "shift", "reserve"):
            environment = manifests[group].get("environment")
            if not isinstance(environment, dict):
                c6_unknown.append(f"{group} environment template missing")
                continue
            if "observation_switch" not in environment:
                c6_unknown.append(f"{group} observation switch not listed separately")
            if _missing(environment.get("template")):
                c6_unknown.append(f"{group} boot template missing")
            elif environment.get("template") != "v0.28-scaled-early-model":
                c6_problems.append(f"{group} boot template differs")
            missing = [k for k in ENV_KEYS if environment.get(k) in (None, "")]
            if missing:
                c6_unknown.append(f"{group} environment missing " + ",".join(missing))
            envs[group] = {k: environment.get(k) for k in ENV_KEYS}
        if len(envs) == 4:
            reference = envs["baseline"]
            for group in ("rebuild", "shift", "reserve"):
                for key in ENV_KEYS:
                    if reference.get(key) in (None, "") or envs[group].get(key) in (
                        None,
                        "",
                    ):
                        continue
                    if envs[group].get(key) != reference.get(key):
                        c6_problems.append(f"{group} environment differs in {key}")
        c6 = _criterion(
            "C6",
            c6_problems,
            c6_unknown,
            "QEMU, firmware, loader, args, cache and canonical ADT match across groups",
            "environment identical; observation switch separate",
            [
                f"{group}.environment"
                for group in ("baseline", "rebuild", "shift", "reserve")
            ]
            + ["environment.template", "environment.observation_switch"],
        )
        criteria = {c["id"]: c for c in (c1, c2, c3, c4, c5, c6)}
        ready = all(c["status"] == "pass" for c in criteria.values())
        not_passed = [
            f"{cid}({criterion['status']})"
            for cid, criterion in criteria.items()
            if criterion["status"] != "pass"
        ]
        result.update(
            {
                "status": "ready" if ready else "not-ready",
                "exit_code": EXIT_OK if ready else EXIT_NOT_ISOLATED,
                "reason": None
                if ready
                else "parity checks failed: " + ", ".join(not_passed),
                "bundle_digests": digests,
                "patches": patch_info,
                "C1": criteria["C1"],
                "C2": criteria["C2"],
                "C3": criteria["C3"],
                "C4": criteria["C4"],
                "C5": criteria["C5"],
                "C6": criteria["C6"],
                "ready": ready,
                "unverified": [],
            }
        )
        return result
    except InputInvalid as exc:
        result.update(
            {
                "status": "not-run",
                "exit_code": EXIT_NOT_RUN,
                "reason": str(exc),
                "ready": False,
            }
        )
        return result


def _load_record(path, label):
    data = read_json(path, label)
    if not isinstance(data, dict):
        raise InputInvalid("malformed " + label)
    return data


OBSERVATION_FLOW_KEYS = (
    "seq",
    "pc_rel",
    "src",
    "dst",
    "transform",
    "before",
    "after",
)
OBSERVATION_OPERAND_KEYS = ("base_reg", "index", "displacement", "width", "load")
HEX_SLICE = re.compile(r"(?:[0-9a-f]{2})+")
ESR_HEX = re.compile(r"0x[0-9a-f]{1,8}")


def _uint(value):
    """True only for a non-negative JSON integer (booleans excluded)."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _text(value):
    return isinstance(value, str) and bool(value)


def _slice_problem(name, value, width):
    """Require a complete lowercase hex byte slice covering the read width."""
    if not isinstance(value, str) or HEX_SLICE.fullmatch(value) is None:
        return name + " missing or incomplete"
    if width is not None and len(value) != 2 * width:
        return name + " does not cover the full read width"
    return None


def _esr_problem(value):
    if _uint(value) or (
        isinstance(value, str) and ESR_HEX.fullmatch(value) is not None
    ):
        return None
    return "ESR missing or malformed"


def _operand_problems(label, operand):
    problems = []
    for key in OBSERVATION_OPERAND_KEYS:
        if key not in operand:
            problems.append(f"{label} observation E5 fault_operand {key} missing")
    if "base_reg" in operand and not _text(operand.get("base_reg")):
        problems.append(f"{label} observation E5 fault_operand base_reg invalid")
    if "displacement" in operand and not _uint(operand.get("displacement")):
        problems.append(f"{label} observation E5 fault_operand displacement invalid")
    if "index" in operand:
        index_value = operand.get("index")
        if index_value is not None and not _uint(index_value):
            problems.append(f"{label} observation E5 fault_operand index invalid")
    if "width" in operand:
        operand_width = operand.get("width")
        if not _uint(operand_width) or operand_width not in (1, 2, 4, 8):
            problems.append(f"{label} observation E5 fault_operand width invalid")
    if "load" in operand and operand.get("load") is not True:
        problems.append(f"{label} observation E5 fault_operand load missing")
    return problems


def _observation_item(obs, key):
    """Return a dict observation item, treating malformed items as absent."""
    value = obs.get(key) if isinstance(obs, dict) else None
    return value if isinstance(value, dict) else {}


def observation_field_problems(label, obs, old_fault):
    """Validate E2-E5 subfields, types and slice completeness (spec r2).

    ``old_fault`` is true when the run reproduced the baseline fault, which is
    the only case where the E5 value flow, fault base and fault operand exist
    and where an E4 read inside the lock must carry an initialisation slice.
    """
    problems = []
    e2 = obs.get("E2")
    if not isinstance(e2, dict):
        problems.append(f"{label} observation E2 missing")
    else:
        if e2.get("storage_symbol") != STORAGE_SYMBOL:
            problems.append(f"{label} observation E2 storage_symbol invalid")
        if not _uint(e2.get("S")):
            problems.append(f"{label} observation E2 S missing")
        if not _uint(e2.get("mutableRT")):
            problems.append(f"{label} observation E2 mutableRT missing")
        if not _uint(e2.get("sizeof")) or e2["sizeof"] <= 0:
            problems.append(f"{label} observation E2 sizeof missing")
        if not _text(e2.get("abi_ref")):
            problems.append(f"{label} observation E2 abi_ref missing")
    e3 = obs.get("E3")
    width = None
    if not isinstance(e3, dict):
        problems.append(f"{label} observation E3 missing")
    else:
        for key in ("pc_rel", "base", "index", "displacement", "A", "seq"):
            if not _uint(e3.get(key)):
                problems.append(f"{label} observation E3 {key} missing")
        opcode = e3.get("opcode")
        if not _uint(opcode) or opcode >= 1 << 32:
            problems.append(f"{label} observation E3 opcode missing")
        w = e3.get("w")
        if _uint(w) and w in (1, 2, 4, 8):
            width = w
        else:
            problems.append(f"{label} observation E3 w invalid")
        value = e3.get("value")
        if not _uint(value) or (width is not None and value >= 1 << (8 * width)):
            problems.append(f"{label} observation E3 value missing")
    a_addr = e3.get("A") if isinstance(e3, dict) else None
    e4 = obs.get("E4")
    if not isinstance(e4, dict):
        problems.append(f"{label} observation E4 missing")
    else:
        if e4.get("lock_symbol") != LOCK_SYMBOL:
            problems.append(f"{label} observation E4 lock_symbol invalid")
        lock = e4.get("L")
        lock_size = e4.get("lock_size")
        if not _uint(lock):
            problems.append(f"{label} observation E4 L missing")
        if not _uint(lock_size) or lock_size <= 0:
            problems.append(f"{label} observation E4 lock_size missing")
        for key in ("init_seq", "read_seq"):
            if not _uint(e4.get(key)):
                problems.append(f"{label} observation E4 {key} missing")
        on_lock = (
            _uint(lock)
            and _uint(lock_size)
            and lock_size > 0
            and _uint(a_addr)
            and width is not None
            and lock <= a_addr
            and a_addr + width <= lock + lock_size
        )
        read_problem = _slice_problem(
            f"{label} observation E4 read_slice", e4.get("read_slice"), width
        )
        if read_problem:
            problems.append(read_problem)
        init_slice = e4.get("init_slice")
        if on_lock or init_slice is not None:
            init_problem = _slice_problem(
                f"{label} observation E4 init_slice", init_slice, width
            )
            if init_problem:
                problems.append(init_problem)
    e5 = obs.get("E5")
    if not isinstance(e5, dict):
        problems.append(f"{label} observation E5 missing")
    else:
        for key in ("fault_pc_rel", "FAR"):
            if not _uint(e5.get(key)):
                problems.append(f"{label} observation E5 {key} missing")
        esr_problem = _esr_problem(e5.get("ESR"))
        if esr_problem:
            problems.append(f"{label} observation E5 {esr_problem}")
        flow = e5.get("flow")
        if not isinstance(flow, list):
            problems.append(f"{label} observation E5 flow missing")
        else:
            if old_fault and not flow:
                problems.append(f"{label} observation E5 flow missing")
            for index, step in enumerate(flow):
                if not isinstance(step, dict):
                    problems.append(f"{label} observation E5 flow[{index}] malformed")
                    continue
                for key in OBSERVATION_FLOW_KEYS:
                    if key not in step:
                        problems.append(
                            f"{label} observation E5 flow[{index}] {key} missing"
                        )
                for key in ("seq", "pc_rel", "before", "after"):
                    if key in step and not _uint(step.get(key)):
                        problems.append(
                            f"{label} observation E5 flow[{index}] {key} invalid"
                        )
                for key in ("src", "dst", "transform"):
                    if key in step and not _text(step.get(key)):
                        problems.append(
                            f"{label} observation E5 flow[{index}] {key} invalid"
                        )
        fault_base = e5.get("fault_base")
        if old_fault:
            if not _uint(fault_base):
                problems.append(f"{label} observation E5 fault_base missing")
        elif fault_base is not None and not _uint(fault_base):
            problems.append(f"{label} observation E5 fault_base invalid")
        operand = e5.get("fault_operand")
        if isinstance(operand, dict):
            problems.extend(_operand_problems(label, operand))
        elif old_fault:
            problems.append(f"{label} observation E5 fault_operand missing")
        elif operand is not None:
            problems.append(f"{label} observation E5 fault_operand invalid")
    return problems


def compare(
    origin,
    parity_path,
    baseline,
    observed,
    rebuild,
    shift,
    reserve,
):
    """Combine origin, parity and four group records into a layout verdict."""
    env = environment_record()
    result = {
        "schema_version": SCHEMA,
        "base_sha": None,
        "experiment_sha": experiment_sha(),
        "stage": "compare",
        "status": "not-run",
        "exit_code": EXIT_NOT_RUN,
        "reason": None,
        "environment": env,
        "inputs": {},
        "unverified": [],
        "origin_verdict": None,
        "layout_verdict": None,
    }
    try:
        origin_data = _load_record(origin, "origin record")
        verdict = origin_data.get("origin_verdict")
        origin_exit = origin_data.get("exit_code")
        if verdict == "refuted" and origin_exit == EXIT_OK:
            result.update(
                {
                    "base_sha": origin_data.get("base_sha"),
                    "origin_verdict": verdict,
                    "layout_verdict": None,
                    "skip_reason": "skipped-by-origin",
                    "status": "skipped",
                    "exit_code": EXIT_OK,
                    "reason": "origin verdict is refuted; layout controls skipped",
                    "skipped_groups": {
                        group: {
                            "status": "skipped-by-origin",
                            "reason": "origin verdict is refuted; no candidate ran",
                        }
                        for group in ("rebuild", "shift", "reserve")
                    },
                }
            )
            return result
        if verdict == "inconclusive" and origin_exit == EXIT_INCONCLUSIVE:
            result.update(
                {
                    "base_sha": origin_data.get("base_sha"),
                    "origin_verdict": verdict,
                    "layout_verdict": None,
                    "skip_reason": "skipped-by-origin",
                    "status": "skipped",
                    "exit_code": EXIT_INCONCLUSIVE,
                    "reason": "origin verdict is inconclusive; layout controls skipped",
                    "skipped_groups": {
                        group: {
                            "status": "skipped-by-origin",
                            "reason": "origin verdict is inconclusive; no candidate ran",
                        }
                        for group in ("rebuild", "shift", "reserve")
                    },
                }
            )
            return result
        if verdict != "supported" or origin_exit != EXIT_OK:
            raise InputInvalid("origin record has no valid verdict; missing or unbound")
        parity_data = _load_record(parity_path, "parity record")
        if parity_data.get("stage") != "parity" or not isinstance(
            parity_data.get("bundle_digests"), dict
        ):
            raise InputInvalid("parity record invalid")
        bundle_digests = parity_data["bundle_digests"]
        origin_digest = (origin_data.get("bundle") or {}).get("manifest_sha256")
        origin_normal_sha = (origin_data.get("normal") or {}).get("sha256")
        origin_observed_sha = (origin_data.get("observed") or {}).get("sha256")
        paths = {
            "baseline": baseline,
            "observed": observed,
            "rebuild": rebuild,
            "shift": shift,
            "reserve": reserve,
        }
        records = {}
        file_hashes = {}
        for label, path in paths.items():
            raw = Path(path).read_bytes() if Path(path).is_file() else None
            if raw is None:
                raise InputInvalid("missing " + label + " record")
            try:
                data = json.loads(raw)
            except ValueError as exc:
                raise InputInvalid("invalid " + label + " record") from exc
            if not isinstance(data, dict) or data.get("kind") != "trustcache_runs":
                raise InputInvalid(label + " record kind invalid")
            records[label] = data
            file_hashes[label] = sha256_hex(raw)
        if file_hashes["baseline"] != origin_normal_sha:
            raise InputInvalid("baseline record digest differs from origin")
        if file_hashes["observed"] != origin_observed_sha:
            raise InputInvalid("observed record digest differs from origin")
        if origin_digest != bundle_digests.get("baseline"):
            raise InputInvalid("origin bundle digest differs from parity baseline")
        expected_bundle = {
            "baseline": bundle_digests.get("baseline"),
            "observed": bundle_digests.get("baseline"),
            "rebuild": bundle_digests.get("rebuild"),
            "shift": bundle_digests.get("shift"),
            "reserve": bundle_digests.get("reserve"),
        }
        for label, record in records.items():
            if record.get("bundle_sha256") != expected_bundle[label]:
                raise InputInvalid(label + " record bundle digest mismatch")
        for label in ("rebuild", "shift", "reserve"):
            if records[label].get("mode") not in ("normal", "observed"):
                raise InputInvalid(label + " mode invalid")
            if not isinstance(records[label].get("runs"), list):
                raise InputInvalid(label + " runs missing")
        # Require origin supported and parity unchanged.
        if (
            parity_data.get("exit_code") != EXIT_OK
            or parity_data.get("ready") is not True
        ):
            result.update(
                {
                    "origin_verdict": origin_data.get("origin_verdict"),
                    "layout_verdict": "not-isolated",
                    "status": "not-isolated",
                    "exit_code": EXIT_NOT_ISOLATED,
                    "reason": "parity not ready before controls",
                    "parity_ready": False,
                    "conflicts": [],
                }
            )
            for cid in ("C1", "C2", "C3", "C4", "C5", "C6"):
                if parity_data.get(cid, {}).get("status") != "pass":
                    result.setdefault("failed_criteria", []).append(cid)
            return result
        result["base_sha"] = origin_data.get("base_sha")
        result["inputs"] = {
            "origin_sha256": file_sha256(origin),
            "parity_sha256": file_sha256(parity_path),
            "group_records": file_hashes,
        }
        result["origin_verdict"] = origin_data.get("origin_verdict")
        result["parity_ready"] = True
        conflicts = []
        control_problems = []

        def observation_problems(label, run):
            problems = []
            obs = run.get("observation")
            if not isinstance(obs, dict):
                problems.append(f"{label} observation missing")
                return problems
            problems.extend(observation_field_problems(label, obs, _is_old_fault(run)))
            if obs.get("read_only") is not True:
                problems.append(f"{label} observation is not read-only")
            writes = obs.get("guest_writes")
            if not isinstance(writes, list) or writes:
                problems.append(f"{label} observation records guest writes")
            if obs.get("window_complete") is not True:
                problems.append(f"{label} observation window incomplete")
            return problems

        def check_group(label, runs, observed_mode):
            problems = []
            if not isinstance(runs, list) or len(runs) < 2:
                problems.append(f"{label} needs at least 2 cold boots")
                return problems
            ids = [r.get("run_id") for r in runs]
            launches = [r.get("process_launch_id") for r in runs]
            traces = [r.get("trace_ref") for r in runs]
            if any(not isinstance(v, str) or not v for v in ids):
                problems.append(f"{label} run ids missing")
            if len(set(ids)) != len(ids) or len(set(launches)) != len(launches):
                problems.append(f"{label} repeats are not independent")
            if len(set(traces)) != len(traces):
                problems.append(f"{label} trace references reused")
            for run in runs:
                if (
                    run.get("fresh_process") is not True
                    or run.get("fresh_nvram") is not True
                ):
                    problems.append(f"{label} repeat lacks fresh process/nvram")
                if _events_sequence(run) is None:
                    problems.append(f"{label} events out of order")
                if not _registration_ok(run):
                    problems.append(f"{label} callbacks or registration missing")
                tm = run.get("trace_manifest") or {}
                if tm.get("window_complete") is not True:
                    problems.append(f"{label} trace window incomplete")
                switch = tm.get("observation_switch")
                if observed_mode and switch != "observe":
                    problems.append(f"{label} observation switch is not observe")
                if not observed_mode and switch != "normal":
                    problems.append(f"{label} observation switch is not normal")
                if observed_mode:
                    problems.extend(observation_problems(label, run))
            views = {canonical(_stable_view(r)) for r in runs}
            if len(views) != 1:
                problems.append(f"{label} repeats disagree")
            return problems

        baseline_runs = records["baseline"].get("runs") or []
        observed_runs = records["observed"].get("runs") or []
        control_problems += check_group("baseline", baseline_runs, False)
        control_problems += check_group("baseline-observed", observed_runs, True)
        if control_problems:
            pass
        else:
            base_views = {canonical(_stable_view(r)) for r in baseline_runs}
            obs_views = {canonical(_stable_view(r)) for r in observed_runs}
            if base_views != obs_views:
                control_problems.append(
                    "baseline observed common sequence differs from normal"
                )
            for run in baseline_runs + observed_runs:
                if not _is_old_fault(run):
                    control_problems.append(
                        "baseline control did not reproduce old fault"
                    )
                    break
        for label in ("rebuild", "shift", "reserve"):
            if records[label].get("mode") != "observed":
                control_problems.append(f"{label} record is not observed mode")
        rebuild_runs = records["rebuild"].get("runs") or []
        control_problems += check_group("rebuild", rebuild_runs, True)
        for run in rebuild_runs:
            if not _is_old_fault(run):
                control_problems.append("rebuild control did not reproduce old fault")
                break
        shift_runs = records["shift"].get("runs") or []
        control_problems += check_group("shift", shift_runs, True)
        for run in shift_runs:
            if not _is_old_fault(run):
                control_problems.append("shift control did not reproduce old fault")
                break
            e4 = _observation_item(run.get("observation"), "E4")
            if e4.get("lock_symbol") != LOCK_SYMBOL:
                control_problems.append("shift second read does not hit lock")
                break
        reserve_runs = records["reserve"].get("runs") or []
        control_problems += check_group("reserve", reserve_runs, True)
        # Environment consistency with parity baseline environment.
        env_reference = None
        for run in baseline_runs:
            env_reference = _env_fingerprint(run)
            break
        if env_reference is not None:
            for label, runs in (
                ("baseline-observed", observed_runs),
                ("rebuild", rebuild_runs),
                ("shift", shift_runs),
                ("reserve", reserve_runs),
            ):
                for run in runs:
                    if _env_fingerprint(run) != env_reference:
                        control_problems.append(
                            f"{label} environment differs from baseline"
                        )
                        break
        if not isinstance(origin_data.get("max_end"), int):
            control_problems.append("origin max_end missing")

        def landing_summary(obs):
            if not isinstance(obs, dict):
                return None
            e2 = _observation_item(obs, "E2")
            e3 = _observation_item(obs, "E3")
            e4 = _observation_item(obs, "E4")
            a, width = e3.get("A"), e3.get("w")
            s, sizeof = e2.get("S"), e2.get("sizeof")
            lock, lock_size = e4.get("L"), e4.get("lock_size")
            if not isinstance(a, int) or not isinstance(width, int):
                return None
            summary = {
                "A_minus_S": a - s if isinstance(s, int) else None,
                "A_minus_L": a - lock if isinstance(lock, int) else None,
                "width": width,
                "lands_on_lock": None,
                "within_declared_object": None,
            }
            if isinstance(lock, int) and isinstance(lock_size, int):
                summary["lands_on_lock"] = lock <= a and a + width <= lock + lock_size
            if isinstance(s, int) and isinstance(sizeof, int):
                summary["within_declared_object"] = s <= a and a + width <= s + sizeof
            return summary

        groups_summary = {}
        for label, runs, observed_mode in (
            ("baseline", baseline_runs, False),
            ("baseline-observed", observed_runs, True),
            ("rebuild", rebuild_runs, True),
            ("shift", shift_runs, True),
            ("reserve", reserve_runs, True),
        ):
            entries = []
            for run in runs:
                obs = (
                    run.get("observation")
                    if observed_mode and isinstance(run.get("observation"), dict)
                    else None
                )
                obs_fields = obs or {}
                obs_e2 = _observation_item(obs_fields, "E2")
                obs_e3 = _observation_item(obs_fields, "E3")
                entries.append(
                    {
                        "run_id": run.get("run_id"),
                        "first_stop": run.get("first_stop"),
                        "next_stop": run.get("next_stop"),
                        "stop_class": run.get("stop_class"),
                        "query_reached": run.get("query_reached"),
                        "passed_old_site": run.get("passed_old_site"),
                        "old_fault": run.get("old_fault"),
                        "static_returned": run.get("static_returned"),
                        "target_tc_return": run.get("target_tc_return"),
                        "cache_source": (run.get("cache") or {}).get("source")
                        if isinstance(run.get("cache"), dict)
                        else None,
                        "read_landing": (
                            landing_summary(obs) if observed_mode else None
                        ),
                        "read_relative_offset": (
                            obs_e3.get("A") - obs_e2.get("S")
                            if observed_mode
                            and isinstance(obs, dict)
                            and isinstance(obs_e3.get("A"), int)
                            and isinstance(obs_e2.get("S"), int)
                            else None
                        ),
                        "read_width": obs_e3.get("w")
                        if observed_mode and isinstance(obs, dict)
                        else None,
                        "observation": obs,
                    }
                )
            groups_summary[label] = {"runs": entries}
        # Judge reserve outcome.
        reserve_consistent = not any("reserve" in p for p in control_problems)
        reserve_decided = bool(reserve_runs) and all(
            run.get("stop_class") not in ("timeout", "unclassified")
            for run in reserve_runs
        )
        reserve_passed_old = bool(reserve_runs) and all(
            run.get("query_reached") is True
            and run.get("passed_old_site") is True
            and run.get("old_fault") is False
            for run in reserve_runs
        )
        reserve_old = bool(reserve_runs) and all(
            _is_old_fault(run) for run in reserve_runs
        )
        if not control_problems:
            if reserve_passed_old and reserve_consistent and reserve_decided:
                layout_verdict = "isolated-layout-effect"
                exit_code = EXIT_OK
            elif reserve_old and reserve_consistent and reserve_decided:
                layout_verdict = "no-layout-effect"
                exit_code = EXIT_OK
            else:
                if not reserve_decided:
                    conflicts.append("reserve has timeout or unclassified stop")
                if not reserve_passed_old and not reserve_old:
                    conflicts.append(
                        "reserve neither passed the old site consistently nor "
                        "reproduced the old fault"
                    )
                layout_verdict = "not-isolated"
                exit_code = EXIT_NOT_ISOLATED
        else:
            layout_verdict = "not-isolated"
            exit_code = EXIT_NOT_ISOLATED
        # Detect origin/layout contradiction explicitly.
        if origin_data.get("origin_verdict") == "supported":
            for run in baseline_runs:
                if not _is_old_fault(run):
                    conflicts.append("origin supported but baseline lost old fault")
                    break
        result.update(
            {
                "layout_verdict": layout_verdict,
                "status": "ok" if exit_code == EXIT_OK else "not-isolated",
                "exit_code": exit_code,
                "reason": None
                if exit_code == EXIT_OK
                else "; ".join(dict.fromkeys(control_problems + conflicts)) or None,
                "groups": groups_summary,
                "conflicts": list(dict.fromkeys(conflicts)),
                "control_problems": list(dict.fromkeys(control_problems)),
                "skip_reasons": [],
                "retained_observations": True,
            }
        )
        return result
    except InputInvalid as exc:
        result.update(
            {
                "status": "not-run",
                "exit_code": EXIT_NOT_RUN,
                "reason": str(exc),
                "layout_verdict": None,
            }
        )
        return result


def _write_record(path, record):
    if path is None:
        print(json.dumps(record, ensure_ascii=False))
        return
    write_json_new(path, record)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    check_p = sub.add_parser("check")
    check_p.add_argument("--profile", choices=("build", "boot"), required=True)
    check_p.add_argument("--work", type=Path)
    check_p.add_argument("--prelink", type=Path)
    check_p.add_argument("--cache", type=Path)
    check_p.add_argument("--json", type=Path)
    audit_p = sub.add_parser("audit")
    audit_p.add_argument("--bundle", type=Path, required=True)
    audit_p.add_argument("--evidence", type=Path, required=True)
    audit_p.add_argument("--work", type=Path)
    audit_p.add_argument("--prelink", type=Path)
    audit_p.add_argument("--cache", type=Path)
    audit_p.add_argument("--json", type=Path)
    parity_p = sub.add_parser("parity")
    parity_p.add_argument("--base", type=Path, required=True)
    parity_p.add_argument("--rebuild", type=Path, required=True)
    parity_p.add_argument("--shift", type=Path, required=True)
    parity_p.add_argument("--reserve", type=Path, required=True)
    parity_p.add_argument("--json", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "check":
            record = check(args.profile, args.work, args.prelink, args.cache)
        elif args.command == "audit":
            if args.work is not None and not args.work.is_dir():
                record = {
                    "schema_version": SCHEMA,
                    "stage": "audit",
                    "status": "not-run",
                    "exit_code": EXIT_NOT_RUN,
                    "reason": "work tree missing",
                    "environment": environment_record(),
                    "inputs": {},
                    "unverified": [],
                    "origin_verdict": None,
                    "reasons": [],
                }
            else:
                record = audit(
                    args.bundle,
                    args.evidence,
                    args.work,
                    args.prelink,
                    args.cache,
                )
        else:
            record = parity(args.base, args.rebuild, args.shift, args.reserve)
        _write_record(args.json, record)
        return record["exit_code"]
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
