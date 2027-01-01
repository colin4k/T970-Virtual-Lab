"""Read the pinned kernelcache from Apple's IPSW for private local inspection."""

import argparse
import hashlib
import os
import sys
import tempfile
import tomllib
from pathlib import Path
from types import SimpleNamespace

PROFILE = "profiles/os/macos-27.3-26C5035r/profile.toml"
PROFILE_SHA = "6b1c6b053d768fb5a7d992f713fe115195f7d6cc4eb6bb922802fe423bfbbe80"
PINS = {
    "__init__.py": "c6ae444a32411f12494607894581cc27d6bfec49c2f5712fe47a26cece5d1007",
    "util.py": "4ea3213a727fc52760791b48ea45699ce074b4f8dc8bc5c7131b54ef277a95c5",
    "ipsw.py": "f3adc8dda8031698cf8baf933cc0719ae1c9fee9044edb8609b18023e53f42e1",
}
MEMBER = "kernelcache.release.mac17j"
PACKED = "66bbe2fa3edfae6fe7b479ce78a7e3935ea29ae2f155e0f4ef45cd5b03594720"


def pinned(path, expected):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"unexpected input {path.name}")
    return data


def profile(core):
    return tomllib.loads(pinned(core / PROFILE, PROFILE_SHA).decode())


def ipsw_reader(core):
    if any(key == "unixnu" or key.startswith("unixnu.") for key in sys.modules):
        raise ValueError("unexpected preloaded IPSW module")
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp) / "unixnu"
        folder.mkdir()
        for name, sha in PINS.items():
            (folder / name).write_bytes(pinned(core / "scripts/unixnu" / name, sha))
        sys.path.insert(0, temp)
        try:
            from unixnu import ipsw

            return ipsw
        finally:
            sys.path.pop(0)
            for name in ("unixnu.ipsw", "unixnu.util", "unixnu"):
                sys.modules.pop(name, None)


def fetch(core, output, local=None):
    cfg = profile(core)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    ipsw = ipsw_reader(core)
    ctx = SimpleNamespace(board=cfg, out_root=output)
    os.environ["UNIXNU_IPSW_JOBS"] = "4"
    source = ipsw.Ipsw(ctx, str(local.resolve()) if local else cfg["ipsw"]["url"])
    try:
        if source.info("KernelCache") != (MEMBER, 32709948, 32662524):
            raise ValueError("wrong IPSW member or size")
        packed = pinned(source.extract("KernelCache"), PACKED)
        # Reuse the verified local bytes instead of fetching the same member twice.
        cache = SimpleNamespace(
            cache=source.cache, read={"KernelCache": packed}.__getitem__
        )
        return ipsw.kernelcache(ctx, cache)
    finally:
        source.zip.close()
        source.stream.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--local-ipsw", type=Path)
    args = parser.parse_args()
    print(fetch(args.core.resolve(), args.out.resolve(), args.local_ipsw))
