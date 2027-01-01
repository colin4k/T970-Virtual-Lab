"""Read 25F71 members by range, checking the manifest, IM4P and decoded cache."""

import argparse
import hashlib
import plistlib
import tempfile
import zipfile
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

if __package__:
    from . import macos265 as os26
    from .fetch_kc import ipsw_reader
else:
    import macos265 as os26
    from fetch_kc import ipsw_reader


def identity(manifest, candidate):
    if (manifest["ProductVersion"], manifest["ProductBuildVersion"]) != (
        os26.VERSION,
        os26.BUILD,
    ):
        raise ValueError("unexpected release")
    device, chip, board, _, _ = os26.CACHES[candidate]
    entries = set()
    for item in manifest["BuildIdentities"]:
        info = item["Info"]
        if (
            info["DeviceClass"],
            info["RestoreBehavior"],
            int(item["ApChipID"], 16),
            int(item["ApBoardID"], 16),
        ) == (device, "Erase", chip, board):
            kc = item["Manifest"]["KernelCache"]
            entries.add((kc["Info"]["Path"], kc["Digest"]))
    # Erase variants are acceptable only when they identify identical bytes.
    if len(entries) != 1:
        raise ValueError("missing or conflicting build identities")
    name, digest = entries.pop()
    if name != "kernelcache.release." + candidate or len(digest) != 48:
        raise ValueError("unexpected manifest member")
    return name, digest


def read_member(stream, archive, name, limit, remote):
    if archive.namelist().count(name) != 1:
        raise ValueError("missing or duplicate zip member")
    entry = archive.getinfo(name)
    if not 0 < entry.file_size <= limit or not 0 < entry.compress_size <= limit:
        raise ValueError("unexpected member size")
    with (
        archive.open(entry) as source,
        (
            stream.prefetch(stream.tell(), entry.compress_size, 4)
            if remote
            else nullcontext()
        ),
    ):
        return source.read()


def fetch(core, output, profiles, local=None):
    if (
        not profiles
        or len(set(profiles)) != len(profiles)
        or not set(profiles) <= os26.CACHES.keys()
    ):
        raise ValueError("choose distinct profiles")
    reader = ipsw_reader(core)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    remote = local is None
    with reader.RangeFile(os26.URL) if remote else local.open("rb") as stream:
        if (stream.size if remote else local.stat().st_size) != os26.SIZE:
            raise ValueError("unexpected IPSW length")
        with zipfile.ZipFile(stream) as archive:
            raw = read_member(stream, archive, "BuildManifest.plist", 32 << 20, remote)
            if hashlib.sha256(raw).hexdigest() != os26.MANIFEST:
                raise ValueError("wrong build manifest")
            manifest = plistlib.loads(raw)
            for candidate in profiles:
                name, digest = identity(manifest, candidate)
                size, pin = os26.CACHES[candidate][-2:]
                packed = read_member(stream, archive, name, size, remote)
                if len(packed) != size or hashlib.sha384(packed).digest() != digest:
                    raise ValueError("kernelcache differs from BuildManifest")
                ctx = SimpleNamespace(
                    board={"kernel": {"prelink": {"kernelcache_sha256": pin}}}
                )
                with tempfile.TemporaryDirectory(dir=output) as temp:
                    source = SimpleNamespace(
                        cache=Path(temp), read={"KernelCache": packed}.__getitem__
                    )
                    decoded = reader.kernelcache(ctx, source)
                    target = output / candidate / decoded.name
                    target.parent.mkdir()
                    decoded.rename(target)
                    print(candidate, pin, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--local-ipsw", type=Path)
    parser.add_argument("--candidate", action="append", choices=os26.CACHES)
    args = parser.parse_args()
    fetch(
        args.core.resolve(),
        args.out.resolve(),
        args.candidate or list(os26.CACHES),
        args.local_ipsw,
    )
