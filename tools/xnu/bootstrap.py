#!/usr/bin/env python3
"""Run a single reproducible, unprivileged Linux toolchain stage."""

import argparse
import hashlib
import importlib.util
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
LOCK = HERE / "inputs.lock"
QUALIFIER_URL = (
    "https://raw.githubusercontent.com/AnnibaleK90-RunIOS/UniXNU-annibale/"
    "425c68930035a45b4ee455e0911afb224fc49115/patches/toolchain/clang-ptrauth-auth-null.patch"
)
QUALIFIER_SHA = "a87561bc1b3ab9dd693a4e6a74bdf69677520b9e9da86fa327a8a46e1d837286"
TRAITS = (
    ("AST", "XnuTypeSignature"),
    ("Parse", "ParseExprCXX"),
    ("Sema", "SemaDeclAttr"),
    ("Sema", "SemaTypeTraits"),
)
OBJECTS = [
    f"tools/clang/lib/{part}/CMakeFiles/obj.clang{part}.dir/{name}.cpp.o"
    for part, name in TRAITS
]
DEST = {"llvm": "llvm-src", "libdispatch": "swift-corelibs-libdispatch"}
STAGES = (
    "fetch",
    "host",
    "traits",
    "compiler",
    "prepare",
    "headers",
    "libs",
    "build",
    "machine",
    "combined",
    "components",
    "thread-state",
    "entry",
    "kernel",
    "network",
    "runtime",
    "tablet",
    "bootcpu",
    "startup",
    "timeouts",
    "locks",
    "timers",
    "cpuid",
    "ccidx",
    "running",
)


def run(*cmd, **kwargs):
    subprocess.run([str(s) for s in cmd], check=True, **kwargs)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify(path, expected):
    if sha(path) != expected:
        raise ValueError(f"SHA-256 mismatch for {path.name}")


def inputs():
    for row in LOCK.read_text().splitlines():
        yield row.split()


def qualifier_patch():
    patch = Path("qualifier.patch")
    if not patch.is_file():
        with tempfile.TemporaryDirectory(dir=".") as tmp:
            raw = Path(tmp) / patch.name
            run(
                "curl",
                "-fsSL",
                "--retry",
                "2",
                "--max-time",
                "90",
                QUALIFIER_URL,
                "-o",
                raw,
            )
            verify(raw, QUALIFIER_SHA)
            raw.replace(patch)
    verify(patch, QUALIFIER_SHA)
    return patch


def fetch():
    qualifier_patch()
    for name, repo, ref, digest in inputs():
        path = Path(name + ".tgz")
        cache = ROOT / "vendor/cache" / (ref + ".tgz")
        if not path.exists():
            with tempfile.TemporaryDirectory(dir=".") as tmp:
                archive = Path(tmp) / "input.tgz"
                if cache.is_file():
                    shutil.copyfile(cache, archive)
                else:
                    run(
                        "curl",
                        "-fsSL",
                        "--retry",
                        "2",
                        "--max-time",
                        "600",
                        f"https://codeload.github.com/{repo}/tar.gz/{ref}",
                        "-o",
                        archive,
                    )
                verify(archive, digest)
                archive.replace(path)
        verify(path, digest)
        print(name, digest, flush=True)
        target = Path(DEST.get(name, name))
        if name == "xnu" or target.exists():
            continue
        with tempfile.TemporaryDirectory(dir=".") as tmp:
            folder = Path(tmp) / "sources"
            folder.mkdir()
            args = []
            if name == "llvm":
                args = [
                    "--wildcards",
                    "--exclude=*/test/*",
                    "--exclude=*/unittests/*",
                    *[
                        f"*/{s}/*"
                        for s in (
                            "llvm",
                            "clang",
                            "cmake",
                            "third-party",
                            "libc",
                            "compiler-rt",
                        )
                    ],
                ]
            run("tar", "-xzf", path, "-C", folder, "--strip-components=1", *args)
            folder.rename(target)


def patch_once(folder, patch):
    patch = Path(patch).resolve()
    if subprocess.run(
        ["git", "apply", "--reverse", "--check", patch],
        cwd=folder,
        capture_output=True,
        check=False,
    ).returncode:
        run("git", "apply", "--check", patch, cwd=folder)
        run("git", "apply", patch, cwd=folder)


def compiler(jobs, full):
    patch_once("llvm-src", "core/scripts/linux/llvm-xnu-builtin-type.patch")
    patch_once("llvm-src", qualifier_patch())
    if not Path("build/build.ninja").exists():
        run(
            "cmake",
            "-G",
            "Ninja",
            "-S",
            "llvm-src/llvm",
            "-B",
            "build",
            "-DLLVM_ENABLE_PROJECTS=clang",
            "-DLLVM_TARGETS_TO_BUILD=AArch64",
            "-DCMAKE_BUILD_TYPE=Release",
            "-DLLVM_ENABLE_ASSERTIONS=ON",
            "-DLLVM_INCLUDE_TESTS=OFF",
            "-DLLVM_INCLUDE_EXAMPLES=OFF",
            "-DLLVM_INCLUDE_BENCHMARKS=OFF",
            "-DCLANG_ENABLE_STATIC_ANALYZER=OFF",
            "-DCLANG_ENABLE_ARCMT=OFF",
            "-DLLVM_PARALLEL_LINK_JOBS=1",
            "-DLLVM_USE_LINKER=lld",
            "-DCMAKE_CXX_FLAGS_RELEASE=-O0 -DNDEBUG",
            "-DLLVM_ENABLE_ZSTD=OFF",
            "-DLLVM_ENABLE_LIBXML2=OFF",
            "-DLLVM_ENABLE_BINDINGS=OFF",
            "-DLLVM_ENABLE_ZLIB=OFF",
            "-DLLVM_ENABLE_WARNINGS=OFF",
            "-DLLVM_ENABLE_WERROR=OFF",
            "-DCMAKE_C_COMPILER=" + shutil.which("clang"),
            "-DCMAKE_CXX_COMPILER=" + shutil.which("clang++"),
            "-DCMAKE_INSTALL_PREFIX=" + str(Path("local/llvm").resolve()),
        )
    goals = ["install-clang", "install-clang-resource-headers"] if full else OBJECTS
    run("ninja", "-C", "build", f"-j{jobs}", *goals)
    if full:
        probe(Path("local/llvm/bin/clang"))


def probe(cc, *, require_qualifier=True):
    # Check all three traits with a real arm64e object, not just preprocessor macros.
    source = b"""
struct item { unsigned long value; void *ptr; };
const char *sig = __builtin_xnu_type_signature(struct item);
unsigned long summary = __builtin_xnu_type_summary(struct item);
_Static_assert(__builtin_xnu_types_compatible(struct item, struct item), "incompatible");
"""
    if require_qualifier:
        source += b"""
struct auth_item { void * __ptrauth(2,1,0,"authenticates-null-values") ptr; };
void *read_item(struct auth_item *p) { return p->ptr; }
"""
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "traits.o"
        run(
            cc,
            "-target",
            "arm64e-apple-ios27.0",
            "-ffreestanding",
            "-x",
            "c",
            "-c",
            "-",
            "-o",
            out,
            input=source,
        )
        if out.read_bytes()[:11] != bytes.fromhex("cffaedfe0c000001020000"):
            raise ValueError("expected arm64e probe output")


def host(jobs):
    # Use only build helpers from the pinned upstream. Do not call its installer.
    script = Path("core/scripts/linux/setup-toolchain.py").resolve()
    spec = importlib.util.spec_from_file_location("linux_build", script)
    upstream = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(upstream)
    work = Path.cwd()
    clt = work / "local/CommandLineTools/usr"
    xc = work / "local/XcodeDefault.xctoolchain/usr"
    include = clt.parent / "SDKs/MacOSX.sdk/usr/include"
    (clt / "bin").mkdir(parents=True, exist_ok=True)
    sources = {DEST.get(name, name): (repo, ref) for name, repo, ref, _ in inputs()}

    def checkout(path, url, ref):
        repo, pin = sources[path.name]
        if (
            not path.is_dir()
            or url.removesuffix(".git") != "https://github.com/" + repo
            or ref != pin
        ):
            raise ValueError("missing or unexpected upstream checkout")

    upstream.git_checkout = checkout
    config = shutil.which("llvm-config")
    cc = shutil.which("clang")
    env = SimpleNamespace(
        cc=cc,
        cxx=shutil.which("clang++"),
        config=config,
        libdir=subprocess.check_output([config, "--libdir"], text=True).strip(),
        resource=subprocess.check_output(
            [cc, "-print-resource-dir"], text=True
        ).strip(),
        dispatch_cflags="",
    )
    upstream.cctools(clt, include, work, jobs, env)
    upstream.mig(clt, include, work, env)
    upstream.host_cc(clt, include, env)
    if not (xc / "bin/iig").exists():
        # iig patches its input. Unpack a clean copy on each retry.
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            src = Path(tmp) / "iig-port"
            src.mkdir()
            run("tar", "-xzf", "iig-port.tgz", "--strip-components=1", "-C", src)
            upstream.iig(xc, Path(tmp), env)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=STAGES)
    parser.add_argument("--work", type=Path, default=ROOT / "out/xnu")
    parser.add_argument("-j", type=int, default=4)
    parser.add_argument(
        "--baseline",
        action="store_true",
        help="test the stock host clang on headers/libs/build",
    )
    args = parser.parse_args()
    if not 1 <= args.j <= 64 or (
        args.baseline and args.stage not in ("headers", "libs", "build")
    ):
        parser.error("invalid job count or baseline stage")
    if any(c.isspace() for c in str(args.work.resolve())):
        parser.error("build directory must not contain whitespace")
    args.work.mkdir(parents=True, exist_ok=True)
    os.chdir(args.work)
    # Do not let git apply resolve the enclosing lab checkout.
    os.environ["GIT_CEILING_DIRECTORIES"] = str(Path.cwd())

    if args.stage == "fetch":
        fetch()
        return
    for name, _, _, digest in inputs():
        verify(Path(name + ".tgz"), digest)
    if args.stage == "host":
        host(args.j)
    elif args.stage in ("traits", "compiler"):
        compiler(args.j, args.stage == "compiler")
    else:
        env = dict(
            os.environ, JOBS=str(args.j), LAB_SUFFIX="" if args.baseline else "-custom"
        )
        if args.baseline:
            env["CROSS_CLANG"] = shutil.which("clang")
        elif args.stage != "prepare":
            env["CROSS_CLANG"] = str(Path("local/llvm/bin/clang").resolve())
            probe(env["CROSS_CLANG"])
        run("bash", HERE / "kernel.sh", args.stage, env=env)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        raise SystemExit(error.returncode or 1) from None
