#!/usr/bin/env bash
# Build a standalone experiment. No system installation and no physical devices.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ! -f out/current ]]; then bash tools/build-handoff.sh; fi
for bin in clang ld64.lld llvm-nm sha256sum python3; do
    command -v "$bin" >/dev/null || { echo "missing $bin" >&2; exit 2; }
done
work=$(mktemp -d "$PWD/out/pexpert.XXXXXX")
rev=ac9718fb1af618d5ce8678d0dc6e8a58f252216f
digest=577f4a220304296332e28c802779e7b5e6a27a46812315aacf61c0269a03e12a
cache=${T970_CACHE:-"$PWD/vendor/cache"}
mkdir -p "$cache" "$work/xnu"
archive="$cache/$rev.tgz"
if [[ ! -f "$archive" ]]; then
    curl -fsSL --retry 2 --max-time 240 "https://codeload.github.com/apple-oss-distributions/xnu/tar.gz/$rev" -o "$work/input.tgz"
    echo "$digest  $work/input.tgz" | sha256sum -c -
    mv "$work/input.tgz" "$archive"
fi
echo "$digest  $archive" | sha256sum -c -
tar -xzf "$archive" --strip-components=1 -C "$work/xnu"
src="$work/xnu/pexpert"
# Scope the compatibility declarations to these isolated translation units.
# Deliberately retain the original device_tree.h and arm64/boot.h.
for h in pexpert/{protos,boot,pexpert,arm/consistent_debug,arm/protos}.h \
         mach/{mach_types,vm_types,machine/vm_types}.h sys/{appleapiopts,types}.h \
         kern/{debug,kern_types,kalloc}.h libkern/kernel_mach_header.h os/overflow.h; do
    mkdir -p "$work/include/$(dirname "$h")"
    touch "$work/include/$h"
done
for target in arm64 arm64e; do
    for f in "$src"/gen/{device_tree,bootargs}.c guest/pexpert/lab.c; do
        clang -target "$target-apple-macos26.0" -ffreestanding -fno-builtin \
          -fno-stack-protector -mgeneral-regs-only -mstrict-align -Os -Wall -Werror \
          -include guest/pexpert/compat.h -I"$work/include" -I"$src" \
          -c "$f" -o "$work/$target-$(basename "$f" .c).o"
    done
done
clang -target arm64-apple-macos26.0 -c guest/pexpert/entry.S -o "$work/entry.o"
ld64.lld -arch arm64 -platform_version macos 26.0 26.0 -e _lab_start -dead_strip \
    -pagezero_size 0 -headerpad 0x400 -no_fixup_chains -no_adhoc_codesign \
    -o "$work/lab" "$work/entry.o" "$work"/arm64-*.o
python3 tools/stage_pexpert.py "$work" "$rev"
