#!/usr/bin/env bash
# Build on Linux with LLVM 19, clang, lld, make, gcc, uuid-dev and Python 3.11+.
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
cache=${T970_CACHE:-"$repo/vendor/cache"}
mkdir -p "$cache" out
cache=$(cd "$cache" && pwd)
work=$(mktemp -d "$repo/out/build.XXXXXX")
echo "Build workspace: $work" >&2
[[ "$work" != *" "* ]] || { echo "EDK II requires a path without spaces" >&2; exit 2; }
for tool in clang ld.lld lld-link llvm-lib llvm-objcopy gcc make python3 sha256sum; do
    command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 2; }
done
while read -r path upstream commit digest; do
    [[ "$path" != "#" ]] || continue
    archive="$cache/$commit.tgz"
    if [[ ! -f "$archive" ]]; then
        curl -fsSL --retry 2 --max-time 240 "https://codeload.github.com/$upstream/tar.gz/$commit" -o "$work/input.tgz"
        echo "$digest  $work/input.tgz" | sha256sum -c -
        mv "$work/input.tgz" "$archive"
    fi
    echo "$digest  $archive" | sha256sum -c -
    mkdir -p "$work/$path"
    tar -xzf "$archive" --strip-components=1 -C "$work/$path"
done < tools/inputs.lock

export WORKSPACE="$work/build" EDK_TOOLS_PATH="$work/edk/BaseTools" PYTHON_COMMAND=python3
export CONF_PATH="$WORKSPACE/Conf" PACKAGES_PATH="$work/driver:$work/core/package:$work/edk"
CLANG_BIN="$(dirname "$(command -v clang)")/"
export CLANG_BIN PATH="$EDK_TOOLS_PATH/BinWrappers/PosixLike:$EDK_TOOLS_PATH/Source/C/bin:$PATH"
mkdir -p "$CONF_PATH"
for file in build_rule tools_def target; do
    cp "$EDK_TOOLS_PATH/Conf/$file.template" "$CONF_PATH/$file.txt"
done
(
    cd "$WORKSPACE"
    make -C "$EDK_TOOLS_PATH/Source/C" -j4 GenFw || exit 1
    for dsc in DarwinBootPkg/DarwinBoot.dsc UniXNUPkg/UniXNUPkg.dsc; do
        build -p "$dsc" -a AARCH64 -b DEBUG -t CLANGPDB -n 4 || exit 1
    done
) >"$work/build.log" 2>&1 || { tail -30 "$work/build.log" >&2; exit 1; }
python3 tools/stage_handoff.py "$work"
