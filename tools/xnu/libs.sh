# Sourced by kernel.sh after SDK header installation.
# Match the local versions of compiler-rt and Apple's dispatch selected in inputs.lock.
set -euo pipefail
lib="$sdk/usr/local/lib/kernel"
headers="$sdk/System/Library/Frameworks/Kernel.framework"
rt="$base/llvm-src/compiler-rt"
out="$base/libs$suffix"
mkdir -p "$lib" "$out" "$sdk/usr/local/include/kernel/os"
# Explicit host include paths are not valid for cross-compilation.
unset CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH
xcrun clang -std=gnu11 -Os -mkernel -nostdinc -Wno-packed \
    -DKERNEL=1 -DDISPATCH_USE_DTRACE=0 -DOS_ATOMIC_CONFIG_MEMORY_ORDER_DEPENDENCY=1 \
    -DOS_ATOMIC_CONFIG_STARVATION_FREE_ONLY=0 \
    -Idispatch27 -I"$headers/PrivateHeaders" -I"$headers/Headers" \
    -I"$sdk/usr/local/include/os" -I"$sdk/usr/local/include/firehose" \
    -I"$sdk/usr/include" -I"$sdk/usr/local/include" -Ixnu/EXTERNAL_HEADERS \
    -c dispatch27/src/firehose/firehose_buffer.c -o "$out/firehose_buffer.o"
xcrun libtool -static -o "$out/libfirehose_kernel.a" "$out/firehose_buffer.o"
unifdef -DKERNEL=1 -DOS_FIREHOSE_SPI=1 -DOS_VOUCHER_ACTIVITY_SPI_TYPES=1 -UOS_VOUCHER_ACTIVITY_SPI \
    -o "$sdk/usr/local/include/kernel/os/firehose_buffer_private.h" \
    dispatch27/os/firehose_buffer_private.h || [[ $? == 1 ]]
objects=()
for name in InstrProfiling{,Buffer,PlatformDarwin,Writer,Internal,VersionVar}; do
    xcrun clang -isysroot "$sdk" -mkernel -DKERNEL_USE -O3 -fPIC \
        -I"$rt/include" -I"$headers/Headers" -idirafter libc/include \
        -idirafter xnu/libsyscall/wrappers -c "$rt/lib/profile/$name.c" -o "$out/$name.o"
    objects+=("$out/$name.o")
done
xcrun libtool -static -o "$out/libcc_kext.a" "${objects[@]}"
for archive in libfirehose_kernel.a libcc_kext.a; do
    xcrun lipo -info "$out/$archive"
    cp "$out/$archive" "$lib/$archive"
done
