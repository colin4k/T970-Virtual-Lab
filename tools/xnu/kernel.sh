#!/usr/bin/env bash
# Linux only. The working directory is a private, disposable build root.
set -euo pipefail
base=$PWD
export GIT_CEILING_DIRECTORIES="$base"
suffix=${LAB_SUFFIX:-}
action=${1:?expected prepare, headers, libs, build, machine, combined, components, thread-state, entry, kernel, network, runtime, bootcpu, startup, timeouts, locks, timers, cpuid, ccidx, running or tablet}
sdk="$base/sdk"
clt="$base/local/CommandLineTools/usr"
xc="$base/local/XcodeDefault.xctoolchain/usr"
shim="$base/core/scripts/linux"
profile="$base/core/profiles/os/macos-27.3-26C5035r"
jobs=${JOBS:-4}
mkdir -p "$sdk" "$clt/bin" "$base/local/bin"
if [[ $action == prepare ]]; then
  for tool in clang clang++ cc install gm4; do cp "$shim/$tool" "$clt/bin/"; done
  for tool in xcrun plutil; do cp "$shim/$tool" local/bin/; done
  # Build only. Never install a system shim or create a signed image.
  if [[ ! -d xnu ]]; then
    tmp=$(mktemp -d "$base/work.XXXXXX")
    tar -xf xnu.tgz -C "$tmp" --strip-components=1
    cp -R old-xnu/EXTERNAL_HEADERS/TrustCache "$tmp/EXTERNAL_HEADERS/"
    for p in "$base/core/patches/xnu-12377/bcm2837-machine-config.patch" \
             "$base/core/patches/xnu-12377/public-entitlements-v2-header.patch" \
             "$profile/patches/xnu-12377/macos-machine-config.patch"; do
      (cd "$tmp" && git apply --whitespace=nowarn "$p")
    done
    sed -i -e 's|/usr/bin/xcrun|xcrun|g' -e 's|/usr/bin/plutil|plutil|g' "$tmp/makedefs/MakeInc.cmd"
    sed -i '1s|^#!/bin/csh -f|#!/usr/bin/env -S tcsh -f|' "$tmp/SETUP/config/doconf"
    mv "$tmp" xnu
  fi
  export PATH="$base/local/bin:$PATH"
  make -C availability27 install -j"$jobs" OBJROOT="$base/availability-obj" \
    SYMROOT="$base/availability-obj" DSTROOT="$sdk" CMAKE="$(command -v cmake)" NINJA="$(command -v ninja)"
  mkdir -p "$sdk/usr/include" "$sdk/usr/local/include/os" "$sdk/usr/local/include/kernel" \
    "$base/obj/EXPORT_HDRS/libsa" "$sdk/System/Library/Frameworks/Kernel.framework/Versions/A/PrivateHeaders/platform"
  cp "$shim/TargetConditionals.h" "$sdk/usr/include/"
  cp -R platform27/{include,private}/. "$sdk/usr/local/include/"
  cp -R platform27/private/platform/. "$sdk/System/Library/Frameworks/Kernel.framework/Versions/A/PrivateHeaders/platform/"
  for hdr in dispatch27/os/*.h; do
    unifdef -DKERNEL=1 -DOS_FIREHOSE_SPI=1 -DOS_VOUCHER_ACTIVITY_SPI_TYPES=1 -UOS_VOUCHER_ACTIVITY_SPI \
      "$hdr" >"$sdk/usr/local/include/os/${hdr##*/}" || [[ $? == 1 ]]
  done
  exit 0
fi
case "$action" in
  headers|libs|build|machine|combined|components|thread-state|entry|kernel|network|runtime|bootcpu|startup|timeouts|locks|timers|cpuid|ccidx|running|tablet) ;;
  *) exit 2 ;;
esac
export XNU_TOOLCHAIN_BIN="$clt/bin $xc/bin"
export CROSS_CLANG="${CROSS_CLANG:-$base/local/llvm/bin/clang}"
[[ -x $CROSS_CLANG ]] || { echo "missing cross compiler" >&2; exit 2; }
export PATH="$clt/bin:$base/local/bin:$PATH" LC_ALL=C PLATFORM=iPhoneOS
export HOST_CC="$clt/bin/xnu-host-cc" MIGCOM="$clt/libexec/migcom"
export UNIXNU_SDKROOT="$sdk" KERNEL_SDKROOT="$sdk" UNIXNU_SDK_VERSION=27.0
export UNIXNU_PLATFORM_PATH="$sdk/Platforms/iPhoneOS.platform" UNIXNU_SDK_BUILD=26C5035r
export DARWIN_TRIPLE=arm64e-apple-ios27.0
if [[ $action == libs ]]; then
  source "$(dirname "$0")/libs.sh"
  exit 0
fi
common=(HOST_CODESIGN="$(realpath "$(dirname "$0")/check-host-elf.py")" ARCH_CONFIGS=ARM64 MACHINE_CONFIGS=BCM2837 KERNEL_CONFIGS=DEVELOPMENT
  RC_DARWIN_KERNEL_VERSION=25.5.0 RC_ProjectSourceVersion=12377.121.6 MAKEJOBS=-j"$jobs"
  TIGHTBEAMC=tightbeamc-not-supported BUILD_DSYM=0
  MEMORY_SIZE="$(( $(getconf _PHYS_PAGES) * $(getconf PAGE_SIZE) ))"
  SYSCTL_HW_PHYSICALCPU="$(nproc)" SYSCTL_HW_LOGICALCPU="$(nproc)")
if [[ $action == headers ]]; then
  exec make -C xnu installhdrs SDKROOT=macosx "${common[@]}" OBJROOT="$base/obj$suffix" \
    SYMROOT="$base/sym$suffix" DSTROOT="$sdk"
fi
if [[ $suffix == "-custom" ]]; then
  common+=(CFLAGS_EXTRA="-Wno-reserved-identifier -Wno-pre-c11-compat -Wno-missing-designated-field-initializers -Wno-suggest-override -Wno-unnecessary-virtual-specifier -Wno-suggest-destructor-override -Wno-ms-bitfield-padding"
    LD_KERNEL_LIBS="$sdk/usr/local/lib/kernel/libcc_kext.a")
fi
# Only the context switch assembler needs the architectural DIT register.
if [[ $action == entry || $action == bootcpu || $action == startup || $action == timeouts || $action == locks || $action == timers || $action == cpuid || $action == ccidx || $action == running || $action == kernel ]]; then
  common+=("cswitch.o_SFLAGS_ADD=-march=armv8.3-a+dit")
fi
source_dir=xnu
if [[ $action != build ]]; then
  source_dir=xnu-$action
  suffix=-$action
  if [[ ! -d $source_dir ]]; then
    tmp=$(mktemp -d "$base/experiment.XXXXXX")
    cp -R xnu/. "$tmp/"
    for patch in no-apple-cpu-counters source-machine-layer apple-only-core-type apple-only-cpu-tunables; do
      (cd "$tmp" && git apply --check "$base/core/patches/xnu-12377/$patch.patch" && \
        git apply "$base/core/patches/xnu-12377/$patch.patch")
    done
    # Preserve the original all-component build unless a focused probe is requested.
    grep -qxF 'COMP_SUBDIRS_ARM64 = $(ALL_SUBDIRS)' "$tmp/Makefile"
    targets() {
      local conf="$tmp/$1/conf/Makefile.template"
      grep -qxF 'do_build_all:: do_all' "$conf"
      sed -i "s/^do_build_all:: do_all$/do_build_all:: $2/" "$conf"
    }
    if [[ $action == components || $action == thread-state || $action == entry || $action == network || $action == runtime || $action == tablet || $action == bootcpu || $action == startup || $action == timeouts || $action == locks || $action == timers || $action == cpuid || $action == ccidx || $action == running ]]; then
      # Stop at the requested objects. No kernel or global compilation database.
      sed -i '/^do_build_all:: do_build_kernel$/d; /^do_build_all:: do_build_compile_commands_json$/d' "$tmp/makedefs/MakeInc.kernel"
    fi
    if [[ $action == runtime ]]; then
      sed -i 's/^COMP_SUBDIRS_ARM64 = $(ALL_SUBDIRS)$/COMP_SUBDIRS_ARM64 = libkern/' "$tmp/Makefile"
      targets libkern 'OSRuntime.cpo kernel_mach_header.o stack_protector.o'
    elif [[ $action == network ]]; then
      sed -i 's/^COMP_SUBDIRS_ARM64 = $(ALL_SUBDIRS)$/COMP_SUBDIRS_ARM64 = bsd/' "$tmp/Makefile"
      targets bsd 'necp_client.o kern_exec.o'
    elif [[ $action == thread-state || $action == entry || $action == bootcpu || $action == startup || $action == timeouts || $action == locks || $action == timers || $action == cpuid || $action == ccidx || $action == running || $action == kernel ]]; then
      # Board capability declarations only. No key setup code or guest execution.
      (cd "$tmp" && git apply -C2 --include=pexpert/pexpert/arm64/BCM2837.h \
        "$base/core/patches/xnu-12377/native-pac-keys.patch")
      grep -q '^#define HAS_NATIVE_PAC ' "$tmp/pexpert/pexpert/arm64/BCM2837.h"
      if [[ $action == entry || $action == bootcpu || $action == startup || $action == timeouts || $action == locks || $action == timers || $action == cpuid || $action == ccidx || $action == running || $action == kernel ]]; then
        for patch in public-pmap-sart public-pmap-without-monitor; do
          (cd "$tmp" && git apply "$base/core/patches/xnu-12377/$patch.patch")
        done
        if [[ $action == running ]]; then
          sed -i 's/^COMP_SUBDIRS_ARM64 = $(ALL_SUBDIRS)$/COMP_SUBDIRS_ARM64 = osfmk/' "$tmp/Makefile"
          python3 "$(dirname "$0")/running_source.py" "$tmp/osfmk"
          targets osfmk 'timer_call.o machine_routines_common.o locks_arm.o locks.o lock_ticket.o preemption_disable.o'
        elif [[ $action == cpuid || $action == ccidx ]]; then
          sed -i 's/^COMP_SUBDIRS_ARM64 = $(ALL_SUBDIRS)$/COMP_SUBDIRS_ARM64 = osfmk/' "$tmp/Makefile"
          python3 "$(dirname "$0")/cpuid_source.py" "$tmp/osfmk" "$action"
          targets osfmk 'cpuid.o machine_cpuid.o sched_prim.o'
        elif [[ $action == bootcpu || $action == startup || $action == timeouts || $action == locks || $action == timers ]]; then
          python3 "$(dirname "$0")/topology.py" "$tmp/osfmk/arm64" bootcpu
          if [[ $action == startup || $action == timeouts || $action == locks || $action == timers ]]; then
            if [[ $action == timeouts || $action == locks || $action == timers ]]; then
              python3 "$(dirname "$0")/timeout_source.py" "$tmp/osfmk/kern/machine.c"
              echo '#define LAB_TIMEOUTS 1' >>"$tmp/osfmk/arm64/machine_routines.c"
            fi
            if [[ $action == locks || $action == timers ]]; then
              if [[ $action == timers ]]; then
                python3 "$(dirname "$0")/timer_source.py" "$tmp/osfmk"
              else
                python3 "$(dirname "$0")/lock_source.py" "$tmp/osfmk"
              fi
            else
              cat "$(dirname "$0")/../../guest/startup/register.inc" >>"$tmp/osfmk/arm64/machine_routines.c"
            fi
            sed -i 's/^COMP_SUBDIRS_ARM64 = $(ALL_SUBDIRS)$/COMP_SUBDIRS_ARM64 = osfmk bsd/' "$tmp/Makefile"
            if [[ $action == locks || $action == timers ]]; then
              sed -i 's/^COMP_SUBDIRS_ARM64 = osfmk bsd$/COMP_SUBDIRS_ARM64 = osfmk bsd libkern/' "$tmp/Makefile"
              targets libkern 'refcnt.o'
              units='machine_routines.o machine.o lock_group.o locks.o lock_mtx.o lock_rw_old.o locks_arm.o'
              if [[ $action == timers ]]; then
                units+=' timer_call.o arm_timer.o lock_ticket.o'
              fi
              targets osfmk "$units"
            elif [[ $action == timeouts ]]; then
              targets osfmk 'machine_routines.o machine.o'
            else
              targets osfmk 'machine_routines.o'
            fi
            targets bsd 'qsort.o'
          else
            sed -i 's/^COMP_SUBDIRS_ARM64 = $(ALL_SUBDIRS)$/COMP_SUBDIRS_ARM64 = osfmk/' "$tmp/Makefile"
            targets osfmk 'machine_routines.o thread.o timer.o compact_id.o'
          fi
        else
          # Keep the full build in its own tree. Prioritize the same 52 units.
          if [[ $action == entry ]]; then
            sed -i 's/^COMP_SUBDIRS_ARM64 = $(ALL_SUBDIRS)$/COMP_SUBDIRS_ARM64 = osfmk bsd pexpert/' "$tmp/Makefile"
          fi
          while read -r component names; do
            read -ra units <<<"$names"
            goals=("${units[@]/%/.o}")
            if [[ $action == kernel ]]; then goals+=(do_all); fi
            targets "$component" "${goals[*]}"
          done < "$(dirname "$0")/entry.list"
        fi
      else
        sed -i 's/^COMP_SUBDIRS_ARM64 = $(ALL_SUBDIRS)$/COMP_SUBDIRS_ARM64 = osfmk/' "$tmp/Makefile"
        targets osfmk 'status.o sleh.o machine_routines_common.o'
      fi
    elif [[ $action == components || $action == tablet ]]; then
      (cd "$tmp" && git apply "$base/core/patches/xnu-12377/memwired-booter-size-accounting.patch")
      sed -i 's/^COMP_SUBDIRS_ARM64 = $(ALL_SUBDIRS)$/COMP_SUBDIRS_ARM64 = osfmk bsd pexpert/' "$tmp/Makefile"
      targets bsd 'memchr.o strsep.o'
      targets pexpert 'bootargs.o device_tree.o'
      # Keep the full object for the build check. Link only the self-contained
      # topology routines into the guest, without kernel startup registrations.
      python3 "$(dirname "$0")/topology.py" "$tmp/osfmk/arm64" "$action"
      echo 'osfmk/arm64/topology_probe.c standard' >>"$tmp/osfmk/conf/files.arm64"
      if [[ $action == tablet ]]; then
        targets osfmk 'topology_probe.o'
      else
        targets osfmk 'machine_routines_common.o machine_routines.o topology_probe.o'
      fi
    else
      if [[ $action == machine ]]; then
        sed -i 's/^COMP_SUBDIRS_ARM64 = $(ALL_SUBDIRS)$/COMP_SUBDIRS_ARM64 = osfmk/' "$tmp/Makefile"
      fi
      targets osfmk 'sleh.o machine_routines_common.o do_all'
    fi
    mv "$tmp" "$source_dir"
  fi
fi
# Use the same ARM64e board declarations as entry and kernel, including
# when resuming a cached runtime tree. Require an exact header match.
if [[ $action == runtime ]]; then
  (
    cd "$source_dir"
    header=pexpert/pexpert/arm64/BCM2837.h
    patch="$base/core/patches/xnu-12377/native-pac-keys.patch"
    if git apply -C2 --include="$header" --check "$patch" 2>/dev/null; then
      git apply -C2 --include="$header" "$patch"
    else
      git apply -C2 --include="$header" --reverse --check "$patch"
    fi
    grep -q '^#define HAS_NATIVE_PAC ' "$header"
    if [[ -f "$base/xnu-entry/$header" ]]; then
      cmp "$header" "$base/xnu-entry/$header"
    fi
  )
fi
# Apply the public header adapter to fresh trees and existing 0.6 build caches.
# Check both directions so a partial application cannot be silently reused.
if [[ $action == kernel || $action == network ]]; then
  patch="$base/core/patches/xnu-12377/public-entitlements-header.patch"
  (
    cd "$source_dir"
    if git apply --check "$patch" 2>/dev/null; then
      git apply "$patch"
    else
      git apply --reverse --check "$patch"
    fi
  )
fi
if [[ $action == kernel ]]; then
  # MakeInc.rule accepts exit 126 when xcrun resolves UNIFDEF to an empty
  # command, leaving a zero-byte syscall list and incomplete generated headers.
  if ! tool=$(command -v unifdef) || [[ ! -x "$tool" ]]; then
    echo "kernel requires unifdef in PATH" >&2
    exit 2
  fi
  common+=("UNIFDEF=$(realpath "$tool")")
  # Same two link profiles as UniXNU arm64e-threaded-starts.patch.
  # Linux already uses the local classic linker, no macOS xcrun lookup.
  case "${XNU_KERNEL_CHAINED_FIXUPS:-0}" in
    0) common+=("LDFLAGS_KERNEL_ONLY_SUBARCH_arm64e=-Wl,-threaded_starts_section") ;;
    1) ;;  # Retain the original chained-fixups flags for a KC input.
    *) echo "XNU_KERNEL_CHAINED_FIXUPS must be 0 or 1" >&2; exit 2 ;;
  esac
  # Apply only to this disposable non-Apple kernel build. Keep KDK
  # force-loading if the board archive is present. Support resumed builds.
  (
    cd "$source_dir"
    while read -r digest name; do
      patch="$base/core/patches/xnu-12377/$name.patch"
      echo "$digest  $patch" | sha256sum --check --status
      if ! git apply --reverse --check "$patch" 2>/dev/null; then
        git apply --check "$patch"
        git apply "$patch"
      fi
    done <<'PATCHES'
f344edb0abb74082aa382ac902e0dec1045b3d501981a0e0aa8776f77fd82786 optional-kernel-support-archive
b0c1dcf6f2763318bb28a5c15bf2bc990bc8aadb6a2a819bdde6bdffec3f55a5 non-apple-cache-monitor
ab0bf398fff722610ecdd8a50db912fb8355d5a7f2775c6a5a715a6e366e2555 public-missing-definitions
PATCHES
  )
  python3 "$(dirname "$0")/macos_target.py" "$source_dir" "$profile/patches/xnu-12377/macos-target-kernel.patch"
  # Upstream Clang accepts the existing vector operand spelling. Apple's
  # version macro is absent on Linux. Select that branch only in this header.
  isa="$source_dir/osfmk/arm64/corecrypto/arm64_isa_compatibility.h"
  vector=03f07affd1f9593fda19f32eaaa0ce9eca5b39d36e00d0f6ec1e0357357a861d
  case "$(sha256sum "$isa" | cut -d' ' -f1)" in
    77bb3477fb6a8063b458dadb890817e88a7052ef69adbcd159a1fa650f0ec6f9)
      sed '40s/.*/#if defined(__clang__)/' "$isa" >"$isa.new"
      echo "$vector  $isa.new" | sha256sum -c -
      mv "$isa.new" "$isa" ;;
    "$vector") ;;
    *) echo "Unexpected arm64 assembler compatibility header" >&2; exit 2 ;;
  esac
  # mawk preserves nonportable escapes in printf strings. Make only the
  # two generated C casts portable, keeping syscall definitions intact.
  generator="$source_dir/bsd/kern/makesyscalls.sh"
  portable=26bc5e1378a9951a732db3b1b4952798d1a3d84f44f3880b068847dcc9cf231f
  case "$(sha256sum "$generator" | cut -d' ' -f1)" in
    bd44c344880e121277d33c7539c05915a030a52c4ceab7c9f88e54f373293c67)
      sed 's/\\(sy_call_t \*\\)/(sy_call_t *)/g' "$generator" >"$generator.new"
      echo "$portable  $generator.new" | sha256sum -c -
      chmod --reference="$generator" "$generator.new"
      mv "$generator.new" "$generator" ;;
    "$portable") ;;
    *) echo "Unexpected syscall table generator" >&2; exit 2 ;;
  esac
  # Make depends only on the master, so invalidate stale broken output.
  sysent="$base/ios-obj-kernel/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/init_sysent.c"
  if [[ -f "$sysent" ]] && grep -qF '\(sy_call_t *\)' "$sysent"; then
    mv "$sysent" "$sysent.mawk-$(date +%s)"
  fi
  for table in "$base/ios-obj-kernel/DEVELOPMENT_ARM64_BCM2837/bsd"/{,sys/}bsd.syscalls.master; do
    if [[ -f "$table" && ! -s "$table" ]]; then
      # Trigger make's existing generation rules in the disposable tree.
      touch "$source_dir/bsd/kern/syscalls.master"
      break
    fi
  done
fi
exec make -C "$source_dir" build SDKROOT=iphoneos "${common[@]}" \
  ARCH_STRING_FOR_CURRENT_MACHINE_CONFIG=arm64e LARGE_MEMORY_DEFINE=-UARM_LARGE_MEMORY \
  ARM64_LINK_ADDR=0xfffffff007004000 ARM64_PLKSEG_ADDR=0xfffffff004004000 \
  DEPLOYMENT_TARGET_FLAGS="-miphoneos-version-min=27.0 -DXNU_TARGET_OS_OSX" \
  DEPLOYMENT_LINKER_FLAGS="-Wl,-ios_version_min,27.0" BUILD_LTO=0 BOUND_CHECKS=0 BUILD_WERROR=0 \
  OBJROOT="$base/ios-obj$suffix" SYMROOT="$base/ios-sym$suffix" DSTROOT="$base/ios-dst$suffix"
