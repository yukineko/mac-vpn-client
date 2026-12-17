#!/bin/sh
# Build libryke_eval.a as a universal (arm64 + x86_64) static library in two variants
# and check that each architecture links from C.
#
#   dist/debug/libryke_eval.a    debug profile (debug info, no optimisation)
#   dist/release/libryke_eval.a  release profile (fat LTO, 1 codegen unit) + strip -S
#   dist/include/ryke_vpn.h      the C header
#
# Link flags for the app: libryke_eval.a -framework Security -framework CoreFoundation -liconv
# Needs: rustup target add aarch64-apple-darwin x86_64-apple-darwin
set -eu

cd "$(dirname "$0")/.."
root=$(pwd)
target_dir=${CARGO_TARGET_DIR:-"$root/target"}

# A Command Line Tools SDK newer than its linker makes even an empty program fail to link
# ("ld: tapi error: malformed file"). Use the SDK of the xcode-select developer dir unless
# SDKROOT is set.
if [ -z "${SDKROOT:-}" ]; then
    SDKROOT=$(DEVELOPER_DIR=$(xcode-select -p) xcrun --sdk macosx --show-sdk-path)
    export SDKROOT
fi

# Keep local paths (home directory, checkout location) out of panic messages and debug
# info, so the archives can be published.
RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$root=ryke-eval --remap-path-prefix=$HOME=~"
export RUSTFLAGS

targets="aarch64-apple-darwin x86_64-apple-darwin"

mkdir -p dist/debug dist/release dist/include
for variant in debug release; do
    profile_flag=""
    if [ "$variant" = release ]; then
        profile_flag="--release"
    fi
    slices=""
    for t in $targets; do
        # Build the staticlib on its own (--crate-type staticlib). With both rlib and
        # staticlib requested, a release (LTO) build leaves LLVM bitcode in the archive,
        # which Apple's ld and nm cannot read ("Unknown attribute kind").
        # shellcheck disable=SC2086
        cargo rustc $profile_flag --target "$t" --lib --crate-type staticlib
        slices="$slices $target_dir/$t/$variant/libryke_eval.a"
    done
    # shellcheck disable=SC2086
    lipo -create $slices -output "dist/$variant/libryke_eval.a"
done
# -S: drop debug symbols only. The exported ryke_vpn_* symbols must stay.
strip -S dist/release/libryke_eval.a
cp include/ryke_vpn.h include/module.modulemap dist/include/
mkdir -p dist/swift && cp swift/RykeVPN.swift dist/swift/

for variant in debug release; do
    if strings "dist/$variant/libryke_eval.a" | grep -q -e "$HOME" -e "$root"; then
        echo "local path leaked into dist/$variant/libryke_eval.a" >&2
        exit 1
    fi
done

link_libs="-framework Security -framework CoreFoundation -liconv"
for variant in debug release; do
    lib="dist/$variant/libryke_eval.a"
    for arch in arm64 x86_64; do
        for sym in ryke_vpn_connect ryke_vpn_send ryke_vpn_recv ryke_vpn_free \
                   ryke_vpn_needs_rotation ryke_vpn_build_csr; do
            if ! nm -gU -arch "$arch" "$lib" 2>/dev/null | grep -q " _$sym\$"; then
                echo "missing symbol $sym ($arch) in $lib" >&2
                exit 1
            fi
        done
        exe="$target_dir/link-check-$variant-$arch"
        # shellcheck disable=SC2086
        cc -arch "$arch" -std=c11 -Wall -Wextra -Werror -I include tests/c/smoke.c "$lib" \
            $link_libs -o "$exe"
        if [ "$arch" = "$(uname -m)" ] || arch -"$arch" /usr/bin/true 2>/dev/null; then
            arch -"$arch" "$exe" > /dev/null
            ran="links and runs"
        else
            ran="links (cannot run $arch on this host)"
        fi
        echo "$variant $arch: $ran"
    done
    echo "$variant: $(lipo -archs "$lib"), $(wc -c < "$lib" | tr -d ' ') bytes"
done
