#!/bin/sh
# Build libryke_eval.a in two variants and check that each links from C.
#
#   dist/debug/libryke_eval.a    debug profile (debug info, no optimisation)
#   dist/release/libryke_eval.a  release profile (fat LTO, 1 codegen unit) + strip -S
#   dist/include/ryke_vpn.h      the C header
#
# Link flags for the app: libryke_eval.a -framework Security -framework CoreFoundation -liconv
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

# Build the staticlib on its own (--crate-type staticlib). With both rlib and staticlib
# requested, a release (LTO) build leaves LLVM bitcode in the archive, which Apple's ld
# and nm cannot read ("Unknown attribute kind"), so the .a would not link from Xcode.
cargo rustc --lib --crate-type staticlib
cargo rustc --release --lib --crate-type staticlib

mkdir -p dist/debug dist/release dist/include
cp "$target_dir/debug/libryke_eval.a" dist/debug/
cp "$target_dir/release/libryke_eval.a" dist/release/
# -S: drop debug symbols only. The exported ryke_vpn_* symbols must stay.
strip -S dist/release/libryke_eval.a
cp include/ryke_vpn.h dist/include/

link_libs="-framework Security -framework CoreFoundation -liconv"
for variant in debug release; do
    lib="dist/$variant/libryke_eval.a"
    for sym in ryke_vpn_connect ryke_vpn_send ryke_vpn_recv ryke_vpn_free \
               ryke_vpn_needs_rotation ryke_vpn_build_csr; do
        if ! nm -gU "$lib" 2>/dev/null | grep -q " _$sym\$"; then
            echo "missing symbol $sym in $lib" >&2
            exit 1
        fi
    done
    exe="$target_dir/link-check-$variant"
    # shellcheck disable=SC2086
    cc -std=c11 -Wall -Wextra -Werror -I include tests/c/smoke.c "$lib" $link_libs -o "$exe"
    "$exe" > /dev/null
    echo "$variant: $(wc -c < "$lib" | tr -d ' ') bytes, links and runs"
done
