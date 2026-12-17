#!/bin/sh
# Build libryke_eval.a on a Linux host, for Linux and for macOS (universal):
#
#   dist/linux-x86_64/{debug,release}/libryke_eval.a   x86_64-unknown-linux-gnu
#   dist/macos-universal/{debug,release}/libryke_eval.a arm64 + x86_64 (cross, via zig cc)
#   dist/include/ryke_vpn.h
#
# Release = fat LTO, 1 codegen unit. The Linux release archive gets `strip -S`; the
# macOS archives are not stripped (no Mach-O strip on Linux) — on a Mac, prefer
# scripts/build-lib.sh, which also link-checks each slice.
#
# Link flags:
#   Linux: libryke_eval.a -lpthread -ldl -lm
#   macOS: libryke_eval.a -framework Security -framework CoreFoundation -liconv
#
# Needs: rustup target add x86_64-unknown-linux-gnu aarch64-apple-darwin x86_64-apple-darwin
#        zig (or set ZIG, e.g. ZIG="python3 -m ziglang" after `pip install ziglang`), python3
set -eu

cd "$(dirname "$0")/.."
root=$(pwd)
target_dir=${CARGO_TARGET_DIR:-"$root/target"}
ZIG=${ZIG:-zig}
export ZIG

# Keep local paths out of panic messages, debug info and C objects.
RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$root=ryke-eval --remap-path-prefix=$HOME=~"
export RUSTFLAGS
prefix_map="-ffile-prefix-map=$root=ryke-eval -ffile-prefix-map=$HOME=~"

# zig shims for the macOS slices (cc crate needs a compiler and an archiver per target).
shim_dir="$target_dir/zig-shims"
mkdir -p "$shim_dir"
for arch in aarch64 x86_64; do
    cat > "$shim_dir/cc-$arch" <<EOF
#!/bin/sh
ZIG_CC_TARGET=$arch-macos exec "$root/scripts/zig-cc.sh" "\$@"
EOF
    chmod +x "$shim_dir/cc-$arch"
done
cat > "$shim_dir/ar" <<EOF
#!/bin/sh
exec $ZIG ar "\$@"
EOF
chmod +x "$shim_dir/ar"

export CC_aarch64_apple_darwin="$shim_dir/cc-aarch64"
export CC_x86_64_apple_darwin="$shim_dir/cc-x86_64"
export AR_aarch64_apple_darwin="$shim_dir/ar"
export AR_x86_64_apple_darwin="$shim_dir/ar"
export CFLAGS_aarch64_apple_darwin="$prefix_map"
export CFLAGS_x86_64_apple_darwin="$prefix_map"
export CFLAGS_x86_64_unknown_linux_gnu="$prefix_map"

build() { # target variant
    flag=""
    [ "$2" = release ] && flag="--release"
    # staticlib on its own: with rlib+staticlib, an LTO build leaves bitcode in the archive.
    # shellcheck disable=SC2086
    cargo rustc $flag --target "$1" --lib --crate-type staticlib
}

mkdir -p dist/include
for variant in debug release; do
    build x86_64-unknown-linux-gnu "$variant"
    mkdir -p "dist/linux-x86_64/$variant"
    cp "$target_dir/x86_64-unknown-linux-gnu/$variant/libryke_eval.a" "dist/linux-x86_64/$variant/"

    build aarch64-apple-darwin "$variant"
    build x86_64-apple-darwin "$variant"
    mkdir -p "dist/macos-universal/$variant"
    python3 scripts/fat_archive.py "dist/macos-universal/$variant/libryke_eval.a" \
        "arm64=$target_dir/aarch64-apple-darwin/$variant/libryke_eval.a" \
        "x86_64=$target_dir/x86_64-apple-darwin/$variant/libryke_eval.a"
done
strip -S dist/linux-x86_64/release/libryke_eval.a
cp include/ryke_vpn.h include/module.modulemap dist/include/
mkdir -p dist/swift && cp swift/RykeVPN.swift dist/swift/

for f in dist/linux-x86_64/*/libryke_eval.a dist/macos-universal/*/libryke_eval.a; do
    if strings "$f" | grep -q -e "$HOME" -e "$root"; then
        echo "local path leaked into $f" >&2
        exit 1
    fi
done

# Smoke: a C program links against the Linux archive and calls into it.
smoke="$target_dir/ryke_smoke_linux"
cat > "$smoke.c" <<'EOF'
#include "ryke_vpn.h"
int main(void) { return ryke_vpn_needs_rotation(100, 0) < 0; }
EOF
for variant in debug release; do
    cc -Idist/include "$smoke.c" "dist/linux-x86_64/$variant/libryke_eval.a" -lpthread -ldl -lm -o "$smoke"
    "$smoke"
done
ls -l dist/linux-x86_64/*/libryke_eval.a dist/macos-universal/*/libryke_eval.a
