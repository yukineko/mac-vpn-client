#!/bin/sh
# C compiler shim for cross-building the macOS slices on Linux: runs `zig cc`
# for the target in ZIG_CC_TARGET (e.g. aarch64-macos), dropping the target
# flags the cc crate adds, which zig sets itself.
#
#   ZIG            command that runs zig (default: zig; e.g. "python3 -m ziglang")
#   ZIG_CC_TARGET  zig target triple
set -eu
n=$#
skip_next=0
while [ "$n" -gt 0 ]; do
    a=$1
    shift
    n=$((n - 1))
    if [ "$skip_next" = 1 ]; then
        skip_next=0
        continue
    fi
    case "$a" in
        --target=*|-mmacosx-version-min=*) ;;
        -arch|-target) skip_next=1 ;;
        # zig writes the absolute source path into the debug info despite
        # -ffile-prefix-map; the C code (ring) is built without debug info.
        -g|-g[0-9]|-gdwarf*) ;;
        /*.c|/*.S|/*.s)
            # zig keeps an absolute source path in the object even with
            # -ffile-prefix-map: compile from the source's directory instead.
            # (The cc crate passes every other path absolute, so cd is safe.)
            src_dir=$(dirname "$a")
            set -- "$@" "$(basename "$a")"
            ;;
        *) set -- "$@" "$a" ;;
    esac
done
if [ -n "${src_dir:-}" ]; then
    cd "$src_dir"
fi
# shellcheck disable=SC2086
exec ${ZIG:-zig} cc -target "$ZIG_CC_TARGET" -g0 "$@"
