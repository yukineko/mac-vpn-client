#!/usr/bin/env python3
"""Merge per-architecture macOS static archives into one universal (fat) file.

A stand-in for `lipo -create` on hosts without Apple's tools. The output is a
Mach-O fat file (big-endian `FAT_MAGIC` header + one `fat_arch` per slice), with
each slice page-aligned, which is what `lipo` itself writes for archives.

    fat_archive.py OUT arm64=libA.a x86_64=libB.a
"""
import struct
import sys

FAT_MAGIC = 0xCAFEBABE
CPU = {
    # name: (cputype, cpusubtype)
    "x86_64": (0x01000007, 3),  # CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL
    "arm64": (0x0100000C, 0),  # CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL
}
ALIGN_LOG2 = 14  # 16 KiB, valid for both architectures


def main(argv):
    if len(argv) < 3:
        sys.exit(__doc__)
    out = argv[1]
    slices = []
    for spec in argv[2:]:
        arch, path = spec.split("=", 1)
        with open(path, "rb") as f:
            data = f.read()
        if not data.startswith(b"!<arch>\n"):
            sys.exit(f"{path}: not an ar archive")
        slices.append((arch, data))

    align = 1 << ALIGN_LOG2
    header_len = 8 + 20 * len(slices)
    offset = header_len
    entries = []
    for arch, data in slices:
        offset = (offset + align - 1) // align * align
        cputype, subtype = CPU[arch]
        entries.append((cputype, subtype, offset, len(data), ALIGN_LOG2, data))
        offset += len(data)

    buf = bytearray(struct.pack(">II", FAT_MAGIC, len(entries)))
    for cputype, subtype, off, size, a, _ in entries:
        buf += struct.pack(">IIIII", cputype, subtype, off, size, a)
    for _, _, off, _, _, data in entries:
        buf += b"\0" * (off - len(buf))
        buf += data
    with open(out, "wb") as f:
        f.write(buf)


if __name__ == "__main__":
    main(sys.argv)
