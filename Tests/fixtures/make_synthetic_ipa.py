#!/usr/bin/env python3
"""Create small, non-runnable synthetic IPAs for VFPKit/CLI tests.

The fixtures exercise ZIP/DEFLATE parsing, Mach-O FAT/thin encryption metadata,
Info.plist parsing, and SINF selector metadata only. They are not valid signed
apps and contain deterministic filler instead of real ciphertext.
"""
from __future__ import annotations

import plistlib
import struct
import sys
import zipfile
from pathlib import Path


def atom(typ: str, payload: bytes) -> bytes:
    assert len(typ) == 4
    return struct.pack(">I", 8 + len(payload)) + typ.encode("ascii") + payload


def sinf(selector_user: int, selector_key: int, private_len: int = 360, rights_len: int = 16) -> bytes:
    private = bytearray(b"\x11" * private_len)
    # Current layouts end in 8 zero bytes when priv length is 8 mod 16.
    if len(private) % 16 == 8:
        private[-8:] = b"\x00" * 8
    fields = (
        atom("user", struct.pack(">I", selector_user))
        + atom("key ", struct.pack(">I", selector_key))
        + atom("priv", bytes(private))
        + atom("righ", b"\x22" * rights_len)
        + atom("crdt", b"\x00" * 4)
    )
    return atom("sinf", atom("schi", fields))


def thin_macho_arm64(
    cryptoff: int = 0x1000,
    cryptsize: int = 0x2000,
    cryptid: int = 1,
    subtype: int = 0,
    encrypted: bool = True,
) -> bytes:
    commands = b""
    ncmds = 0
    if encrypted:
        commands += struct.pack("<IIIIII", 0x2C, 24, cryptoff, cryptsize, cryptid, 0)
        ncmds = 1
    header = struct.pack(
        "<IIIIIIII",
        0xFEEDFACF,
        0x0100000C,
        subtype,
        2,
        ncmds,
        len(commands),
        0,
        0,
    )
    body = bytearray(header + commands)
    total = max(len(body), cryptoff + (cryptsize if encrypted else 0))
    if len(body) < total:
        body.extend(bytes([0x5A]) * (total - len(body)))
    return bytes(body)


def fat_macho(slices: list[bytes], align: int = 12) -> bytes:
    alignment = 1 << align
    offset = 0x1000
    entries = []
    payload = bytearray()
    cursor = 0
    for blob in slices:
        pad = (alignment - (offset + cursor) % alignment) % alignment
        cursor += pad
        entries.append((0x0100000C, 0, offset + cursor, len(blob)))
        cursor += len(blob)
        payload.extend(b"\x00" * pad)
        payload.extend(blob)
    header = struct.pack(">II", 0xCAFEBABE, len(slices))
    for cputype, subtype, off, size in entries:
        header += struct.pack(">IIIII", cputype, subtype, off, size, align)
    result = bytearray(offset + len(payload))
    result[: len(header)] = header
    result[offset:] = payload
    return bytes(result)


INFO_PLIST = plistlib.dumps(
    {
        "CFBundleIdentifier": "com.example.vfp.demo",
        "CFBundleName": "Demo",
        "CFBundleDisplayName": "Demo",
        "CFBundleExecutable": "Demo",
        "CFBundleShortVersionString": "1.2.3",
        "CFBundleVersion": "42",
        "MinimumOSVersion": "15.0",
        "CFBundlePackageType": "APPL",
    },
    fmt=plistlib.FMT_XML,
)


def write_ipa(path: Path, multi_selector: bool = False) -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        def add(name: str, data: bytes) -> None:
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 2, 3, 4, 6))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data)

        add("Payload/", b"")
        add("Payload/Demo.app/", b"")
        add("Payload/Demo.app/Info.plist", INFO_PLIST)
        demo = fat_macho([thin_macho_arm64(cryptsize=0x2000), thin_macho_arm64(cryptsize=0x4000, subtype=2)])
        add("Payload/Demo.app/Demo", demo)
        add("Payload/Demo.app/SC_Info/Demo.sinf", sinf(0x12345678, 2))
        add("Payload/Demo.app/SC_Info/Manifest.plist", plistlib.dumps({"SinfPaths": ["Payload/Demo.app/SC_Info/Demo.sinf"]}))
        add(
            "Payload/Demo.app/Frameworks/Kit.framework/Info.plist",
            plistlib.dumps({"CFBundleIdentifier": "com.example.vfp.kit", "CFBundleExecutable": "Kit"}),
        )
        if multi_selector:
            kit = thin_macho_arm64(cryptsize=0x2000)
            add("Payload/Demo.app/Frameworks/Kit.framework/Kit", kit)
            add("Payload/Demo.app/Frameworks/Kit.framework/SC_Info/Kit.sinf", sinf(0x12345678, 3))
        else:
            kit = thin_macho_arm64(encrypted=False)
            add("Payload/Demo.app/Frameworks/Kit.framework/Kit", kit)
            add("Payload/Demo.app/Frameworks/Kit.framework/SC_Info/Kit.sinf", sinf(0x12345678, 2))
        add("Payload/Demo.app/Assets.car", b"not a mach-o file; should be ignored")


def main() -> None:
    output = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent)
    output.mkdir(parents=True, exist_ok=True)
    write_ipa(output / "Synthetic.ipa")
    write_ipa(output / "SyntheticMultiSelector.ipa", multi_selector=True)
    print(f"Wrote {output / 'Synthetic.ipa'}")
    print(f"Wrote {output / 'SyntheticMultiSelector.ipa'}")


if __name__ == "__main__":
    main()
