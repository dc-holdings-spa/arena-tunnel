#!/usr/bin/env python3
"""Check the Windows identity embedded in an arena-tunnel .exe.

Usage: verify-pe.py <client|server> <version> <exe>
       verify-pe.py --dump <exe>

Requires pefile (pip install pefile). Runs on Linux; no Windows runner needed.
"""
import re
import struct
import sys
from pathlib import Path

import pefile

ROOT = Path(__file__).resolve().parent.parent
EXPECTED = {
    "client": {
        "FileDescription": "Arena Tunnel",
        "InternalName": "arena-tunnel",
        "OriginalFilename": "arena-tunnel.exe",
    },
    "server": {
        "FileDescription": "Arena Tunnel Server",
        "InternalName": "arena-tunnel-server",
        "OriginalFilename": "arena-tunnel-server.exe",
    },
}
COMMON = {
    "ProductName": "Adversario Arena",
    "CompanyName": "Adversario",
    "LegalCopyright": "© 2026 DC Holdings SpA",
}
WIN10_11 = "{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"


def read(path):
    pe = pefile.PE(str(path), fast_load=True)
    pe.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
    fixed = getattr(pe, "VS_FIXEDFILEINFO", None)
    strings = {}
    for group in getattr(pe, "FileInfo", None) or []:
        for item in group:
            if item.Key == b"StringFileInfo":
                for table in item.StringTable:
                    for k, v in table.entries.items():
                        strings[k.decode()] = v.decode("utf-8")
    icons, manifest = set(), b""
    for entry in getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None).entries if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE") else []:
        for leaf in entry.directory.entries:
            data = leaf.directory.entries[0].data.struct
            blob = pe.get_data(data.OffsetToData, data.Size)
            if entry.id == pefile.RESOURCE_TYPE["RT_ICON"]:
                icons.add(blob)
            elif entry.id == pefile.RESOURCE_TYPE["RT_MANIFEST"]:
                manifest = blob
    return fixed, strings, icons, manifest


def ico_images(path):
    raw = path.read_bytes()
    count = struct.unpack_from("<H", raw, 4)[0]
    out = set()
    for i in range(count):
        size, offset = struct.unpack_from("<II", raw, 6 + i * 16 + 8)
        out.add(raw[offset:offset + size])
    return out


def main():
    if sys.argv[1] == "--dump":
        fixed, strings, icons, manifest = read(sys.argv[2])
        print(f"fixed={'yes' if fixed else 'none'} icons={len(icons)} manifest={'yes' if manifest else 'none'}")
        for k in ("FileDescription", "ProductName", "CompanyName", "LegalCopyright", "InternalName", "OriginalFilename", "FileVersion", "ProductVersion"):
            print(f"{k}={strings.get(k, '')}")
        return
    kind, version, exe = sys.argv[1], sys.argv[2], sys.argv[3]
    fixed, strings, icons, manifest = read(exe)
    text = version[1:] if version[:1] in ("v", "V") else version
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?", text)
    nums = [int(m.group(i) or 0) for i in range(1, 5)] if m else [0, 0, 0, 0]
    shown = text if m else "0.0.0-" + re.sub(r"[^0-9A-Za-z.+-]", "-", text)
    expected = {**COMMON, **EXPECTED[kind], "FileVersion": shown, "ProductVersion": shown}
    errors = []
    for key, value in expected.items():
        if strings.get(key) != value:
            errors.append(f"{key}: got {strings.get(key)!r}, want {value!r}")
    if not fixed:
        errors.append("no VS_FIXEDFILEINFO")
    else:
        want = (nums[0] << 16 | nums[1], nums[2] << 16 | nums[3])
        for info in fixed:
            if (info.FileVersionMS, info.FileVersionLS) != want or (info.ProductVersionMS, info.ProductVersionLS) != want:
                errors.append(f"fixed version {info.FileVersionMS:#x}/{info.FileVersionLS:#x}, want {want}")
    if not ico_images(ROOT / "assets/arena.ico") <= icons:
        errors.append("brand icon images missing")
    text_manifest = manifest.decode("utf-8", "replace")
    for needle in ('level="asInvoker"', "permonitorv2", "<dpiAware", WIN10_11, "longPathAware"):
        if needle not in text_manifest:
            errors.append(f"manifest lacks {needle}")
    if errors:
        print(f"FAIL {exe}")
        for e in errors:
            print("  " + e)
        sys.exit(1)
    print(f"OK {exe}: {strings['FileDescription']} | {strings['ProductName']} | {strings['CompanyName']} | {strings['LegalCopyright']} | {strings['InternalName']} | {strings['OriginalFilename']} | {strings['FileVersion']} | icon+manifest")


main()
