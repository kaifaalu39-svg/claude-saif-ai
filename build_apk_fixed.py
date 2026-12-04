#!/usr/bin/env python3
"""Build UNsigned patched APK (CI then zipaligns + signs with official apksigner):
- patched index.html inside assets/res.zip (payment QR disabled, SAIF/SAIF login)
- AndroidManifest.xml patched: targetSdk 34->29, versionCode 6->7, versionName 6.0.2->6.0.3
- zip written with STORED resources.arsc 4-byte aligned

Output: dist/TopFollow-Pro-Saif-unsigned.apk
Pure stdlib - no external deps.
"""
import hashlib
import io
import os
import struct
import zipfile
import zlib

from patch_manifest import patch_target_sdk, bump_version_code, bump_version_name, read_string_pool

SRC_APK = "Top Follow Pro.apk"
PATCHER_HTML = "patcher-index.html"
OUT_DIR = "dist"
OUT_APK = os.path.join(OUT_DIR, "TopFollow-Pro-Saif-unsigned.apk")


def is_sig_file(name: str) -> bool:
    if not name.startswith("META-INF/"):
        return False
    base = name[len("META-INF/"):]
    if "/" in base:
        return False
    up = base.upper()
    return up == "MANIFEST.MF" or up.endswith((".SF", ".RSA", ".DSA", ".EC"))


def deflate(data: bytes) -> bytes:
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


def build_res_zip() -> bytes:
    src = zipfile.ZipFile(SRC_APK)
    old = zipfile.ZipFile(io.BytesIO(src.read("assets/res.zip")))
    new_index = open(PATCHER_HTML, "rb").read()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as out:
        for info in old.infolist():
            if info.is_dir():
                continue
            data = new_index if info.filename == "index.html" else old.read(info.filename)
            out.writestr(info.filename, data)
    return buf.getvalue()


def write_zip(entries):
    """Write a zip with STORED entries 4-byte aligned via local-header extra field.
    entries: [(name, raw_data, method)] -> (bytes, cd_offset, cd_size, eocd_bytes)."""
    out = bytearray()
    offsets = []
    for name, data, method in entries:
        name_b = name.encode("utf-8")
        crc = zlib.crc32(data) & 0xFFFFFFFF
        comp = data if method == zipfile.ZIP_STORED else deflate(data)
        base = len(out) + 30 + len(name_b)  # would-be data offset
        r = base % 4
        if method == zipfile.ZIP_STORED and r != 0:
            extra_total = (4 - r) + 4  # >= 4 bytes, ends 4-aligned
            extra = struct.pack("<HH", 0xD935, extra_total - 4) + b"\x00" * (extra_total - 4)
        else:
            extra = b""
        offsets.append(len(out))
        out += struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, method, 0, 0x5821,
                           crc, len(comp), len(data), len(name_b), len(extra))
        out += name_b + extra + comp

    cd_offset = len(out)
    for (name, data, method), ofs in zip(entries, offsets):
        name_b = name.encode("utf-8")
        crc = zlib.crc32(data) & 0xFFFFFFFF
        comp_len = len(data) if method == zipfile.ZIP_STORED else len(deflate(data))
        out += struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, (3 << 8) | 20, 20, 0, method,
                           0, 0x5821, crc, comp_len, len(data), len(name_b), 0, 0, 0, 0,
                           (0o644 << 16), ofs)
        out += name_b
    cd_size = len(out) - cd_offset
    out += struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(entries), len(entries),
                       cd_size, cd_offset, 0)
    return bytes(out), cd_offset, cd_size, out[len(out) - 22:]


def parse_manifest_attrs(mf: bytes):
    """Return dict of manifest-element android attrs + app attrs: {name: value_int_or_str}."""
    strings = None
    result = {}
    pos = 8
    while pos + 8 <= len(mf):
        ctype, hdr, csize = struct.unpack_from("<HHI", mf, pos)
        if csize <= 0:
            break
        if ctype == 0x0001:
            strings = read_string_pool(mf, pos)
        elif ctype == 0x0102:
            _ns, _name, attr_start, attr_size, attr_count = struct.unpack_from(
                "<IIHHH", mf, pos + 16)
            base = pos + 16 + attr_start
            for i in range(attr_count):
                a = base + i * attr_size
                _ans, a_name, a_raw = struct.unpack_from("<III", mf, a)
                v_type = mf[a + 15]
                v_data = struct.unpack_from("<I", mf, a + 16)[0]
                if strings is None or a_name == 0xFFFFFFFF or a_name >= len(strings):
                    continue
                aname = strings[a_name]
                if v_type == 0x10:  # INT
                    result[aname] = v_data
                elif v_type == 0x03 and a_raw != 0xFFFFFFFF and a_raw < len(strings):
                    result[aname] = strings[a_raw]  # STRING via raw value
        pos += csize
    return result


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    print("== 1. res.zip with patched index.html ==")
    new_res = build_res_zip()

    print("== 2. entries (old sigs stripped, manifest patched) ==")
    src = zipfile.ZipFile(SRC_APK)
    entries = []
    for info in src.infolist():
        if info.is_dir() or is_sig_file(info.filename):
            continue
        data = new_res if info.filename == "assets/res.zip" else src.read(info.filename)
        if info.filename == "AndroidManifest.xml":
            before = data
            data = patch_target_sdk(data, 34, 29)
            data = bump_version_code(data, 6, 7)
            data = bump_version_name(data, "6.0.2", "6.0.3")
            diffs = [i for i in range(len(data)) if data[i] != before[i]]
            print(f"  manifest patched: {len(diffs)} bytes changed {diffs}")
        entries.append([info.filename, data, info.compress_type])
    assert not any(n.startswith("META-INF/") and ("SF" in n or "RSA" in n or n == "META-INF/MANIFEST.MF")
                   for n, _d, _m in entries), "signature files must be stripped"
    print(f"  {len(entries)} entries carried over")

    print("== 3. write zip (STORED entries 4-byte aligned) ==")
    zip_bytes, cd_offset, cd_size, _eocd = write_zip(entries)
    with open(OUT_APK, "wb") as f:
        f.write(zip_bytes)
    print(f"  wrote {OUT_APK}: {len(zip_bytes)} bytes")

    print("== 4. self-verification ==")
    zf = zipfile.ZipFile(OUT_APK)
    # manifest attributes
    attrs = parse_manifest_attrs(zf.read("AndroidManifest.xml"))
    assert attrs.get("targetSdkVersion") == 29, attrs.get("targetSdkVersion")
    assert attrs.get("minSdkVersion") == 24, attrs.get("minSdkVersion")
    assert attrs.get("versionCode") == 7, attrs.get("versionCode")
    assert attrs.get("versionName") == "6.0.3", attrs.get("versionName")
    print(f"  manifest: versionCode={attrs.get('versionCode')} versionName={attrs.get('versionName')} "
          f"minSdk={attrs.get('minSdkVersion')} targetSdk={attrs.get('targetSdkVersion')} OK")
    # res.zip patch
    res = zipfile.ZipFile(io.BytesIO(zf.read("assets/res.zip")))
    idx = res.read("index.html").decode()
    for needle in ("SAIF", "payment-off", "unlockqr-off", "saif-login", "saif-persist"):
        assert needle in idx, f"patcher missing: {needle}"
    print("  res.zip patched index.html: OK")
    # dex/resources unchanged vs original
    orig = zipfile.ZipFile(SRC_APK)
    assert orig.read("classes.dex") == zf.read("classes.dex")
    assert orig.read("classes2.dex") == zf.read("classes2.dex")
    assert orig.read("resources.arsc") == zf.read("resources.arsc")
    print("  dex + resources.arsc byte-identical to original: OK")
    # resources.arsc stored + aligned
    info = zf.getinfo("resources.arsc")
    hdr = info.header_offset
    nlen, elen = struct.unpack("<HH", zip_bytes[hdr + 26:hdr + 30])
    data_ofs = hdr + 30 + nlen + elen
    assert info.compress_type == zipfile.ZIP_STORED and data_ofs % 4 == 0
    print(f"  resources.arsc: stored + 4-aligned (data@{data_ofs}): OK")
    # zip integrity
    assert zf.testzip() is None
    print("  zip CRC integrity: OK")

    sha = hashlib.sha256(zip_bytes).hexdigest()
    print(f"  unsigned sha256: {sha}")
    print("BUILD OK")


if __name__ == "__main__":
    main()
