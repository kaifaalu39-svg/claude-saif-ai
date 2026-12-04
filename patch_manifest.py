#!/usr/bin/env python3
"""Patch AndroidManifest.xml (binary AXML): change targetSdkVersion 34 -> 29.

With targetSdk < 30, Android 11+ no longer requires an APK Signature Scheme
v2/v3 signature, so a plain JAR v1 signature (identical scheme to the original
APK) is sufficient to install.
"""
import struct


def read_string_pool(data: bytes, chunk_start: int):
    """Parse a ResStringPool chunk -> (list_of_strings, strings_start_abs)."""
    ctype, hdr_size, csize = struct.unpack_from("<HHI", data, chunk_start)
    assert ctype == 0x0001, f"not a string pool: {hex(ctype)}"
    string_count, style_count, flags, strings_start, styles_start = struct.unpack_from(
        "<IIIII", data, chunk_start + 8)
    is_utf8 = bool(flags & 0x100)
    strings = []
    offsets = struct.unpack_from(f"<{string_count}I", data, chunk_start + hdr_size)
    base = chunk_start + strings_start
    for off in offsets:
        pos = base + off
        if is_utf8:
            # length: 1 or 2 bytes (high bit = continuation), then bytes, then NUL
            b0 = data[pos]
            if b0 & 0x80:
                ln = ((b0 & 0x7F) << 8) | data[pos + 1]
                pos += 2
            else:
                ln = b0
                pos += 1
            strings.append(data[pos:pos + ln].decode("utf-8", "replace"))
        else:
            u0 = struct.unpack_from("<H", data, pos)[0]
            if u0 & 0x8000:
                ln = ((u0 & 0x7FFF) << 16) | struct.unpack_from("<H", data, pos + 2)[0]
                pos += 4
            else:
                ln = u0
                pos += 2
            strings.append(data[pos:pos + 2 * ln].decode("utf-16-le", "replace"))
    return strings


def patch_target_sdk(manifest: bytes, old_val: int = 34, new_val: int = 29) -> bytes:
    """Return patched manifest bytes; assert exactly one targetSdkVersion attr patched."""
    # walk chunks after the top-level XML chunk header (type 0x0003, headerSize 8)
    assert struct.unpack_from("<HHI", manifest, 0) == (0x0003, 8, len(manifest)), \
        "unexpected XML chunk header"
    strings = None
    patched = bytearray(manifest)
    patches = 0
    pos = 8
    while pos + 8 <= len(manifest):
        ctype, hdr, csize = struct.unpack_from("<HHI", manifest, pos)
        if csize <= 0:
            break
        if ctype == 0x0001:  # string pool
            strings = read_string_pool(manifest, pos)
        elif ctype == 0x0102:  # start element
            ns, name, attr_start, attr_size, attr_count = struct.unpack_from(
                "<IIHHH", manifest, pos + 16)
            attrs_base = pos + 16 + attr_start
            for i in range(attr_count):
                a = attrs_base + i * attr_size
                a_ns, a_name, a_raw = struct.unpack_from("<III", manifest, a)
                v_size = struct.unpack_from("<H", manifest, a + 12)[0]
                v_type = manifest[a + 15]  # Res_value: size(2) res0(1) dataType(1) data(4)
                v_data = struct.unpack_from("<I", manifest, a + 16)[0]
                if strings is not None and a_name != 0xFFFFFFFF and a_name < len(strings):
                    aname = strings[a_name]
                    if aname == "targetSdkVersion":
                        assert v_size == 8 and v_type == 0x10, \
                            f"unexpected value encoding: size={v_size} type={hex(v_type)}"
                        assert v_data == old_val, f"targetSdkVersion={v_data}, expected {old_val}"
                        struct.pack_into("<I", patched, a + 16, new_val)
                        patches += 1
        pos += csize
    assert patches == 1, f"patched {patches} targetSdkVersion attrs, expected exactly 1"
    return bytes(patched)


if __name__ == "__main__":
    import zipfile
    zf = zipfile.ZipFile("Top Follow Pro.apk")
    m = zf.read("AndroidManifest.xml")
    patched = patch_target_sdk(m)
    # byte-level diff summary
    diffs = [i for i in range(len(m)) if m[i] != patched[i]]
    print(f"patched bytes at offsets: {diffs}")
    open("/tmp/build/AndroidManifest.patched.xml", "wb").write(patched)
    print("saved /tmp/build/AndroidManifest.patched.xml")


def bump_version_code(manifest: bytes, old: int = 6, new: int = 7) -> bytes:
    """Patch manifest attribute versionCode (int) old -> new. Exactly one patch."""
    strings = None
    patched = bytearray(manifest)
    count = 0
    pos = 8
    while pos + 8 <= len(manifest):
        ctype, hdr, csize = struct.unpack_from("<HHI", manifest, pos)
        if csize <= 0:
            break
        if ctype == 0x0001:
            strings = read_string_pool(manifest, pos)
        elif ctype == 0x0102:
            _ns, _name, attr_start, attr_size, attr_count = struct.unpack_from(
                "<IIHHH", manifest, pos + 16)
            base = pos + 16 + attr_start
            for i in range(attr_count):
                a = base + i * attr_size
                _ans, a_name, _raw = struct.unpack_from("<III", manifest, a)
                v_type = manifest[a + 15]
                v_data = struct.unpack_from("<I", manifest, a + 16)[0]
                if strings and a_name != 0xFFFFFFFF and a_name < len(strings) \
                        and strings[a_name] == "versionCode":
                    assert v_type == 0x10, f"versionCode type={hex(v_type)}"
                    assert v_data == old, f"versionCode={v_data}, expected {old}"
                    struct.pack_into("<I", patched, a + 16, new)
                    count += 1
        pos += csize
    assert count == 1, f"patched {count} versionCode attrs"
    return bytes(patched)


def bump_version_name(manifest: bytes, old: str = "6.0.2", new: str = "6.0.3") -> bytes:
    """In-place string-pool edit: '6.0.2' -> '6.0.3' (same length, no size change)."""
    assert len(old) == len(new)
    patched = bytearray(manifest)
    count = 0
    pos = 8
    while pos + 8 <= len(manifest):
        ctype, hdr, csize = struct.unpack_from("<HHI", manifest, pos)
        if csize <= 0:
            break
        if ctype == 0x0001:
            string_count, _style_count, flags, strings_start, _styles_start = \
                struct.unpack_from("<IIIII", manifest, pos + 8)
            is_utf8 = bool(flags & 0x100)
            offsets = struct.unpack_from(f"<{string_count}I", manifest, pos + hdr)
            base = pos + strings_start
            for off in offsets:
                p = base + off
                if is_utf8:
                    b0 = manifest[p]
                    if b0 & 0x80:
                        ln = ((b0 & 0x7F) << 8) | manifest[p + 1]
                        plen = 2
                    else:
                        ln = b0
                        plen = 1
                    s = manifest[p + plen:p + plen + ln].decode("utf-8", "replace")
                    if s == old:
                        patched[p + plen + ln - 1] = ord(new[-1])
                        count += 1
                else:
                    u0 = struct.unpack_from("<H", manifest, p)[0]
                    if u0 & 0x8000:
                        ln = ((u0 & 0x7FFF) << 16) | struct.unpack_from("<H", manifest, p + 2)[0]
                        plen = 4
                    else:
                        ln = u0
                        plen = 2
                    s = manifest[p + plen:p + plen + 2 * ln].decode("utf-16-le", "replace")
                    if s == old:
                        struct.pack_into("<H", patched, p + plen + 2 * (ln - 1), ord(new[-1]))
                        count += 1
        pos += csize
    assert count == 1, f"versionName string patched {count} times"
    return bytes(patched)
