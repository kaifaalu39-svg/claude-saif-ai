#!/usr/bin/env python3
"""Rebuild Top Follow Pro APK:
- patched index.html inside assets/res.zip (payment QR disabled, SAIF/SAIF login)
- targetSdkVersion patched 34 -> 29 in AndroidManifest.xml, so Android 11+ devices
  no longer REQUIRE an APK Signature Scheme v2/v3 signature
- JAR v1 signature only (MANIFEST.MF / CERT.SF / CERT.RSA) - same scheme as the
  original APK's v1, which the platform verifier accepts for targetSdk < 30 apps
- zipalign: resources.arsc stored uncompressed and 4-byte aligned (kept anyway)

Inputs: "Top Follow Pro.apk" (original) + "patcher-index.html" (patcher page)
Output: dist/Top Follow Pro (Fixed).apk
Requires: pip install cryptography
"""
import base64
import datetime
import hashlib
import io
import os
import struct
import sys
import zipfile
import zlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization.pkcs7 import PKCS7Options, PKCS7SignatureBuilder
from cryptography.x509.oid import NameOID

from patch_manifest import patch_target_sdk

SRC_APK = "Top Follow Pro.apk"
PATCHER_HTML = "patcher-index.html"
OUT_DIR = "dist"
OUT_APK = os.path.join(OUT_DIR, "Top Follow Pro (Fixed).apk")
TARGET_SDK_NEW = 29
TARGET_SDK_OLD = 34
ENABLE_V2 = False  # v1-only (targetSdk 29 makes v2 unnecessary)

CHUNK_SIZE = 1048576
ALGO_RSA_PKCS1_SHA256 = 0x0103
ALGO_RSA_PKCS1_SHA512 = 0x0104
ALGO_ID_TO_HASH = {0x0103: hashlib.sha256, 0x0104: hashlib.sha512}
HASH_ALGO_TO_NAME = {hashlib.sha256: "SHA256", hashlib.sha512: "SHA512"}
V2_BLOCK_ID = 0x7109871a


# ---------------------------------------------------------------- v1 helpers

def is_sig_file(name: str) -> bool:
    if not name.startswith("META-INF/"):
        return False
    base = name[len("META-INF/"):]
    if "/" in base:
        return False
    up = base.upper()
    return up == "MANIFEST.MF" or up.endswith((".SF", ".RSA", ".DSA", ".EC"))


def sha256_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def _wrap(line: str) -> bytes:
    b = line.encode("utf-8")
    assert len(b) < 72, f"line too long: {line!r}"
    return b + b"\r\n"


def build_v1_signature_files(entries):
    """entries: [(name, data)] of NON-signature files. Returns (MANIFEST.MF, CERT.SF, CERT.RSA)."""
    mf = io.BytesIO()
    mf.write(_wrap("Manifest-Version: 1.0"))
    mf.write(b"\r\n")
    manifest_sections = {}
    for name, data in entries:
        sec = _wrap(f"Name: {name}") + _wrap(f"SHA-256-Digest: {sha256_b64(data)}") + b"\r\n"
        manifest_sections[name] = sec
        mf.write(sec)
    manifest_bytes = mf.getvalue()

    sf = io.BytesIO()
    sf.write(_wrap("Signature-Version: 1.0"))
    sf.write(_wrap("Created-By: 1.0 (Android)"))
    sf.write(_wrap(f"SHA-256-Digest-Manifest: {sha256_b64(manifest_bytes)}"))
    sf.write(b"\r\n")
    for name, _d in entries:
        sf.write(_wrap(f"Name: {name}"))
        sf.write(_wrap(f"SHA-256-Digest: {sha256_b64(manifest_sections[name])}"))
        sf.write(b"\r\n")
    sf_bytes = sf.getvalue()

    key, cert = make_key_and_cert()
    rsa_bytes = (
        PKCS7SignatureBuilder()
        .set_data(sf_bytes)
        .add_signer(cert, key, hashes.SHA256())
        .sign(serialization.Encoding.DER, [PKCS7Options.Binary])
    )
    return manifest_bytes, sf_bytes, rsa_bytes, key, cert


# ---------------------------------------------------------------- key / cert

def make_key_and_cert():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "TopFollow Pro"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "TopFollow Pro"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=9000))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    return key, cert


# ------------------------------------------------------------- zip (aligned)

def deflate(data: bytes) -> bytes:
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


def write_zip(entries):
    """Write a zip with STORED entries 4-byte aligned via local-header extra field.
    entries: [(name, raw_data, method)] -> returns bytes."""
    out = bytearray()
    offsets = []
    for name, data, method in entries:
        name_b = name.encode("utf-8")
        crc = zlib.crc32(data) & 0xFFFFFFFF
        if method == zipfile.ZIP_STORED:
            comp = data
        else:
            comp = deflate(data)
        base = len(out) + 30 + len(name_b)  # offset where entry data would start
        r = base % 4
        if method == zipfile.ZIP_STORED and r != 0:
            extra_total = (4 - r) + 4  # >= 4, and (base + extra_total) % 4 == 0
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


# ------------------------------------------------------- v2 signing block

def lp32(data: bytes) -> bytes:
    return struct.pack("<I", len(data)) + data


def compute_content_digests(contents: bytes, cd: bytes, eocd: bytes, hash_fn) -> bytes:
    """apksig computeOneMbChunkContentDigests: chunks of 1MB per section (never spanning
    sections); chunk digest = H(0xa5 || len32LE || chunk); final = H(0x5a || count32LE
    || concat(chunk digests))."""
    chunk_digests = []
    for section in (contents, cd, eocd):
        for i in range(0, len(section), CHUNK_SIZE):
            chunk = section[i:i + CHUNK_SIZE]
            chunk_digests.append(hash_fn(b"\xa5" + struct.pack("<I", len(chunk)) + chunk).digest())
    final_input = b"\x5a" + struct.pack("<I", len(chunk_digests)) + b"".join(chunk_digests)
    return hash_fn(final_input).digest()


def patch_eocd(eocd: bytes, new_cd_offset: int) -> bytes:
    return eocd[:16] + struct.pack("<I", new_cd_offset) + eocd[20:]


def build_signer_sequence(digests, cert_der, key):
    """digests: [(algo_id, digest_bytes)]. Signs signedData with SHA256 + SHA512 (PKCS1v15)."""
    digests_blob = b"".join(lp32(struct.pack("<I", a) + lp32(d)) for a, d in digests)
    certs_blob = lp32(cert_der)  # sequence of length-prefixed certs (one record)
    attrs_blob = b""  # no additional attributes (field value empty)
    signed_data = lp32(digests_blob) + lp32(certs_blob) + lp32(attrs_blob)

    sig_entries = []
    for algo in (ALGO_RSA_PKCS1_SHA256, ALGO_RSA_PKCS1_SHA512):
        hname = HASH_ALGO_TO_NAME[ALGO_ID_TO_HASH[algo]]
        h = getattr(hashes, hname)()
        sig_entries.append(lp32(struct.pack("<I", algo) + lp32(key.sign(signed_data, padding.PKCS1v15(), h))))
    signatures_blob = lp32(b"".join(sig_entries))
    public_key_der = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    signer = lp32(signed_data) + lp32(signatures_blob) + lp32(public_key_der)
    return lp32(signer)  # single-signer sequence


def build_signing_block(signer_seq: bytes) -> bytes:
    pair_value = struct.pack("<I", V2_BLOCK_ID) + signer_seq
    pair = struct.pack("<Q", len(pair_value)) + pair_value  # uint64 pair length
    # size field value = length of everything AFTER the leading size field:
    # pairs + trailing size field (8) + magic (16)
    total_len = len(pair) + 8 + 16
    return struct.pack("<Q", total_len) + pair + struct.pack("<Q", total_len) + b"APK Sig Block 42"


# ---------------------------------------------------------------- self-verify

def find_signing_block(data: bytes):
    eocd_idx = data.rfind(b"PK\x05\x06")
    cd_size, cd_ofs = struct.unpack("<II", data[eocd_idx + 12:eocd_idx + 20])
    magic_idx = data.rfind(b"APK Sig Block 42", 0, cd_ofs)
    block_end = cd_ofs
    size2, = struct.unpack("<Q", data[magic_idx - 8:magic_idx])
    block_start = block_end - (size2 + 8)
    size1, = struct.unpack("<Q", data[block_start:block_start + 8])
    assert size1 == size2 and block_start + size1 + 8 == block_end
    pairs = {}
    body = data[block_start:block_end]
    off = 8
    while off < len(body) - 24:
        pair_len, = struct.unpack("<Q", body[off:off + 8])
        pair_id, = struct.unpack("<I", body[off + 8:off + 12])
        pairs[pair_id] = body[off + 12:off + 8 + pair_len]
        off += 8 + pair_len
    return block_start, block_end, pairs


def parse_seq(blob: bytes):
    out, i = [], 0
    while i < len(blob):
        l, = struct.unpack("<I", blob[i:i + 4])
        out.append(blob[i + 4:i + 4 + l])
        i += 4 + l
    return out


def self_verify_v2(data: bytes):
    block_start, block_end, pairs = find_signing_block(data)
    eocd_idx = data.rfind(b"PK\x05\x06")
    cd_size, = struct.unpack("<I", data[eocd_idx + 12:eocd_idx + 16])
    cd = data[block_end:block_end + cd_size]
    contents = data[:block_start]
    eocd = patch_eocd(data[eocd_idx:], block_start)

    v2val = pairs[V2_BLOCK_ID]
    slen, = struct.unpack("<I", v2val[:4])
    signer = v2val[4:4 + slen]
    sd_len, = struct.unpack("<I", signer[:4])
    signed_data = signer[4:4 + sd_len]
    o = 4 + sd_len
    sig_len, = struct.unpack("<I", signer[o:o + 4])
    sig_blob = signer[o + 4:o + 4 + sig_len]
    o += 4 + sig_len
    pk_len, = struct.unpack("<I", signer[o:o + 4])
    pk = signer[o + 4:o + 4 + pk_len]

    d_len, = struct.unpack("<I", signed_data[:4])
    digests_blob = signed_data[4:4 + d_len]
    c_off = 4 + d_len
    c_len, = struct.unpack("<I", signed_data[c_off:c_off + 4])
    certs_blob = signed_data[c_off + 4:c_off + 4 + c_len]

    digest_entries = []
    for entry in parse_seq(digests_blob):
        algo, = struct.unpack("<I", entry[:4])
        dl, = struct.unpack("<I", entry[4:8])
        digest_entries.append((algo, entry[8:8 + dl]))
    cert_der = parse_seq(certs_blob)[0]
    cert = x509.load_der_x509_certificate(cert_der)

    for algo, expected in digest_entries:
        actual = compute_content_digests(contents, cd, eocd, ALGO_ID_TO_HASH[algo])
        assert actual == expected, f"content digest mismatch algo {hex(algo)}"
        print(f"  v2 digest {hex(algo)}: OK ({len(actual)} B)")
    for entry in parse_seq(sig_blob[4:4 + struct.unpack('<I', sig_blob[:4])[0]]):
        algo, = struct.unpack("<I", entry[:4])
        sl2, = struct.unpack("<I", entry[4:8])
        sig = entry[8:8 + sl2]
        hname = HASH_ALGO_TO_NAME[ALGO_ID_TO_HASH[algo]]
        cert.public_key().verify(sig, signed_data, padding.PKCS1v15(), getattr(hashes, hname)())
        print(f"  v2 signature {hex(algo)}: OK (RSA PKCS1v15-{hname} over signedData)")
    # public key matches cert
    assert key_spki(cert) == pk, "public key != cert SPKI"
    print(f"  v2 publicKey == cert SPKI: OK")
    return True


def key_spki(cert) -> bytes:
    return cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


# ---------------------------------------------------------------- verify v1

def self_verify_v1(data: bytes):
    zf = zipfile.ZipFile(io.BytesIO(data))
    mf = zf.read("META-INF/MANIFEST.MF")
    sf = zf.read("META-INF/CERT.SF")
    ok = 0
    sections = [s for s in mf.split(b"\r\n\r\n") if s.strip()]
    for sec in sections:
        name = digest = None
        for line in sec.decode().split("\r\n"):
            if line.startswith("Name: "):
                name = line[6:]
            elif line.startswith("SHA-256-Digest: "):
                digest = line.split(": ", 1)[1].strip()
        if name and digest:
            assert sha256_b64(zf.read(name)) == digest, f"manifest digest bad: {name}"
            ok += 1
    print(f"  v1 manifest digests: OK ({ok} files)")
    hdr = sf.split(b"\r\n\r\n")[0].decode()
    for line in hdr.split("\r\n"):
        if line.startswith("SHA-256-Digest-Manifest: "):
            assert line.split(": ", 1)[1].strip() == sha256_b64(mf), "SF manifest digest bad"
    print("  v1 SF whole-manifest digest: OK")


# ---------------------------------------------------------------- main

def build_res_zip():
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


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    print("== 1. res.zip with patched index.html ==")
    new_res = build_res_zip()

    print("== 2. entry list (old sigs stripped; manifest targetSdk 34->29) ==")
    src = zipfile.ZipFile(SRC_APK)
    entries = []
    for info in src.infolist():
        if info.is_dir() or is_sig_file(info.filename):
            continue
        data = new_res if info.filename == "assets/res.zip" else src.read(info.filename)
        if info.filename == "AndroidManifest.xml":
            before = data
            data = patch_target_sdk(data, TARGET_SDK_OLD, TARGET_SDK_NEW)
            diffs = sum(1 for i in range(len(data)) if data[i] != before[i])
            print(f"  manifest patched: targetSdkVersion {TARGET_SDK_OLD} -> {TARGET_SDK_NEW} ({diffs} bytes changed)")
        entries.append([info.filename, data, info.compress_type])
    print(f"  {len(entries)} entries carried over")

    print("== 3. v1 signature files ==")
    plain = [(n, d) for n, d, _m in entries]
    mf, sf, rsa_f, key, cert = build_v1_signature_files(plain)
    entries.append(["META-INF/MANIFEST.MF", mf, zipfile.ZIP_DEFLATED])
    entries.append(["META-INF/CERT.SF", sf, zipfile.ZIP_DEFLATED])
    entries.append(["META-INF/CERT.RSA", rsa_f, zipfile.ZIP_DEFLATED])

    print("== 4. write zip (STORED entries 4-byte aligned) ==")
    zip_bytes, cd_offset0, cd_size0, eocd0 = write_zip(entries)
    print(f"  zip bytes: {len(zip_bytes)}, CD@{cd_offset0}")

    if ENABLE_V2:
        print("== 5. v2 signing block ==")
        contents = zip_bytes[:cd_offset0]
        cd = zip_bytes[cd_offset0:cd_offset0 + cd_size0]
        eocd_for_digest = patch_eocd(eocd0, cd_offset0)
        digests = [
            (ALGO_RSA_PKCS1_SHA256, compute_content_digests(contents, cd, eocd_for_digest, hashlib.sha256)),
            (ALGO_RSA_PKCS1_SHA512, compute_content_digests(contents, cd, eocd_for_digest, hashlib.sha512)),
        ]
        cert_der = cert.public_bytes(serialization.Encoding.DER)
        signer_seq = build_signer_sequence(digests, cert_der, key)
        block = build_signing_block(signer_seq)
        final = contents + block + cd + patch_eocd(eocd0, cd_offset0 + len(block))
        print(f"  signing block: {len(block)} B")
    else:
        print("== 5. v2 signing block: SKIPPED (v1-only, targetSdk 29) ==")
        final = zip_bytes
    with open(OUT_APK, "wb") as f:
        f.write(final)
    print(f"  final apk: {len(final)} B -> {OUT_APK}")

    print("== 6. self-verification ==")
    self_verify_v1(final)
    if ENABLE_V2:
        self_verify_v2(final)
    else:
        assert final.rfind(b"APK Sig Block 42") == -1, "unexpected signing block present"
        print("  no v2 signing block (as intended): OK")
    # resources.arsc stored + aligned check
    zf = zipfile.ZipFile(OUT_APK)
    info = zf.getinfo("resources.arsc")
    raw = open(OUT_APK, "rb").read()
    hdr = info.header_offset
    nlen, elen = struct.unpack("<HH", raw[hdr + 26:hdr + 30])
    data_ofs = hdr + 30 + nlen + elen
    print(f"  resources.arsc: stored={info.compress_type == zipfile.ZIP_STORED}, "
          f"aligned4={(data_ofs % 4) == 0} (data@{data_ofs})")
    assert info.compress_type == zipfile.ZIP_STORED and data_ofs % 4 == 0
    # manifest targetSdk check in final apk
    import tempfile
    mf = zf.read("AndroidManifest.xml")
    from patch_manifest import read_string_pool
    import importlib
    import patch_manifest
    importlib.reload(patch_manifest)
    strings = None
    pos = 8
    found = None
    while pos + 8 <= len(mf):
        ctype, hdr2, csize = struct.unpack_from("<HHI", mf, pos)
        if csize <= 0:
            break
        if ctype == 0x0001:
            strings = patch_manifest.read_string_pool(mf, pos)
        elif ctype == 0x0102:
            _ns, name, attr_start, attr_size, attr_count = struct.unpack_from("<IIHHH", mf, pos + 16)
            base = pos + 16 + attr_start
            for i in range(attr_count):
                a = base + i * attr_size
                _ans, a_name, _raw = struct.unpack_from("<III", mf, a)
                if strings and a_name != 0xFFFFFFFF and a_name < len(strings) and strings[a_name] == "targetSdkVersion":
                    found = struct.unpack_from("<I", mf, a + 16)[0]
        pos += csize
    assert found == TARGET_SDK_NEW, f"final manifest targetSdk={found}"
    print(f"  final manifest targetSdkVersion = {found}: OK")
    print("BUILD OK")


if __name__ == "__main__":
    main()
