"""数据库与媒体解密 — SQLCipher 4 (AES-256-CBC) & WeChat 4.x V1/V2 .dat"""

import hashlib
import os
import re
import struct

from Crypto.Cipher import AES

PAGE_SZ = 4096
KEY_SZ = 32
SALT_SZ = 16
RESERVE_SZ = 80  # IV(16) + HMAC-SHA512(64)
SQLITE_HDR = b'SQLite format 3\x00'
WAL_MAGIC = (0x377F0682, 0x377F0683)
WAL_HEADER_SZ = 32
WAL_FRAME_HEADER_SZ = 24

SIG_V1 = b"\x07\x08V1\x08\x07"
SIG_V2 = b"\x07\x08V2\x08\x07"
V1_KEY = b"cfcd208495d565ef"
_IMG_PREFIXES = (
    b"\xff\xd8\xff",
    b"\x89PNG\r\n\x1a\n",
    b"GIF8",
    b"BM",
    b"wxgf",
)
_KVCOMM_KEY_RE = re.compile(r"^key_(\d+)_")
_HEX_4_RE = re.compile(r"^[0-9a-fA-F]{4}$")


def decrypt_page(enc_key, page_data, pgno):
    iv = page_data[PAGE_SZ - RESERVE_SZ: PAGE_SZ - RESERVE_SZ + 16]
    if pgno == 1:
        encrypted = page_data[SALT_SZ: PAGE_SZ - RESERVE_SZ]
        cipher = AES.new(enc_key, AES.MODE_CBC, iv)
        decrypted = cipher.decrypt(encrypted)
        return bytes(bytearray(SQLITE_HDR + decrypted + b'\x00' * RESERVE_SZ))
    else:
        encrypted = page_data[:PAGE_SZ - RESERVE_SZ]
        cipher = AES.new(enc_key, AES.MODE_CBC, iv)
        decrypted = cipher.decrypt(encrypted)
        return decrypted + b'\x00' * RESERVE_SZ


def full_decrypt(db_path, out_path, enc_key):
    file_size = os.path.getsize(db_path)
    total_pages = file_size // PAGE_SZ
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(db_path, 'rb') as fin, open(out_path, 'wb') as fout:
        for pgno in range(1, total_pages + 1):
            page = fin.read(PAGE_SZ)
            if len(page) < PAGE_SZ:
                if len(page) > 0:
                    page = page + b'\x00' * (PAGE_SZ - len(page))
                else:
                    break
            fout.write(decrypt_page(enc_key, page, pgno))
    return total_pages


def decrypt_wal(wal_path, out_path, enc_key):
    """Apply committed matching-generation WAL frames onto a decrypted DB."""
    if not os.path.exists(wal_path):
        return 0
    wal_size = os.path.getsize(wal_path)
    if wal_size <= WAL_HEADER_SZ:
        return 0
    patched = 0
    with open(wal_path, 'rb') as wf:
        wal_hdr = wf.read(WAL_HEADER_SZ)
        if len(wal_hdr) < WAL_HEADER_SZ:
            return 0
        magic, _ver, wal_page_sz = struct.unpack('>III', wal_hdr[:12])
        if magic not in WAL_MAGIC or wal_page_sz not in (0, PAGE_SZ):
            return 0
        wal_salt1, wal_salt2 = struct.unpack('>II', wal_hdr[16:24])

        # Pass 1: find the last committed transaction boundary
        last_commit_offset = 0
        committed_pages = 0
        while wf.tell() + WAL_FRAME_HEADER_SZ + PAGE_SZ <= wal_size:
            fh = wf.read(WAL_FRAME_HEADER_SZ)
            if len(fh) < WAL_FRAME_HEADER_SZ:
                break
            pgno, commit_sz, frame_salt1, frame_salt2 = struct.unpack('>IIII', fh[:16])
            wf.seek(PAGE_SZ, os.SEEK_CUR)
            if pgno == 0:
                break
            if frame_salt1 == wal_salt1 and frame_salt2 == wal_salt2 and commit_sz > 0:
                last_commit_offset = wf.tell()
                committed_pages = commit_sz

        if not last_commit_offset or committed_pages == 0:
            return 0

        # Pass 2: decrypt and apply committed frames up to last_commit_offset
        wf.seek(WAL_HEADER_SZ)
        with open(out_path, 'r+b') as df:
            while wf.tell() < last_commit_offset:
                fh = wf.read(WAL_FRAME_HEADER_SZ)
                ep = wf.read(PAGE_SZ)
                if len(fh) < WAL_FRAME_HEADER_SZ or len(ep) < PAGE_SZ:
                    break
                pgno, _commit_sz, frame_salt1, frame_salt2 = struct.unpack('>IIII', fh[:16])
                if frame_salt1 != wal_salt1 or frame_salt2 != wal_salt2:
                    continue
                if pgno == 0 or pgno > committed_pages:
                    continue
                dec = decrypt_page(enc_key, ep, pgno)
                df.seek((pgno - 1) * PAGE_SZ)
                df.write(dec)
                patched += 1
            df.truncate(committed_pages * PAGE_SZ)
    return patched


def _has_image_magic(data: bytes) -> bool:
    if data.startswith(_IMG_PREFIXES):
        return True
    return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"


def _pkcs7_unpad_strict(data: bytes) -> bytes | None:
    if not data or len(data) % 16 != 0:
        return None
    pad = data[-1]
    if pad < 1 or pad > 16 or data[-pad:] != bytes([pad]) * pad:
        return None
    return data[:-pad]


def _parse_image_key(image_aes_key, image_xor_key):
    xor_val = image_xor_key
    raw_aes = image_aes_key
    if isinstance(raw_aes, dict):
        if xor_val is None and raw_aes.get("xor_key") is not None:
            xor_val = raw_aes.get("xor_key")
        raw_aes = raw_aes.get("enc_key")
    elif isinstance(raw_aes, str) and ":" in raw_aes:
        head, tail = raw_aes.split(":", 1)
        raw_aes = head
        if xor_val is None:
            try:
                xor_val = int(tail.strip(), 0)
            except ValueError:
                xor_val = None

    if xor_val is not None:
        try:
            xor_val = int(xor_val) & 0xFF
        except (TypeError, ValueError):
            xor_val = None

    key_bytes = None
    if isinstance(raw_aes, (bytes, bytearray)):
        if len(raw_aes) == 16:
            key_bytes = bytes(raw_aes)
    elif isinstance(raw_aes, str):
        s = raw_aes.strip()
        if len(s) == 32:
            try:
                key_bytes = bytes.fromhex(s)
            except ValueError:
                key_bytes = None
        elif len(s) == 16:
            try:
                key_bytes = s.encode("ascii")
            except UnicodeEncodeError:
                key_bytes = None
    return key_bytes, xor_val


def _infer_tail_xor_key(prefix_plain: bytes, tail_enc: bytes) -> int | None:
    if not tail_enc:
        return None
    endings = []
    if prefix_plain.startswith(b"\xff\xd8\xff"):
        endings.append(b"\xff\xd9")
    elif prefix_plain.startswith(b"\x89PNG\r\n\x1a\n"):
        endings.append(b"IEND\xaeB`\x82")
    for ending in endings:
        if len(tail_enc) < len(ending):
            continue
        keys = {a ^ b for a, b in zip(tail_enc[-len(ending):], ending)}
        if len(keys) == 1:
            return keys.pop()
    return None


def _decrypt_v1_v2_prefix(data: bytes, key_bytes: bytes):
    if len(data) < 31 or data[:6] not in (SIG_V1, SIG_V2):
        return None
    aes_size, xor_size = struct.unpack("<II", data[6:14])
    aligned_aes_size = aes_size + (16 - (aes_size % 16))
    aes_end = 15 + aligned_aes_size
    raw_end = len(data) - xor_size
    if aes_size <= 0 or aes_end > raw_end or raw_end < 15:
        return None
    try:
        dec = AES.new(key_bytes, AES.MODE_ECB).decrypt(data[15:aes_end])
    except ValueError:
        return None
    unpadded = _pkcs7_unpad_strict(dec)
    if unpadded is None or len(unpadded) != aes_size or not _has_image_magic(unpadded):
        return None
    return unpadded, data[aes_end:raw_end], data[raw_end:]


def decrypt_image(dat_path, out_path, image_aes_key=None, image_xor_key=None):
    """解密微信 .dat 图片文件。支持旧版单字节 XOR 与 4.x V1/V2 (AES-128-ECB + PKCS7 + XOR)。"""
    if not os.path.exists(dat_path):
        return False

    try:
        with open(dat_path, 'rb') as f:
            data = f.read()
    except OSError:
        return False

    if not data:
        return False

    header6 = data[:6]
    if header6 in (SIG_V1, SIG_V2):
        if header6 == SIG_V1:
            key_bytes = V1_KEY
            _, xor_byte = _parse_image_key(image_aes_key, image_xor_key)
        else:
            key_bytes, xor_byte = _parse_image_key(image_aes_key, image_xor_key)

        if not key_bytes or len(key_bytes) != 16:
            return False

        parts = _decrypt_v1_v2_prefix(data, key_bytes)
        if parts is None:
            return False
        unpadded, middle_raw, tail_enc = parts

        if tail_enc:
            if xor_byte is None:
                xor_byte = _infer_tail_xor_key(unpadded, tail_enc)
            if xor_byte is None:
                return False
            tail_dec = bytes(b ^ xor_byte for b in tail_enc)
        else:
            tail_dec = b""

        out_bytes = unpadded + middle_raw + tail_dec
        if not _has_image_magic(out_bytes):
            return False

        os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
        with open(out_path, 'wb') as out_f:
            out_f.write(out_bytes)
        return True

    # Already plaintext image
    if _has_image_magic(data):
        os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
        with open(out_path, 'wb') as out_f:
            out_f.write(data)
        return True

    # Legacy single-byte XOR fallback (non-V1/V2 payloads only)
    for k in sorted({data[0] ^ magic[0] for magic in _IMG_PREFIXES[:4]}):
        probe = bytes(b ^ k for b in data[:16])
        if _has_image_magic(probe):
            os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
            with open(out_path, 'wb') as out_f:
                out_f.write(data.translate(bytes(v ^ k for v in range(256))))
            return True

    return False


def _wxid_candidates_from_db_dir(db_dir: str) -> list[str]:
    norm_db = os.path.normpath(db_dir)
    acct_dir = os.path.dirname(norm_db) if os.path.basename(norm_db) == "db_storage" else norm_db
    raw = os.path.basename(acct_dir).strip()
    if not raw:
        return []
    cands = []
    if raw.startswith("wxid_"):
        head = raw[5:].split("_", 1)[0]
        norm = f"wxid_{head}"
        cands.append(norm)
    elif "_" in raw:
        base, suffix = raw.rsplit("_", 1)
        if _HEX_4_RE.match(suffix):
            cands.append(base)
    if raw not in cands:
        cands.append(raw)
    return cands


def _kvcomm_dir_candidates(db_dir: str) -> list[str]:
    norm_db = os.path.normpath(db_dir)
    parts = norm_db.split(os.sep)
    cands = []
    if "xwechat_files" in parts:
        idx = parts.index("xwechat_files")
        docs_root = os.sep.join(parts[:idx]) or os.sep
        cands.append(os.path.join(docs_root, "app_data", "net", "kvcomm"))
        cands.append(os.path.join(docs_root, "xwechat", "net", "kvcomm"))
    cands.append(
        os.path.expanduser(
            "~/Library/Containers/com.tencent.xinWeChat/Data/Documents/app_data/net/kvcomm"
        )
    )
    out = []
    for c in cands:
        if c not in out:
            out.append(c)
    return out


def _collect_v2_dat_samples(acct_dir: str, limit: int = 16) -> list[bytes]:
    attach_dir = os.path.join(acct_dir, "msg", "attach")
    if not os.path.isdir(attach_dir):
        return []
    samples = []
    for root, _dirs, files in os.walk(attach_dir):
        for name in files:
            if not name.endswith(".dat"):
                continue
            p = os.path.join(root, name)
            try:
                if os.path.getsize(p) < 31:
                    continue
                with open(p, "rb") as f:
                    blob = f.read(65536)
                if blob[:6] == SIG_V2:
                    samples.append(blob)
                    if len(samples) >= limit:
                        return samples
            except OSError:
                continue
    return samples


def derive_macos_v2_image_key(db_dir: str) -> dict | None:
    """Derive macOS WeChat 4.x V2 image AES + XOR key offline from kvcomm uin files."""
    if not db_dir:
        return None
    norm_db = os.path.normpath(db_dir)
    acct_dir = os.path.dirname(norm_db) if os.path.basename(norm_db) == "db_storage" else norm_db
    wxids = _wxid_candidates_from_db_dir(db_dir)
    if not wxids:
        return None

    uins = []
    seen_uins = set()
    for kv_dir in _kvcomm_dir_candidates(db_dir):
        if not os.path.isdir(kv_dir):
            continue
        try:
            for name in sorted(os.listdir(kv_dir)):
                m = _KVCOMM_KEY_RE.match(name)
                if m:
                    uin = int(m.group(1))
                    if uin not in seen_uins:
                        seen_uins.add(uin)
                        uins.append(uin)
        except OSError:
            continue

    if not uins:
        return None

    samples = _collect_v2_dat_samples(acct_dir, limit=16)
    for wxid in wxids:
        for uin in uins:
            aes_bytes = hashlib.md5(f"{uin}{wxid}".encode("utf-8")).hexdigest()[:16].encode("ascii")
            xor_key = uin & 0xFF
            if not samples:
                return {"enc_key": aes_bytes.hex(), "xor_key": xor_key}
            for sample in samples:
                if _decrypt_v1_v2_prefix(sample, aes_bytes) is not None:
                    return {"enc_key": aes_bytes.hex(), "xor_key": xor_key}
    return None
