"""
跨平台共享的内存扫描逻辑：HMAC 验证、DB 收集、hex 模式匹配与结果输出。

从 wechat-decrypt/key_scan_common.py 适配，save_results 改为返回 dict。
"""

import hashlib
import hmac as hmac_mod
import json
import os
import re
import struct

PAGE_SZ = 4096
KEY_SZ = 32
SALT_SZ = 16
KDF_ITER = 256000

# WeChat 4.1+/4.2.x WCDB.Config.Cipher 32-byte repeating XOR mask
WCDB_CIPHER_XOR_MASK = bytes.fromhex(
    "d2c7442458020000004889442450488b"
    "450048844c2448488944254048584c24"
)
_XOR_PREFIXES = (
    bytes([ord("x") ^ WCDB_CIPHER_XOR_MASK[0], ord("'") ^ WCDB_CIPHER_XOR_MASK[1]]),
    bytes([ord("X") ^ WCDB_CIPHER_XOR_MASK[0], ord("'") ^ WCDB_CIPHER_XOR_MASK[1]]),
)
_XOR_PAIR_SUFFIX = ord("'") ^ WCDB_CIPHER_XOR_MASK[98 % len(WCDB_CIPHER_XOR_MASK)]

_CRITICAL_SHARD_RE = re.compile(r"^message/(?:media|message|biz_message)_[0-9]+\.db$")

# 4.0+ V2 图片加密密钥特征 (AES-128-ECB)
# 根据 wechat-decrypt，该密钥通常在内存中以特定模式出现
IMAGE_AES_KEY_PATTERN = re.compile(rb'([0-9a-fA-F]{32})')


def derive_enc_key(passphrase_bytes: bytes, salt_bytes: bytes) -> bytes:
    """Derive a per-database 32-byte SQLCipher 4 key via PBKDF2-HMAC-SHA512."""
    return hashlib.pbkdf2_hmac("sha512", passphrase_bytes, salt_bytes, KDF_ITER, dklen=KEY_SZ)


def is_critical_db(rel_path: str) -> bool:
    """Return True if rel_path is a core WeChat database required for normal queries."""
    norm = rel_path.replace("\\", "/").lstrip("./")
    if norm in (
        "session/session.db",
        "contact/contact.db",
        "message/message_fts.db",
        "favorite/favorite.db",
    ):
        return True
    return bool(_CRITICAL_SHARD_RE.match(norm))


def _normalize_hex(value, expected_len: int) -> str | None:
    if not isinstance(value, str):
        return None
    s = value.strip().lower()
    if len(s) != expected_len:
        return None
    try:
        bytes.fromhex(s)
    except ValueError:
        return None
    return s

def verify_enc_key(enc_key, db_page1):
    """通过 HMAC-SHA512 校验 page 1 验证 enc_key 是否正确。"""
    salt = db_page1[:SALT_SZ]
    mac_salt = bytes(b ^ 0x3A for b in salt)
    mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=KEY_SZ)
    hmac_data = db_page1[SALT_SZ: PAGE_SZ - 80 + 16]
    stored_hmac = db_page1[PAGE_SZ - 64: PAGE_SZ]
    hm = hmac_mod.new(mac_key, hmac_data, hashlib.sha512)
    hm.update(struct.pack("<I", 1))
    return hm.digest() == stored_hmac


def collect_db_files(db_dir):
    """遍历 db_dir 收集所有 .db 文件及其 salt。

    返回 (db_files, salt_to_dbs):
      db_files: [(rel_path, abs_path, size, salt_hex, page1_bytes), ...]
      salt_to_dbs: {salt_hex: [rel_path, ...]}
    """
    db_files = []
    salt_to_dbs = {}
    for root, dirs, files in os.walk(db_dir):
        for name in files:
            if not name.endswith(".db") or name.endswith("-wal") or name.endswith("-shm"):
                continue
            path = os.path.join(root, name)
            size = os.path.getsize(path)
            if size < PAGE_SZ:
                continue
            with open(path, "rb") as f:
                page1 = f.read(PAGE_SZ)
            rel = os.path.relpath(path, db_dir)
            salt = page1[:SALT_SZ].hex()
            db_files.append((rel, path, size, salt, page1))
            salt_to_dbs.setdefault(salt, []).append(rel)
    return db_files, salt_to_dbs


def _iter_xor_xhex_pairs(data: bytes):
    """Yield (offset, enc_key_hex, salt_hex) for 4.1+ XOR-obfuscated x'<96hex>' literals."""
    total = 99
    if len(data) < total:
        return
    mask = WCDB_CIPHER_XOR_MASK
    mask_len = len(mask)
    for prefix in _XOR_PREFIXES:
        pos = 0
        while True:
            idx = data.find(prefix, pos)
            if idx < 0 or idx + total > len(data):
                break
            if data[idx + total - 1] == _XOR_PAIR_SUFFIX:
                chars = []
                valid = True
                for j in range(96):
                    ch = data[idx + 2 + j] ^ mask[(2 + j) % mask_len]
                    if not (
                        48 <= ch <= 57
                        or 65 <= ch <= 70
                        or 97 <= ch <= 102
                    ):
                        valid = False
                        break
                    chars.append(chr(ch).lower())
                if valid:
                    hex_str = "".join(chars)
                    yield idx, hex_str[:64], hex_str[64:]
                    pos = idx + total
                    continue
            pos = idx + 1


def scan_memory_for_keys(data, hex_re, db_files, salt_to_dbs, key_map,
                         remaining_salts, base_addr, pid, print_fn):
    """扫描一段内存数据，匹配 hex 模式（含 4.1+ XOR 混淆）并验证密钥。

    返回本次扫描匹配到的 hex 模式数量。
    """
    matches = 0
    for m in hex_re.finditer(data):
        hex_str = m.group(1).decode().lower()
        addr = base_addr + m.start()
        matches += 1
        hex_len = len(hex_str)

        if hex_len == 96:
            enc_key_hex = hex_str[:64]
            salt_hex = hex_str[64:]
            if salt_hex in remaining_salts:
                enc_key = bytes.fromhex(enc_key_hex)
                for rel, path, sz, s, page1 in db_files:
                    if s == salt_hex and verify_enc_key(enc_key, page1):
                        key_map[salt_hex] = enc_key_hex
                        remaining_salts.discard(salt_hex)
                        dbs = salt_to_dbs[salt_hex]
                        print_fn(f"\n  [FOUND] salt={salt_hex}")
                        print_fn(f"    PID={pid} 地址: 0x{addr:016X}")
                        print_fn(f"    数据库: {', '.join(dbs)}")
                        break

        elif hex_len == 64:
            if not remaining_salts:
                continue
            enc_key_hex = hex_str
            enc_key = bytes.fromhex(enc_key_hex)
            for rel, path, sz, salt_hex_db, page1 in db_files:
                if salt_hex_db in remaining_salts and verify_enc_key(enc_key, page1):
                    key_map[salt_hex_db] = enc_key_hex
                    remaining_salts.discard(salt_hex_db)
                    dbs = salt_to_dbs[salt_hex_db]
                    print_fn(f"\n  [FOUND] salt={salt_hex_db}")
                    print_fn(f"    PID={pid} 地址: 0x{addr:016X}")
                    print_fn(f"    数据库: {', '.join(dbs)}")
                    break

        elif hex_len > 96 and hex_len % 2 == 0:
            enc_key_hex = hex_str[:64]
            salt_hex = hex_str[-32:]
            if salt_hex in remaining_salts:
                enc_key = bytes.fromhex(enc_key_hex)
                for rel, path, sz, s, page1 in db_files:
                    if s == salt_hex and verify_enc_key(enc_key, page1):
                        key_map[salt_hex] = enc_key_hex
                        remaining_salts.discard(salt_hex)
                        dbs = salt_to_dbs[salt_hex]
                        print_fn(f"\n  [FOUND] salt={salt_hex} (long hex {hex_len})")
                        print_fn(f"    PID={pid} 地址: 0x{addr:016X}")
                        print_fn(f"    数据库: {', '.join(dbs)}")
                        break

    for off, enc_key_hex, salt_hex in _iter_xor_xhex_pairs(data):
        matches += 1
        if salt_hex not in remaining_salts:
            continue
        enc_key = bytes.fromhex(enc_key_hex)
        for rel, path, sz, s, page1 in db_files:
            if s == salt_hex and verify_enc_key(enc_key, page1):
                key_map[salt_hex] = enc_key_hex
                remaining_salts.discard(salt_hex)
                dbs = salt_to_dbs[salt_hex]
                print_fn(f"\n  [FOUND-XOR] salt={salt_hex}")
                print_fn(f"    PID={pid} 地址: 0x{base_addr + off:016X}")
                print_fn(f"    数据库: {', '.join(dbs)}")
                break

    return matches


def resolve_keys_for_dbs(
    db_files,
    pairs=(),
    candidates=(),
    passphrases=(),
    existing_db_keys=None,
    allow_pair_passphrase_fallback=True,
    max_passphrase_trials=16,
):
    """Validate and merge database keys across existing keys, passphrases, and memory scans.

    Args:
        db_files: Output of collect_db_files(db_dir): [(rel, path, size, salt_hex, page1), ...]
        pairs: Iterable of (enc_key_hex, salt_hex) or {"enc_key": ..., "salt": ...}
        candidates: Iterable of 64-hex raw key strings
        passphrases: Iterable of 64-hex master passphrase strings (PBKDF2-HMAC-SHA512 256k)
        existing_db_keys: Optional dict {rel_path: {"enc_key": ...}} from prior all_keys.json
        allow_pair_passphrase_fallback: Try bounded unique pair keys as passphrases if unmatched remain
        max_passphrase_trials: Maximum pair keys tested as passphrases

    Returns:
        dict: {rel_path: {"enc_key": hex, "salt": hex, "size_mb": float}}
    """
    if not db_files:
        return {}

    by_rel = {}
    by_salt = {}
    for rel, path, sz, salt_hex, page1 in db_files:
        by_rel[rel] = (rel, path, sz, salt_hex, page1)
        by_salt.setdefault(salt_hex, []).append((rel, path, sz, salt_hex, page1))

    resolved = {}
    resolved_salts = {}

    def _assign_salt(salt_hex: str, key_hex: str):
        key_bytes = bytes.fromhex(key_hex)
        any_ok = False
        for rel, _path, sz, _s, page1 in by_salt.get(salt_hex, ()):
            if verify_enc_key(key_bytes, page1):
                resolved[rel] = {
                    "enc_key": key_hex,
                    "salt": salt_hex,
                    "size_mb": round(sz / 1024 / 1024, 2),
                }
                any_ok = True
        if any_ok:
            resolved_salts[salt_hex] = key_hex
        return any_ok

    def _unmatched_salts():
        salts = [s for s in by_salt if s not in resolved_salts]
        salts.sort(
            key=lambda s: (
                0 if any(is_critical_db(item[0]) for item in by_salt[s]) else 1,
                s,
            )
        )
        return salts

    # Step A: Incremental preservation of still-valid keys from existing_db_keys
    existing_valid_keys = []
    if isinstance(existing_db_keys, dict):
        norm_existing = {}
        for k, v in existing_db_keys.items():
            if not isinstance(k, str) or k.startswith("_") or not isinstance(v, dict):
                continue
            ek = _normalize_hex(v.get("enc_key"), 64)
            if ek:
                norm_existing[k.replace("\\", "/")] = ek
        for rel, (_r, _p, sz, salt_hex, page1) in by_rel.items():
            ek = norm_existing.get(rel.replace("\\", "/"))
            if not ek:
                continue
            if verify_enc_key(bytes.fromhex(ek), page1):
                resolved[rel] = {
                    "enc_key": ek,
                    "salt": salt_hex,
                    "size_mb": round(sz / 1024 / 1024, 2),
                }
                resolved_salts.setdefault(salt_hex, ek)
                if ek not in existing_valid_keys:
                    existing_valid_keys.append(ek)
        # Also propagate valid existing keys to other DBs sharing the exact same salt
        for rel, (_r, _p, sz, salt_hex, page1) in by_rel.items():
            if rel in resolved:
                continue
            ek = resolved_salts.get(salt_hex)
            if ek and verify_enc_key(bytes.fromhex(ek), page1):
                resolved[rel] = {
                    "enc_key": ek,
                    "salt": salt_hex,
                    "size_mb": round(sz / 1024 / 1024, 2),
                }

    # Step B: Master passphrases (derive per-DB keys offline via PBKDF2-HMAC-SHA512)
    for raw_ph in passphrases:
        unmatched = _unmatched_salts()
        if not unmatched:
            break
        ph_hex = _normalize_hex(raw_ph, 64)
        if not ph_hex:
            continue
        ph_bytes = bytes.fromhex(ph_hex)
        rep_salt = unmatched[0]
        rep_page1 = by_salt[rep_salt][0][4]
        derived = derive_enc_key(ph_bytes, bytes.fromhex(rep_salt))
        if verify_enc_key(derived, rep_page1):
            _assign_salt(rep_salt, derived.hex())
            for other_salt in unmatched[1:]:
                other_page1 = by_salt[other_salt][0][4]
                d2 = derive_enc_key(ph_bytes, bytes.fromhex(other_salt))
                if verify_enc_key(d2, other_page1):
                    _assign_salt(other_salt, d2.hex())

    # Normalize pairs and candidates
    norm_pairs = []
    for item in pairs:
        if isinstance(item, dict):
            kh = _normalize_hex(item.get("enc_key"), 64)
            sh = _normalize_hex(item.get("salt"), 32)
        elif isinstance(item, (tuple, list)) and len(item) == 2:
            kh = _normalize_hex(item[0], 64)
            sh = _normalize_hex(item[1], 32)
        else:
            continue
        if kh and sh:
            norm_pairs.append((kh, sh))

    # Step C: Salt-paired raw keys
    for kh, sh in norm_pairs:
        if sh in by_salt and sh not in resolved_salts:
            _assign_salt(sh, kh)

    # Step D: Cross-DB candidate raw keys
    unmatched = _unmatched_salts()
    if unmatched:
        unique_raw_keys = []
        seen_raw = set()
        for src_key in (
            [kh for kh, _ in norm_pairs]
            + [c for c in candidates]
            + list(resolved_salts.values())
            + existing_valid_keys
        ):
            nk = _normalize_hex(src_key, 64)
            if nk and nk not in seen_raw:
                seen_raw.add(nk)
                unique_raw_keys.append(nk)

        for salt_hex in unmatched:
            sample_page1 = by_salt[salt_hex][0][4]
            for nk in unique_raw_keys:
                if verify_enc_key(bytes.fromhex(nk), sample_page1):
                    _assign_salt(salt_hex, nk)
                    break

    # Step E: Bounded passphrase fallback from pair keys
    unmatched = _unmatched_salts()
    if unmatched and allow_pair_passphrase_fallback and norm_pairs:
        trial_keys = []
        seen_trials = set()
        for kh, _ in norm_pairs:
            if kh not in seen_trials:
                seen_trials.add(kh)
                trial_keys.append(kh)
                if len(trial_keys) >= max_passphrase_trials:
                    break
        rep_salt = unmatched[0]
        rep_page1 = by_salt[rep_salt][0][4]
        for ph_hex in trial_keys:
            ph_bytes = bytes.fromhex(ph_hex)
            derived = derive_enc_key(ph_bytes, bytes.fromhex(rep_salt))
            if verify_enc_key(derived, rep_page1):
                _assign_salt(rep_salt, derived.hex())
                for other_salt in unmatched[1:]:
                    other_page1 = by_salt[other_salt][0][4]
                    d2 = derive_enc_key(ph_bytes, bytes.fromhex(other_salt))
                    if verify_enc_key(d2, other_page1):
                        _assign_salt(other_salt, d2.hex())
                break

    return resolved


def cross_verify_keys(db_files, salt_to_dbs, key_map, print_fn):
    """用已找到的 key 交叉验证未匹配的 salt。"""
    missing_salts = set(salt_to_dbs.keys()) - set(key_map.keys())
    if not missing_salts or not key_map:
        return
    print_fn(f"\n还有 {len(missing_salts)} 个 salt 未匹配，尝试交叉验证...")
    for salt_hex in list(missing_salts):
        for rel, path, sz, s, page1 in db_files:
            if s == salt_hex:
                for known_salt, known_key_hex in key_map.items():
                    enc_key = bytes.fromhex(known_key_hex)
                    if verify_enc_key(enc_key, page1):
                        key_map[salt_hex] = known_key_hex
                        print_fn(f"  [CROSS] salt={salt_hex} 可用 key from salt={known_salt}")
                        missing_salts.discard(salt_hex)
                break


def save_results(db_files, salt_to_dbs, key_map, output_path, print_fn):
    """保存密钥结果到 JSON 文件。

    Args:
        db_files: collect_db_files 返回的 db_files
        salt_to_dbs: collect_db_files 返回的 salt_to_dbs
        key_map: {salt_hex: enc_key_hex}
        output_path: 输出 JSON 文件路径
        print_fn: 日志输出函数

    Returns:
        dict: salt_hex -> enc_key_hex 映射

    Raises:
        RuntimeError: 未提取到任何密钥
    """
    print_fn(f"\n{'=' * 60}")
    print_fn(f"结果: {len(key_map)}/{len(salt_to_dbs)} salts 找到密钥")

    result = {}
    for rel, path, sz, salt_hex, page1 in db_files:
        if salt_hex in key_map:
            result[rel] = {
                "enc_key": key_map[salt_hex],
                "salt": salt_hex,
                "size_mb": round(sz / 1024 / 1024, 1)
            }
            print_fn(f"  OK: {rel} ({sz / 1024 / 1024:.1f}MB)")
        else:
            print_fn(f"  MISSING: {rel} (salt={salt_hex})")

    if not result:
        print_fn(f"\n[!] 未提取到任何密钥")
        raise RuntimeError("未能从任何微信进程中提取到密钥")

    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
    print_fn(f"\n密钥保存到: {output_path}")

    missing = [rel for rel, path, sz, salt_hex, page1 in db_files if salt_hex not in key_map]
    if missing:
        print_fn(f"\n未找到密钥的数据库:")
        for rel in missing:
            print_fn(f"  {rel}")

    return key_map
