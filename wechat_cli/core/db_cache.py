"""解密数据库缓存 — mtime 检测变化，跨会话复用"""

import hashlib
import json
import os
import tempfile

from .crypto import full_decrypt, decrypt_wal
from .key_utils import get_key_info


class DBCache:
    CACHE_DIR = os.path.join(tempfile.gettempdir(), "wechat_cli_cache")
    MTIME_FILE = os.path.join(tempfile.gettempdir(), "wechat_cli_cache", "_mtimes.json")

    def __init__(self, all_keys, db_dir):
        self._all_keys = all_keys
        self._db_dir = db_dir
        self._cache = {}  # rel_key -> (db_mtime, wal_mtime, key_fp, tmp_path)
        os.makedirs(self.CACHE_DIR, exist_ok=True)
        self._load_persistent_cache()

    @staticmethod
    def _key_fingerprint(enc_key_hex: str) -> str:
        return hashlib.sha256(bytes.fromhex(enc_key_hex)).hexdigest()[:12]

    @classmethod
    def clear_cache(cls):
        """Remove all cached decrypted DB files and mtime index."""
        if not os.path.isdir(cls.CACHE_DIR):
            return
        try:
            for name in os.listdir(cls.CACHE_DIR):
                if name.endswith(".db") or name == "_mtimes.json":
                    try:
                        os.remove(os.path.join(cls.CACHE_DIR, name))
                    except OSError:
                        pass
        except OSError:
            pass

    def _cache_path(self, rel_key):
        h = hashlib.md5(rel_key.encode()).hexdigest()[:12]
        return os.path.join(self.CACHE_DIR, f"{h}.db")

    def _load_persistent_cache(self):
        if not os.path.exists(self.MTIME_FILE):
            return
        try:
            with open(self.MTIME_FILE, encoding="utf-8") as f:
                saved = json.load(f)
        except (json.JSONDecodeError, OSError):
            return
        for rel_key, info in saved.items():
            tmp_path = info.get("path")
            key_fp = info.get("key_fp", "")
            if not tmp_path or not key_fp or not os.path.exists(tmp_path):
                continue
            rel_path = rel_key.replace('\\', os.sep)
            db_path = os.path.join(self._db_dir, rel_path)
            wal_path = db_path + "-wal"
            try:
                db_mtime = os.path.getmtime(db_path)
                wal_mtime = os.path.getmtime(wal_path) if os.path.exists(wal_path) else 0
            except OSError:
                continue
            if db_mtime == info.get("db_mt") and wal_mtime == info.get("wal_mt"):
                self._cache[rel_key] = (db_mtime, wal_mtime, key_fp, tmp_path)

    def _save_persistent_cache(self):
        data = {}
        for rel_key, (db_mt, wal_mt, key_fp, path) in self._cache.items():
            data[rel_key] = {
                "db_mt": db_mt,
                "wal_mt": wal_mt,
                "key_fp": key_fp,
                "path": path,
            }
        try:
            with open(self.MTIME_FILE, 'w', encoding="utf-8") as f:
                json.dump(data, f)
        except OSError:
            pass

    def get(self, rel_key):
        key_info = get_key_info(self._all_keys, rel_key)
        if not key_info:
            return None
        rel_path = rel_key.replace('\\', '/').replace('/', os.sep)
        db_path = os.path.join(self._db_dir, rel_path)
        wal_path = db_path + "-wal"
        if not os.path.exists(db_path):
            return None

        try:
            db_mtime = os.path.getmtime(db_path)
            wal_mtime = os.path.getmtime(wal_path) if os.path.exists(wal_path) else 0
        except OSError:
            return None

        key_fp = self._key_fingerprint(key_info["enc_key"])

        if rel_key in self._cache:
            c_db_mt, c_wal_mt, c_key_fp, c_path = self._cache[rel_key]
            if (
                c_db_mt == db_mtime
                and c_wal_mt == wal_mtime
                and c_key_fp == key_fp
                and os.path.exists(c_path)
            ):
                return c_path

        tmp_path = self._cache_path(rel_key)
        enc_key = bytes.fromhex(key_info["enc_key"])
        full_decrypt(db_path, tmp_path, enc_key)
        if os.path.exists(wal_path):
            decrypt_wal(wal_path, tmp_path, enc_key)
        self._cache[rel_key] = (db_mtime, wal_mtime, key_fp, tmp_path)
        self._save_persistent_cache()
        return tmp_path

    def cleanup(self):
        self._save_persistent_cache()
