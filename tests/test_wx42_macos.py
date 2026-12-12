import hashlib
import hmac as hmac_mod
import json
import os
import plistlib
import re
import sqlite3
import struct
import subprocess
import tempfile
import unittest
from unittest import mock

from Crypto.Cipher import AES

from wechat_cli.core.config import _resolve_user_home
from wechat_cli.core.crypto import (
    KEY_SZ,
    PAGE_SZ,
    RESERVE_SZ,
    SALT_SZ,
    SIG_V1,
    SIG_V2,
    V1_KEY,
    decrypt_image,
    decrypt_wal,
    full_decrypt,
)
from wechat_cli.core.db_cache import DBCache
from wechat_cli.keys.common import (
    WCDB_CIPHER_XOR_MASK,
    collect_db_files,
    derive_enc_key,
    is_critical_db,
    resolve_keys_for_dbs,
    scan_memory_for_keys,
    verify_enc_key,
)
from wechat_cli.keys.scanner_macos import _atomic_write_json_0600, _find_binary, _resign_wechat


def _pkcs7_pad(data: bytes) -> bytes:
    pad_len = 16 - (len(data) % 16)
    return data + bytes([pad_len]) * pad_len


def _encrypt_sqlcipher4_db(plain_db_path: str, enc_db_path: str, enc_key: bytes, salt: bytes):
    """Encrypt a plaintext 4096-page SQLite DB using WeChat 4.x SQLCipher 4 parameters."""
    with open(plain_db_path, "rb") as f:
        plain = f.read()
    assert len(plain) >= PAGE_SZ and len(plain) % PAGE_SZ == 0

    mac_salt = bytes(b ^ 0x3A for b in salt)
    mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=KEY_SZ)

    os.makedirs(os.path.dirname(enc_db_path), exist_ok=True)
    total_pages = len(plain) // PAGE_SZ
    with open(enc_db_path, "wb") as out:
        for idx in range(total_pages):
            pgno = idx + 1
            page = plain[idx * PAGE_SZ: (idx + 1) * PAGE_SZ]
            iv = hashlib.sha256(f"iv-{pgno}-{salt.hex()}".encode()).digest()[:16]
            if pgno == 1:
                body = page[SALT_SZ: PAGE_SZ - RESERVE_SZ]
                enc = AES.new(enc_key, AES.MODE_CBC, iv).encrypt(body)
                prefix = salt + enc + iv
                hm = hmac_mod.new(mac_key, enc + iv, hashlib.sha512)
                hm.update(struct.pack("<I", pgno))
                out.write(prefix + hm.digest())
            else:
                body = page[: PAGE_SZ - RESERVE_SZ]
                enc = AES.new(enc_key, AES.MODE_CBC, iv).encrypt(body)
                hm = hmac_mod.new(mac_key, enc + iv, hashlib.sha512)
                hm.update(struct.pack("<I", pgno))
                out.write(enc + iv + hm.digest())


def _reserve_page_tail(pg: bytearray, hdr_off: int):
    n_cells = struct.unpack(">H", pg[hdr_off + 3: hdr_off + 5])[0]
    cell_start = struct.unpack(">H", pg[hdr_off + 5: hdr_off + 7])[0]
    if cell_start == 0:
        cell_start = PAGE_SZ
    new_start = cell_start - RESERVE_SZ
    pg[new_start: PAGE_SZ - RESERVE_SZ] = pg[cell_start:PAGE_SZ]
    pg[PAGE_SZ - RESERVE_SZ: PAGE_SZ] = b"\x00" * RESERVE_SZ
    struct.pack_into(">H", pg, hdr_off + 5, new_start)
    for i in range(n_cells):
        ptr_off = hdr_off + 8 + 2 * i
        ptr = struct.unpack(">H", pg[ptr_off: ptr_off + 2])[0]
        struct.pack_into(">H", pg, ptr_off, ptr - RESERVE_SZ)


def _create_plain_sqlite(path: str, table: str, value: str):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA page_size = 4096")
    conn.execute("PRAGMA journal_mode = DELETE")
    conn.execute(f"CREATE TABLE {table} (id INTEGER PRIMARY KEY, val TEXT)")
    conn.execute(f"INSERT INTO {table} (val) VALUES (?)", (value,))
    conn.commit()
    conn.close()

    with open(path, "rb") as f:
        raw = bytearray(f.read())
    total_pages = len(raw) // PAGE_SZ
    for pg_idx in range(total_pages):
        pg = raw[pg_idx * PAGE_SZ: (pg_idx + 1) * PAGE_SZ]
        if pg_idx == 0:
            pg[20] = RESERVE_SZ
        _reserve_page_tail(pg, 100 if pg_idx == 0 else 0)
        raw[pg_idx * PAGE_SZ: (pg_idx + 1) * PAGE_SZ] = pg
    with open(path, "wb") as f:
        f.write(raw)


def _xor_obfuscate_literal(literal: bytes) -> bytes:
    mask_len = len(WCDB_CIPHER_XOR_MASK)
    return bytes(b ^ WCDB_CIPHER_XOR_MASK[i % mask_len] for i, b in enumerate(literal))


class TestWx42MacOSUpgrade(unittest.TestCase):
    def test_c_scanner_xor_and_salt_adjacent_end_to_end(self):
        binary = _find_binary()
        with tempfile.TemporaryDirectory() as tmp:
            db_storage = os.path.join(tmp, "db_storage")
            plain1 = os.path.join(tmp, "plain1.db")
            plain2 = os.path.join(tmp, "plain2.db")
            _create_plain_sqlite(plain1, "SessionTable", "ok-session")
            _create_plain_sqlite(plain2, "Msg_abc", "ok-msg2")

            key1 = bytes((i * 13 + 7) & 0xFF for i in range(32))
            salt1 = bytes((i * 17 + 3) & 0xFF for i in range(16))
            key2 = bytes((i * 29 + 11) & 0xFF for i in range(32))
            salt2 = bytes((i * 31 + 5) & 0xFF for i in range(16))

            enc1 = os.path.join(db_storage, "session", "session.db")
            enc2 = os.path.join(db_storage, "message", "message_2.db")
            _encrypt_sqlcipher4_db(plain1, enc1, key1, salt1)
            _encrypt_sqlcipher4_db(plain2, enc2, key2, salt2)

            # Build synthetic process dump:
            # - DB1 uses 4.1+/4.2.x WCDB XOR-obfuscated x'<key1><salt1>'
            # - DB2 uses salt-adjacent raw 32-byte key2 placed 32 bytes before salt2
            lit1 = f"x'{key1.hex()}{salt1.hex()}'".encode("ascii")
            mem_blob = (
                b"\x00" * 64
                + _xor_obfuscate_literal(lit1)
                + b"\xaa" * 128
                + key2
                + salt2
                + b"\xff" * 64
            )
            mem_file = os.path.join(tmp, "mem_dump.bin")
            cand_file = os.path.join(tmp, "candidates.json")
            with open(mem_file, "wb") as f:
                f.write(mem_blob)

            proc = subprocess.run(
                [
                    binary,
                    "--db-dir",
                    db_storage,
                    "--scan-file",
                    mem_file,
                    "--candidates-out",
                    cand_file,
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
            self.assertEqual(os.stat(cand_file).st_mode & 0o777, 0o600)

            with open(cand_file, encoding="utf-8") as f:
                cand_data = json.load(f)

            db_files, _ = collect_db_files(db_storage)
            resolved = resolve_keys_for_dbs(
                db_files,
                pairs=cand_data.get("pairs", []),
                candidates=cand_data.get("candidates", []),
            )

            self.assertIn("session/session.db", resolved)
            self.assertIn("message/message_2.db", resolved)
            self.assertEqual(resolved["session/session.db"]["enc_key"], key1.hex())
            self.assertEqual(resolved["message/message_2.db"]["enc_key"], key2.hex())

            dec1 = os.path.join(tmp, "dec1.db")
            dec2 = os.path.join(tmp, "dec2.db")
            full_decrypt(enc1, dec1, bytes.fromhex(resolved["session/session.db"]["enc_key"]))
            full_decrypt(enc2, dec2, bytes.fromhex(resolved["message/message_2.db"]["enc_key"]))

            con1 = sqlite3.connect(dec1)
            self.assertEqual(con1.execute("SELECT val FROM SessionTable").fetchone()[0], "ok-session")
            con1.close()

            con2 = sqlite3.connect(dec2)
            self.assertEqual(con2.execute("SELECT val FROM Msg_abc").fetchone()[0], "ok-msg2")
            con2.close()

    def test_passphrase_derivation_and_incremental_merge(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_storage = os.path.join(tmp, "db_storage")
            plain1 = os.path.join(tmp, "p1.db")
            plain2 = os.path.join(tmp, "p2.db")
            _create_plain_sqlite(plain1, "SessionTable", "s1")
            _create_plain_sqlite(plain2, "Msg_xyz", "m2")

            passphrase = bytes((i * 19 + 1) & 0xFF for i in range(32))
            salt1 = bytes((i * 7 + 9) & 0xFF for i in range(16))
            salt2 = bytes((i * 11 + 15) & 0xFF for i in range(16))
            k1 = derive_enc_key(passphrase, salt1)
            k2 = derive_enc_key(passphrase, salt2)

            _encrypt_sqlcipher4_db(plain1, os.path.join(db_storage, "session", "session.db"), k1, salt1)
            _encrypt_sqlcipher4_db(plain2, os.path.join(db_storage, "message", "message_2.db"), k2, salt2)

            db_files, salt_to_dbs = collect_db_files(db_storage)

            # Existing valid key should be preserved; stale/invalid entry should be dropped
            existing = {
                "session/session.db": {"enc_key": k1.hex()},
                "message/message_2.db": {"enc_key": "00" * 32},
                "stale/removed.db": {"enc_key": "11" * 32},
            }
            resolved_inc = resolve_keys_for_dbs(db_files, existing_db_keys=existing)
            self.assertEqual(list(resolved_inc.keys()), ["session/session.db"])

            # Passphrase derives remaining shard key while keeping existing valid key
            resolved_full = resolve_keys_for_dbs(
                db_files,
                passphrases=[passphrase.hex()],
                existing_db_keys=existing,
            )
            self.assertEqual(resolved_full["session/session.db"]["enc_key"], k1.hex())
            self.assertEqual(resolved_full["message/message_2.db"]["enc_key"], k2.hex())
            self.assertTrue(is_critical_db("message/message_2.db"))
            self.assertFalse(is_critical_db("migrate/legacy.db"))

            # Verify Python scan_memory_for_keys also handles XOR-obfuscated literals
            lit1 = f"x'{k1.hex()}{salt1.hex()}'".encode("ascii")
            key_map = {}
            rem = {salt1.hex()}
            hits = scan_memory_for_keys(
                _xor_obfuscate_literal(lit1),
                re.compile(rb"x'([0-9a-fA-F]{64,192})'"),
                db_files,
                salt_to_dbs,
                key_map,
                rem,
                0x1000,
                999,
                lambda _msg: None,
            )
            self.assertGreaterEqual(hits, 1)
            self.assertEqual(key_map.get(salt1.hex()), k1.hex())

    def test_db_cache_key_fingerprint_invalidation_and_wal_commit_bounds(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_storage = os.path.join(tmp, "db_storage")
            plain = os.path.join(tmp, "plain.db")
            _create_plain_sqlite(plain, "SessionTable", "cached-v1")

            good_key = bytes((i * 23 + 5) & 0xFF for i in range(32))
            bad_key = bytes((i * 3 + 1) & 0xFF for i in range(32))
            salt = bytes((i * 5 + 2) & 0xFF for i in range(16))

            enc_db = os.path.join(db_storage, "session", "session.db")
            _encrypt_sqlcipher4_db(plain, enc_db, good_key, salt)

            orig_cache_dir = DBCache.CACHE_DIR
            orig_mtime_file = DBCache.MTIME_FILE
            try:
                DBCache.CACHE_DIR = os.path.join(tmp, "cache")
                DBCache.MTIME_FILE = os.path.join(tmp, "cache", "_mtimes.json")

                # 1. Populate cache using wrong key (leaves corrupt cached DB)
                bad_cache = DBCache({"session/session.db": {"enc_key": bad_key.hex()}}, db_storage)
                cached_bad_path = bad_cache.get("session/session.db")
                self.assertTrue(os.path.exists(cached_bad_path))
                with self.assertRaises(sqlite3.DatabaseError):
                    c = sqlite3.connect(cached_bad_path)
                    c.execute("SELECT count(*) FROM sqlite_master").fetchall()
                    c.close()

                # 2. Switch to good key WITHOUT changing db_mtime -> key_fp mismatch must re-decrypt
                good_cache = DBCache({"session/session.db": {"enc_key": good_key.hex()}}, db_storage)
                cached_good_path = good_cache.get("session/session.db")
                c = sqlite3.connect(cached_good_path)
                val = c.execute("SELECT val FROM SessionTable").fetchone()[0]
                c.close()
                self.assertEqual(val, "cached-v1")

                DBCache.clear_cache()
                self.assertFalse(os.path.exists(DBCache.MTIME_FILE))
            finally:
                DBCache.CACHE_DIR = orig_cache_dir
                DBCache.MTIME_FILE = orig_mtime_file

            # 3. Verify decrypt_wal ignores uncommitted trailing frames
            dec_out = os.path.join(tmp, "wal_test.db")
            full_decrypt(enc_db, dec_out, good_key)
            wal_path = enc_db + "-wal"
            wal_hdr = struct.pack(">IIIIIIII", 0x377F0682, 3007000, PAGE_SZ, 1, 0x11223344, 0x55667788, 0, 0)
            uncommitted_frame_hdr = struct.pack(">IIIIII", 1, 0, 0x11223344, 0x55667788, 0, 0)
            garbage_page = b"\xff" * PAGE_SZ
            with open(wal_path, "wb") as wf:
                wf.write(wal_hdr + uncommitted_frame_hdr + garbage_page)

            patched = decrypt_wal(wal_path, dec_out, good_key)
            self.assertEqual(patched, 0)
            c = sqlite3.connect(dec_out)
            self.assertEqual(c.execute("SELECT val FROM SessionTable").fetchone()[0], "cached-v1")
            c.close()

    def test_v1_v2_image_pkcs7_full_block_and_xor_tail(self):
        with tempfile.TemporaryDirectory() as tmp:
            v2_key_ascii = b"0123456789abcdef"  # 16 bytes
            v2_xor = 0x5A

            for aes_size in (50, 64):  # test non-multiple AND exact multiple of 16 (full 16B padding block)
                raw_jpeg = (
                    b"\xff\xd8\xff\xe0"
                    + b"JFIF_HEADER_" * 10
                    + b"MIDDLE_RAW_PAYLOAD_" * 5
                    + b"\xff\xd9"
                )
                aes_plain = raw_jpeg[:aes_size]
                mid_plain = raw_jpeg[aes_size: -10]
                tail_plain = raw_jpeg[-10:]

                aes_cipher = AES.new(v2_key_ascii, AES.MODE_ECB).encrypt(_pkcs7_pad(aes_plain))
                tail_cipher = bytes(b ^ v2_xor for b in tail_plain)
                header = SIG_V2 + struct.pack("<II", len(aes_plain), len(tail_plain)) + b"\x00"
                dat_path = os.path.join(tmp, f"img_{aes_size}.dat")
                with open(dat_path, "wb") as f:
                    f.write(header + aes_cipher + mid_plain + tail_cipher)

                # Test with explicit dict key (enc_key hex + xor_key)
                out1 = os.path.join(tmp, f"out_dict_{aes_size}.jpg")
                ok1 = decrypt_image(dat_path, out1, image_aes_key={"enc_key": v2_key_ascii.hex(), "xor_key": v2_xor})
                self.assertTrue(ok1)
                with open(out1, "rb") as f:
                    self.assertEqual(f.read(), raw_jpeg)

                # Test with hex key only (xor_key inferred from JPEG EOI)
                out2 = os.path.join(tmp, f"out_infer_{aes_size}.jpg")
                ok2 = decrypt_image(dat_path, out2, image_aes_key=v2_key_ascii.hex())
                self.assertTrue(ok2)
                with open(out2, "rb") as f:
                    self.assertEqual(f.read(), raw_jpeg)

            # Test V1 fixed key + PNG IEND XOR inference
            raw_png = b"\x89PNG\r\n\x1a\n" + b"PNGCHUNKDATA" * 4 + b"IEND\xaeB\x60\x82"
            aes_plain = raw_png[:32]  # exact 16 multiple -> 48 bytes padded
            mid_plain = raw_png[32:-12]
            tail_plain = raw_png[-12:]
            v1_cipher = AES.new(V1_KEY, AES.MODE_ECB).encrypt(_pkcs7_pad(aes_plain))
            v1_tail = bytes(b ^ 0x88 for b in tail_plain)
            v1_dat = os.path.join(tmp, "v1.dat")
            with open(v1_dat, "wb") as f:
                f.write(SIG_V1 + struct.pack("<II", len(aes_plain), len(tail_plain)) + b"\x00" + v1_cipher + mid_plain + v1_tail)

            out_png = os.path.join(tmp, "out_v1.png")
            self.assertTrue(decrypt_image(v1_dat, out_png))
            with open(out_png, "rb") as f:
                self.assertEqual(f.read(), raw_png)

            # Test wrong key on V2 fails cleanly instead of falling back to 1-byte XOR
            out_bad = os.path.join(tmp, "bad.jpg")
            self.assertFalse(decrypt_image(os.path.join(tmp, "img_64.dat"), out_bad, image_aes_key="ff" * 16))
            self.assertFalse(os.path.exists(out_bad))

    def test_resign_preserves_nested_helper_inherit_and_enables_task_for_pid(self):
        import ctypes

        with tempfile.TemporaryDirectory() as tmp:
            outer_app = os.path.join(tmp, "Outer.app")
            outer_contents = os.path.join(outer_app, "Contents")
            outer_macos = os.path.join(outer_contents, "MacOS")
            helper_app = os.path.join(outer_macos, "Helper.app")
            helper_contents = os.path.join(helper_app, "Contents")
            helper_macos = os.path.join(helper_contents, "MacOS")
            os.makedirs(helper_macos, exist_ok=True)

            outer_c = os.path.join(tmp, "outer.c")
            helper_c = os.path.join(tmp, "helper.c")
            with open(outer_c, "w", encoding="utf-8") as f:
                f.write("#include <stdio.h>\n#include <unistd.h>\nint main(){ printf(\"READY\\n\"); fflush(stdout); sleep(5); return 0; }\n")
            with open(helper_c, "w", encoding="utf-8") as f:
                f.write("int main(){ return 0; }\n")

            outer_exe = os.path.join(outer_macos, "Outer")
            helper_exe = os.path.join(helper_macos, "Helper")
            subprocess.check_call(["/usr/bin/clang", "-o", outer_exe, outer_c])
            subprocess.check_call(["/usr/bin/clang", "-o", helper_exe, helper_c])

            for plist_path, bid, exe in (
                (os.path.join(outer_contents, "Info.plist"), "com.test.outer", "Outer"),
                (os.path.join(helper_contents, "Info.plist"), "com.test.outer.helper", "Helper"),
            ):
                with open(plist_path, "wb") as f:
                    f.write(plistlib.dumps({
                        "CFBundleIdentifier": bid,
                        "CFBundleExecutable": exe,
                    }))

            helper_ent = os.path.join(tmp, "helper.plist")
            outer_ent = os.path.join(tmp, "outer.plist")
            with open(helper_ent, "wb") as f:
                f.write(plistlib.dumps({
                    "com.apple.security.app-sandbox": True,
                    "com.apple.security.inherit": True,
                }))
            with open(outer_ent, "wb") as f:
                f.write(plistlib.dumps({
                    "com.apple.security.app-sandbox": True,
                }))

            subprocess.check_call(["codesign", "--force", "--sign", "-", "--entitlements", helper_ent, helper_app], stderr=subprocess.DEVNULL)
            subprocess.check_call(["codesign", "--force", "--sign", "-", "--entitlements", outer_ent, outer_app], stderr=subprocess.DEVNULL)

            ok, err = _resign_wechat(app_path=outer_app)
            self.assertTrue(ok, msg=err)
            self.assertIsNone(err)

            outer_after = plistlib.loads(subprocess.check_output(
                ["codesign", "-d", "--entitlements", "-", "--xml", outer_app],
                stderr=subprocess.DEVNULL,
            ))
            helper_after = plistlib.loads(subprocess.check_output(
                ["codesign", "-d", "--entitlements", "-", "--xml", helper_app],
                stderr=subprocess.DEVNULL,
            ))
            self.assertTrue(outer_after.get("com.apple.security.app-sandbox"))
            self.assertTrue(outer_after.get("com.apple.security.get-task-allow"))
            self.assertTrue(helper_after.get("com.apple.security.inherit"))

            proc = subprocess.Popen([outer_exe], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                ready = proc.stdout.readline().strip()
                self.assertEqual(ready, "READY")
                libc = ctypes.CDLL(None)
                task = ctypes.c_uint(0)
                kr = libc.task_for_pid(libc.mach_task_self(), proc.pid, ctypes.byref(task))
                self.assertEqual(kr, 0)
                self.assertNotEqual(task.value, 0)
            finally:
                proc.terminate()
                proc.wait()

    def test_sudo_user_home_resolution_and_atomic_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_pw = mock.Mock(pw_dir=tmp, pw_uid=501, pw_gid=20)
            with mock.patch("os.geteuid", return_value=0), \
                 mock.patch.dict(os.environ, {"SUDO_USER": "testuser", "SUDO_UID": "501", "SUDO_GID": "20"}, clear=False), \
                 mock.patch("pwd.getpwnam", return_value=fake_pw):
                self.assertEqual(_resolve_user_home(), tmp)

                state_dir = os.path.join(tmp, ".wechat-cli")
                keys_path = os.path.join(state_dir, "all_keys.json")
                with mock.patch("os.chown") as mock_chown:
                    _atomic_write_json_0600(keys_path, {"_meta": {"ok": True}})

                self.assertEqual(os.stat(keys_path).st_mode & 0o777, 0o600)
                mock_chown.assert_any_call(state_dir, 501, 20)
                mock_chown.assert_any_call(keys_path, 501, 20)


if __name__ == "__main__":
    unittest.main()
