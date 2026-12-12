"""macOS 密钥提取 — C 内存扫描 (支持 4.1+/4.2.x XOR 与 salt 邻接) + LLDB 运行时捕获"""

import json
import os
import platform
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

from ..core.config import chown_to_real_user
from ..core.crypto import derive_macos_v2_image_key
from ..core.db_cache import DBCache
from .common import collect_db_files, is_critical_db, resolve_keys_for_dbs


def _find_binary():
    """查找对应架构的 C 二进制。"""
    machine = platform.machine()
    if machine == "arm64":
        name = "find_all_keys_macos.arm64"
    elif machine == "x86_64":
        name = "find_all_keys_macos.x86_64"
    else:
        raise RuntimeError(f"不支持的 macOS 架构: {machine}")

    if getattr(sys, "frozen", False):
        base = sys._MEIPASS
    else:
        base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    for candidate in (
        os.path.join(base, "wechat_cli", "bin", name),
        os.path.join(base, "bin", name),
    ):
        if os.path.isfile(candidate):
            return candidate

    raise RuntimeError(
        f"找不到密钥提取二进制: {name}\n"
        "请确认安装包完整或重新编译 find_all_keys_macos"
    )


def _get_original_entitlements(app_path):
    """提取 app 当前的签名 entitlements，返回 dict 或 None。"""
    for args in (
        ["codesign", "-d", "--entitlements", "-", "--xml", app_path],
        ["codesign", "-d", "--entitlements", ":-", app_path],
    ):
        try:
            result = subprocess.run(args, capture_output=True, timeout=15)
            if result.returncode == 0 and result.stdout:
                return plistlib.loads(result.stdout)
        except Exception:
            continue
    return None


def _build_entitlements_xml(app_path):
    """构建 entitlements：保留原有权限 + 添加 get-task-allow。"""
    entitlements = _get_original_entitlements(app_path)
    if entitlements is None:
        entitlements = {}

    entitlements["com.apple.security.get-task-allow"] = True
    return plistlib.dumps(entitlements, fmt=plistlib.FMT_XML)


def _resign_wechat(app_path=None):
    """Re-sign WeChat top-level bundle: 保留原有沙盒与子进程 inherit 权限，添加 get-task-allow（不用 --deep）。"""
    if app_path is not None:
        wechat_app = app_path if os.path.isdir(app_path) else None
    else:
        wechat_paths = [
            "/Applications/WeChat.app",
            os.path.expanduser("~/Applications/WeChat.app"),
        ]
        wechat_app = next((p for p in wechat_paths if os.path.isdir(p)), None)

    if wechat_app is None:
        return False, "未找到 WeChat.app（已搜索 /Applications 和 ~/Applications）"

    print("\n[*] 正在对微信顶层主包执行保留沙盒与子进程权限的 ad-hoc 重签名...")
    print(f"    目标: {wechat_app}")

    try:
        ent_data = _build_entitlements_xml(wechat_app)
    except Exception as e:
        return False, f"提取微信原始权限失败: {e}"

    ent_fd, ent_path = tempfile.mkstemp(suffix=".plist")
    try:
        with os.fdopen(ent_fd, "wb") as f:
            f.write(ent_data)

        result = subprocess.run(
            [
                "codesign",
                "--force",
                "--sign",
                "-",
                "--entitlements",
                ent_path,
                wechat_app,
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )
    finally:
        if os.path.exists(ent_path):
            os.unlink(ent_path)

    if result.returncode != 0:
        return False, f"codesign 失败: {result.stderr.strip()}"

    print("[+] 签名完成（已保留微信沙盒与子进程 inherit 权限，仅添加 get-task-allow）。")
    print("[!] 注意：微信自动更新后签名会被还原，届时按需重新签名即可。")
    return True, None


def _get_wechat_pid():
    """获取微信主进程 PID。"""
    try:
        result = subprocess.run(["pgrep", "-x", "WeChat"], capture_output=True, text=True)
        if result.returncode == 0 and result.stdout:
            return int(result.stdout.splitlines()[0].strip())
    except Exception:
        pass
    return None


def _detect_signature(pid):
    """检测运行中 WeChat 进程签名类型: 'adhoc' | 'hardened' | 'unknown'."""
    exe_path = None
    try:
        res = subprocess.run(["ps", "-p", str(pid), "-o", "comm="], capture_output=True, text=True, timeout=5)
        if res.returncode == 0 and res.stdout.strip():
            exe_path = res.stdout.strip()
    except Exception:
        pass
    if not exe_path or not os.path.exists(exe_path):
        exe_path = "/Applications/WeChat.app"
    try:
        res = subprocess.run(["codesign", "-dvv", exe_path], capture_output=True, text=True, timeout=10)
        details = (res.stderr or "") + (res.stdout or "")
        if "Signature=adhoc" in details or "(adhoc)" in details:
            return "adhoc"
        if "(runtime)" in details or "flags=0x10000" in details:
            return "hardened"
    except Exception:
        pass
    return "unknown"


def _find_lldb():
    for cand in (
        shutil.which("lldb"),
        "/usr/bin/lldb",
        "/Library/Developer/CommandLineTools/usr/bin/lldb",
        "/Applications/Xcode.app/Contents/Developer/usr/bin/lldb",
        "/opt/homebrew/opt/llvm/bin/lldb",
    ):
        if cand and os.path.isfile(cand):
            return cand
    return None


def _build_lldb_hook_script(keys_path: str, done_path: str, seconds: int) -> str:
    return f'''# auto-generated by wechat-cli
import lldb
import threading
import time

OUT = {keys_path!r}
DONE = {done_path!r}
SECONDS = {int(seconds)}
captured_raw = set()
captured_pass = set()
_debugger = None


def _append_line(line):
    try:
        with open(OUT, "a", encoding="utf-8") as f:
            f.write(line + "\\n")
    except Exception:
        pass


def _read_32(process, ptr):
    if not ptr:
        return None
    err = lldb.SBError()
    data = process.ReadMemory(ptr, 32, err)
    if not err.Success() or not data or len(data) != 32:
        return None
    return bytes(data).hex()


def _record_raw(process, key_ptr, key_len):
    if key_len != 32:
        return
    hx = _read_32(process, key_ptr)
    if not hx or hx in captured_raw:
        return
    captured_raw.add(hx)
    print(f"[wechat-cli hook] captured raw key (#{{len(captured_raw)}})", flush=True)
    _append_line(hx)


def _record_passphrase(process, pass_ptr):
    hx = _read_32(process, pass_ptr)
    if not hx or hx in captured_pass:
        return
    captured_pass.add(hx)
    print(f"[wechat-cli hook] captured pbkdf2 passphrase (#{{len(captured_pass)}})", flush=True)
    _append_line("PASSPHRASE:" + hx)


def on_cc(frame, bp_loc, _dict):
    try:
        process = frame.GetThread().GetProcess()
        arch = process.GetTarget().GetTriple()
        if "arm64" in arch or "aarch64" in arch:
            x3 = frame.FindRegister("x3").GetValueAsUnsigned()
            x4 = frame.FindRegister("x4").GetValueAsUnsigned()
            x5 = frame.FindRegister("x5").GetValueAsUnsigned()
            x6 = frame.FindRegister("x6").GetValueAsUnsigned()
            _record_raw(process, x3, x4)
            _record_raw(process, x5, x6)
        else:
            rcx = frame.FindRegister("rcx").GetValueAsUnsigned()
            r8 = frame.FindRegister("r8").GetValueAsUnsigned()
            r9 = frame.FindRegister("r9").GetValueAsUnsigned()
            _record_raw(process, rcx, r8)
            _record_raw(process, r9, 32)
    except Exception as e:
        print("[wechat-cli hook] err " + str(e), flush=True)
    return False


def on_pbkdf(frame, bp_loc, _dict):
    try:
        process = frame.GetThread().GetProcess()
        arch = process.GetTarget().GetTriple()
        if "arm64" in arch or "aarch64" in arch:
            alg = frame.FindRegister("x0").GetValueAsUnsigned()
            pass_ptr = frame.FindRegister("x1").GetValueAsUnsigned()
            pass_len = frame.FindRegister("x2").GetValueAsUnsigned()
            salt_len = frame.FindRegister("x4").GetValueAsUnsigned()
            prf = frame.FindRegister("x5").GetValueAsUnsigned()
            rounds = frame.FindRegister("x6").GetValueAsUnsigned()
            if alg == 2 and pass_len == 32 and salt_len == 16 and prf == 5 and rounds == 256000:
                _record_passphrase(process, pass_ptr)
        else:
            alg = frame.FindRegister("rdi").GetValueAsUnsigned()
            pass_ptr = frame.FindRegister("rsi").GetValueAsUnsigned()
            pass_len = frame.FindRegister("rdx").GetValueAsUnsigned()
            salt_len = frame.FindRegister("r8").GetValueAsUnsigned()
            prf = frame.FindRegister("r9").GetValueAsUnsigned()
            if alg == 2 and pass_len == 32 and salt_len == 16 and prf == 5:
                _record_passphrase(process, pass_ptr)
    except Exception as e:
        print("[wechat-cli hook] pbkdf err " + str(e), flush=True)
    return False


def _finish():
    time.sleep(SECONDS)
    try:
        if _debugger is not None:
            _debugger.HandleCommand("process detach")
            _debugger.HandleCommand("quit")
    except Exception as e:
        print("[wechat-cli hook] detach err " + str(e), flush=True)
    try:
        with open(DONE, "w", encoding="utf-8") as f:
            f.write("ok\\n")
    except Exception:
        pass


def __lldb_init_module(debugger, _internal_dict):
    global _debugger
    _debugger = debugger
    target = debugger.GetSelectedTarget()
    for name in ("CCCryptorCreate", "CCCrypt", "CCCryptorCreateWithMode", "CCCryptorCreateFromData"):
        bp = target.BreakpointCreateByName(name)
        if bp.GetNumLocations() > 0:
            bp.SetScriptCallbackFunction(__name__ + ".on_cc")
            bp.SetAutoContinue(True)
    bp_kdf = target.BreakpointCreateByName("CCKeyDerivationPBKDF")
    if bp_kdf.GetNumLocations() > 0:
        bp_kdf.SetScriptCallbackFunction(__name__ + ".on_pbkdf")
        bp_kdf.SetAutoContinue(True)
    print(f"[wechat-cli hook] ready for {{SECONDS}}s", flush=True)
    t = threading.Thread(target=_finish, daemon=True)
    t.start()
'''


def _hook_keys_via_lldb(pid: int, hook_seconds: int):
    """通过 LLDB 附加运行中的 WeChat，捕获 CommonCrypto 32B 密钥与 PBKDF2 主口令。"""
    lldb = _find_lldb()
    if not lldb:
        return [], [], "未找到 lldb，请安装 Xcode Command Line Tools: xcode-select --install"

    tmp_dir = tempfile.mkdtemp(prefix="wechat-cli-lldb-")
    try:
        os.chmod(tmp_dir, 0o700)
        script_path = os.path.join(tmp_dir, "wx_hook.py")
        keys_path = os.path.join(tmp_dir, "keys.txt")
        done_path = os.path.join(tmp_dir, "done")

        fd = os.open(keys_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.close(fd)

        with open(script_path, "w", encoding="utf-8") as f:
            f.write(_build_lldb_hook_script(keys_path, done_path, hook_seconds))

        cmd = [
            lldb,
            "-p",
            str(pid),
            "--batch",
            "-o",
            f"command script import {script_path}",
            "-o",
            "process continue",
        ]
        print(f"[*] LLDB 已附加 PID={pid}（等待 {hook_seconds}s，到期自动 detach）...")
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )

        deadline = time.monotonic() + hook_seconds + 20
        err_msg = None
        while True:
            if os.path.exists(done_path):
                time.sleep(0.5)
                proc.poll()
                break
            ret = proc.poll()
            if ret is not None:
                if ret != 0:
                    stderr_text = ""
                    if proc.stderr is not None:
                        stderr_text = proc.stderr.read().strip()
                    err_msg = (
                        f"lldb 退出异常 (code={ret}): {stderr_text[:300]}"
                        if stderr_text
                        else f"lldb 退出异常 (code={ret})"
                    )
                break
            if time.monotonic() > deadline:
                proc.kill()
                proc.wait()
                err_msg = "LLDB 捕获超时"
                break
            time.sleep(0.25)

        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

        raw_keys = []
        passphrases = []
        seen_raw = set()
        seen_pass = set()
        if os.path.isfile(keys_path):
            with open(keys_path, encoding="utf-8") as f:
                for line in f:
                    s = line.strip().lower()
                    if s.startswith("passphrase:"):
                        ph = s.split(":", 1)[1].strip()
                        if len(ph) == 64 and all(c in "0123456789abcdef" for c in ph) and ph not in seen_pass:
                            seen_pass.add(ph)
                            passphrases.append(ph)
                    elif len(s) == 64 and all(c in "0123456789abcdef" for c in s) and s not in seen_raw:
                        seen_raw.add(s)
                        raw_keys.append(s)

        if (raw_keys or passphrases):
            err_msg = None
        return raw_keys, passphrases, err_msg
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _scan_image_aes_key(pid):
    """回退路径：使用 ctypes 扫描进程内存中的 V2 图片 AES 密钥（仅返回 hex，不打印明文）。"""
    import ctypes
    from ctypes import c_int, c_uint, c_uint64, c_void_p, POINTER, Structure, sizeof

    libc = ctypes.CDLL(None)
    KERN_SUCCESS = 0
    VM_PROT_READ = 1
    VM_PROT_WRITE = 2
    VM_REGION_BASIC_INFO_64 = 9

    class vm_region_basic_info_data_64_t(Structure):
        _fields_ = [
            ("protection", c_int), ("max_protection", c_int),
            ("inheritance", c_int), ("shared", c_int),
            ("reserved", c_int), ("offset", c_uint64),
            ("behavior", c_int), ("user_wired_count", c_uint),
        ]

    mach_task_self = libc.mach_task_self
    mach_task_self.restype = c_uint
    task_for_pid = libc.task_for_pid
    task_for_pid.argtypes = [c_uint, c_int, POINTER(c_uint)]
    mach_vm_region = libc.mach_vm_region
    mach_vm_read = libc.mach_vm_read
    mach_vm_deallocate = libc.mach_vm_deallocate

    task = c_uint()
    if task_for_pid(mach_task_self(), pid, ctypes.byref(task)) != KERN_SUCCESS:
        return None

    V1_SIG = b"cfcd208495d565ef"
    found_keys = []
    address = c_uint64(0)
    size = c_uint64(0)
    info = vm_region_basic_info_data_64_t()
    info_count = c_uint(sizeof(info) // 4)
    obj_name = c_uint(0)

    while True:
        kr = mach_vm_region(
            task,
            ctypes.byref(address),
            ctypes.byref(size),
            VM_REGION_BASIC_INFO_64,
            ctypes.byref(info),
            ctypes.byref(info_count),
            ctypes.byref(obj_name),
        )
        if kr != KERN_SUCCESS:
            break
        if (info.protection & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE):
            data_ptr = c_void_p()
            data_size = c_uint64(0)
            if mach_vm_read(task, address, size, ctypes.byref(data_ptr), ctypes.byref(data_size)) == KERN_SUCCESS:
                buf = ctypes.string_at(data_ptr, data_size.value)
                if V1_SIG in buf:
                    pos = buf.find(V1_SIG)
                    start = max(0, pos - 1024)
                    end = min(len(buf), pos + 1024)
                    for m in re.findall(b"[0-9a-fA-F]{32}", buf[start:end]):
                        found_keys.append(m.decode().lower())
                libc.mach_vm_deallocate(mach_task_self(), data_ptr, data_size)
        address.value += size.value
        if address.value == 0:
            break

    return found_keys[0] if found_keys else None


def _load_existing_keys(output_path):
    if not os.path.isfile(output_path):
        return {}
    try:
        with open(output_path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _atomic_write_json_0600(path: str, payload: dict):
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    chown_to_real_user(parent)
    fd, tmp_path = tempfile.mkstemp(prefix=".keys-", suffix=".json", dir=parent)
    try:
        os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
        os.replace(tmp_path, path)
        os.chmod(path, 0o600)
        chown_to_real_user(path)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise


def _macos_permission_help():
    return (
        "未能提取到任何可用数据库密钥。\n"
        "在 macOS 15+ / 26.x（开启 SIP）下，XNU 内核 AMFI 会直接拦截对官方 Hardened Runtime\n"
        "微信进程（无 get-task-allow）的 task_for_pid / debugserver 附加请求（kr=5）。\n"
        "请按以下步骤对微信顶层主包执行保留权限重签名后再提取（无需关闭 SIP）：\n"
        "  1. 完全退出微信（Cmd+Q）\n"
        "  2. 运行: wechat-cli init --force --resign（若提示权限不足请加 sudo）\n"
        "  3. 重新打开并登录微信（滚动一下聊天列表），再运行:\n"
        "     sudo wechat-cli init --force（或直接运行 wechat-cli init --force）"
    )


def extract_keys(db_dir, output_path, pid=None, hook_seconds=45, resign=False):
    """提取 macOS 微信 4.x 数据库密钥并保存到 output_path。

    当 resign=True 时执行保留原权限的顶层 ad-hoc 重签名并返回 None（需重启微信）。
    """
    if resign:
        ok, err = _resign_wechat()
        if not ok:
            raise RuntimeError(err)
        if _get_wechat_pid():
            print("[+] 请先完全退出微信（Cmd+Q）并重新打开登录，再运行: sudo wechat-cli init --force")
        else:
            print("[+] 请打开并登录微信，再运行: sudo wechat-cli init --force")
        return None

    db_files, salt_to_dbs = collect_db_files(db_dir)
    if not db_files:
        raise RuntimeError(f"在 {db_dir} 未找到加密的 .db 文件")

    existing_data = _load_existing_keys(output_path)

    wechat_pid = pid or _get_wechat_pid()
    if not wechat_pid:
        raise RuntimeError("未检测到运行中的微信进程 (WeChat)。请先启动并登录微信后重试。")

    sig = _detect_signature(wechat_pid)
    print(f"[+] 检测到 WeChat PID={wechat_pid}（签名类型: {sig}），共 {len(db_files)} 个加密数据库")

    binary = _find_binary()
    pairs = []
    candidates = []
    phase1_error = None

    # Phase 1: C Mach VM 内存扫描（含 4.1+/4.2.x XOR 混淆与 salt 邻接）
    cand_dir = tempfile.mkdtemp(prefix="wechat-cli-scan-")
    try:
        os.chmod(cand_dir, 0o700)
        cand_path = os.path.join(cand_dir, "candidates.json")
        print(f"[+] Phase 1: 运行内存扫描器 {os.path.basename(binary)} ...")
        try:
            res = subprocess.run(
                [binary, "--db-dir", db_dir, "--candidates-out", cand_path, "--pid", str(wechat_pid)],
                capture_output=True,
                text=True,
                timeout=120,
            )
            if res.stdout:
                print(res.stdout.strip())
            if res.returncode != 0:
                combined = (res.stdout or "") + "\n" + (res.stderr or "")
                if "task_for_pid" in combined:
                    phase1_error = "task_for_pid 权限受限（将尝试 Phase 2 LLDB 捕获）"
                    print(f"[!] {phase1_error}")
                else:
                    phase1_error = (res.stderr or "").strip() or f"扫描器退出码 {res.returncode}"
                    print(f"[!] Phase 1 未完成: {phase1_error}")
            elif os.path.isfile(cand_path):
                with open(cand_path, encoding="utf-8") as f:
                    cand_data = json.load(f)
                pairs = cand_data.get("pairs", [])
                candidates = cand_data.get("candidates", [])
        except subprocess.TimeoutExpired:
            phase1_error = "内存扫描超时（120s）"
            print(f"[!] {phase1_error}")
        except PermissionError:
            phase1_error = f"无执行权限: {binary}"
            print(f"[!] {phase1_error}")
    finally:
        shutil.rmtree(cand_dir, ignore_errors=True)

    resolved = resolve_keys_for_dbs(
        db_files,
        pairs=pairs,
        candidates=candidates,
        existing_db_keys=existing_data,
    )

    # Phase 2: 若关键库仍缺失，启动 LLDB CommonCrypto / PBKDF2 捕获
    missing_critical = [rel for rel, *_ in db_files if rel not in resolved and is_critical_db(rel)]
    hook_err = None
    if missing_critical and hook_seconds > 0:
        sample_names = ", ".join(missing_critical[:5])
        print(
            f"\n[*] Phase 2: 仍有 {len(missing_critical)} 个核心数据库缺失密钥（{sample_names}"
            f"{'...' if len(missing_critical) > 5 else ''}），启动 LLDB 运行时捕获..."
        )
        print(
            f"[*] 请在接下来的 {hook_seconds}s 内切换到微信，滚动聊天列表、打开相关会话"
            "（或退出重新登录）以触发冷分片解密..."
        )
        hooked_raw, hooked_pass, hook_err = _hook_keys_via_lldb(wechat_pid, hook_seconds)
        if hook_err:
            print(f"[!] LLDB 捕获提示: {hook_err}")
        if hooked_raw or hooked_pass:
            resolved = resolve_keys_for_dbs(
                db_files,
                pairs=pairs,
                candidates=candidates + hooked_raw,
                passphrases=hooked_pass,
                existing_db_keys=resolved or existing_data,
            )

    if not resolved:
        extra = f"\n诊断: {hook_err or phase1_error}" if (hook_err or phase1_error) else ""
        raise RuntimeError(_macos_permission_help() + extra)

    # V2 图片密钥：优先从本机 kvcomm 离线派生并校验，回退旧内存扫描
    out_payload = dict(resolved)
    img_info = derive_macos_v2_image_key(db_dir)
    if img_info:
        print("[+] 已通过 kvcomm 离线派生并校验 V2 图片解密密钥")
        out_payload["_image_aes_key"] = img_info
    else:
        old_img = existing_data.get("_image_aes_key")
        if isinstance(old_img, dict) and old_img.get("enc_key"):
            out_payload["_image_aes_key"] = old_img
        else:
            mem_img = _scan_image_aes_key(wechat_pid)
            if mem_img:
                print("[+] 已从进程内存获取图片解密密钥")
                out_payload["_image_aes_key"] = {"enc_key": mem_img}

    _atomic_write_json_0600(output_path, out_payload)
    DBCache.clear_cache()

    print("\n" + "=" * 60)
    print(f"密钥校验结果: {len(resolved)}/{len(db_files)} 个数据库已匹配")
    for rel, _path, sz, _salt, _p1 in db_files:
        status = "OK" if rel in resolved else "MISSING"
        print(f"  {status:<7} {rel} ({sz / 1024 / 1024:.2f}MB)")
    print(f"\n[+] 密钥已安全保存到 (0600): {output_path}")

    return resolved
