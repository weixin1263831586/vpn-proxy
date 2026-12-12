"""Reversible, opt-in user proxy settings; never changes machine-wide WinHTTP."""
import json
import hashlib
import os
from pathlib import Path
import stat

URL = "http://127.0.0.1:17890"
ENV = {"http_proxy": URL, "https_proxy": URL,
       "no_proxy": "localhost,127.0.0.1,::1", "all_proxy": None}
LEGACY_MARKER = b"# rk-vpn-proxy environment"
LEGACY_BLOCK = (b"\n# rk-vpn-proxy environment\n"
                b'if [ -r "$HOME/.config/rk-vpn-proxy/env.sh" ]; then\n'
                b'    . "$HOME/.config/rk-vpn-proxy/env.sh"\nfi\n')
MARKER = b"\n# rk-vpn-mihomo managed proxy begin\n"
BLOCK = (MARKER + b"export http_proxy=http://127.0.0.1:17890 https_proxy=http://127.0.0.1:17890\n"
         b"export HTTP_PROXY=$http_proxy HTTPS_PROXY=$https_proxy\n"
         b"export no_proxy=localhost,127.0.0.1,::1 NO_PROXY=localhost,127.0.0.1,::1\n"
         b"unset all_proxy ALL_PROXY\n# rk-vpn-mihomo managed proxy end\n")


def has_proxy_journal(root):
    return (root / "proxy-settings.json").is_file()


def check_available(root):
    if os.name == "nt":
        if (Path(os.environ["LOCALAPPDATA"]) / "rk-vpn-proxy" / "backup.json").exists():
            raise ValueError("Restore the legacy Windows installer settings before managed enrollment")
    else:
        _legacy_linux_plan()


def _paths():
    home = Path.home()
    login = next((home / name for name in (".bash_profile", ".bash_login") if (home / name).exists()), home / ".profile")
    return [home / ".bashrc", login]


def _read_file(path):
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError("Refusing non-regular shell startup file")
    if path.exists():
        return path.read_bytes(), stat.S_IMODE(path.stat().st_mode)
    return b"", None


def _legacy_linux_plan():
    """Recognize only the exact installed block; do not source old code."""
    changes = []
    for name in (".bashrc", ".profile", ".bash_profile", ".bash_login"):
        path = Path.home() / name
        if not path.exists() and not path.is_symlink():
            continue
        # Unrelated symlinked startup files remain untouched.
        if path.is_symlink():
            if path.is_file() and LEGACY_MARKER in path.read_bytes():
                raise ValueError("Legacy block is in a symlinked startup file; reconcile manually")
            continue
        data, mode = _read_file(path)
        if LEGACY_MARKER not in data:
            continue
        if data.count(LEGACY_MARKER) != 1 or data.count(LEGACY_BLOCK) != 1:
            raise ValueError("Legacy shell proxy block was edited; reconcile manually")
        changes.append({"name": name, "mode": mode,
                        "before": hashlib.sha256(data).hexdigest(),
                        "after": hashlib.sha256(data.replace(LEGACY_BLOCK, b"", 1)).hexdigest()})
    return changes


def migrate_linux_legacy(root, writer):
    legacy = Path.home() / ".config/rk-vpn-proxy"
    env = legacy / "env.sh"
    journal = root / "legacy-shell-migration.json"
    archive = legacy / "env.sh.migrated"
    if journal.exists():
        state = json.loads(journal.read_bytes())
        if state.get("schema") != 1:
            raise ValueError("Unknown legacy migration journal")
    else:
        changes = _legacy_linux_plan()
        if not env.exists() and not env.is_symlink() and not changes:
            return
        if legacy.is_symlink() or archive.exists() or archive.is_symlink():
            raise ValueError("Legacy archive conflict; reconcile manually")
        if env.is_symlink() or (env.exists() and not env.is_file()):
            raise ValueError("Unexpected legacy environment file")
        state = {"schema": 1, "changes": changes, "env": hashlib.sha256(env.read_bytes()).hexdigest() if env.exists() else None}
        writer(journal, json.dumps(state, sort_keys=True).encode())
    # Validate the entire plan before changing any file. Resume interrupted writes.
    for entry in state["changes"]:
        if entry["name"] not in (".bashrc", ".profile", ".bash_profile", ".bash_login"):
            raise ValueError("Unexpected legacy startup path")
        path = Path.home() / entry["name"]
        data, mode = _read_file(path)
        if hashlib.sha256(data).hexdigest() not in (entry["before"], entry["after"]) or mode != entry["mode"]:
            raise ValueError("Startup file changed during migration; preserve user changes")
    expected = state["env"]
    if expected is not None:
        if legacy.is_symlink() or env.is_symlink() or archive.is_symlink():
            raise ValueError("Unsafe legacy migration paths")
        if env.exists() == archive.exists():
            raise ValueError("Unexpected legacy environment/archive state")
        existing = env if env.exists() else archive
        if not existing.is_file() or hashlib.sha256(existing.read_bytes()).hexdigest() != expected:
            raise ValueError("Legacy environment changed during migration")
    for entry in state["changes"]:
        path = Path.home() / entry["name"]
        data, mode = _read_file(path)
        if hashlib.sha256(data).hexdigest() == entry["after"]:
            continue
        writer(path, data.replace(LEGACY_BLOCK, b"", 1))
        os.chmod(path, mode)
    if expected is not None and env.exists():
        os.replace(env, archive)
    journal.unlink()


def _linux_prepare():
    changes = []
    for path in _paths():
        data, mode = _read_file(path)
        if b"# rk-vpn-proxy environment" in data or MARKER in data:
            raise ValueError("Legacy or unmanaged proxy startup block exists")
        changes.append({"path": str(path), "mode": mode, "original_hex": data.hex()})
    return changes


def _linux_apply(changes, enable, writer):
    for entry in changes:
        path = Path(entry["path"])
        if path.parent != Path.home() or path.name not in (".bashrc", ".profile", ".bash_profile", ".bash_login"):
            raise ValueError("Unexpected shell startup path")
        current, mode = _read_file(path)
        original = bytes.fromhex(entry["original_hex"])
        if enable:
            if current == original + BLOCK:
                continue
            if current != original or mode != entry["mode"]:
                raise ValueError("Shell startup file changed during setup")
            writer(path, current + BLOCK)
            os.chmod(path, mode if mode is not None else 0o600)
        else:
            if BLOCK not in current:
                if MARKER in current:
                    raise ValueError("Managed proxy block was edited; restore manually")
                continue
            if current.count(BLOCK) != 1:
                raise ValueError("Duplicate proxy block; restore manually")
            restored = current.replace(BLOCK, b"", 1)
            if not restored and entry["mode"] is None:
                path.unlink()
            else:
                writer(path, restored)
                os.chmod(path, mode)


def _windows_read(key, name):
    import winreg
    try:
        value, kind = winreg.QueryValueEx(key, name)
    except FileNotFoundError:
        return None
    if kind not in (winreg.REG_SZ, winreg.REG_EXPAND_SZ):
        raise ValueError("Unexpected user environment registry type")
    return [value, kind]


def _windows_prepare():
    import winreg
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_READ) as key:
        return {name: _windows_read(key, name) for name in ENV}


def _windows_apply(changes, enable):
    import ctypes
    from ctypes import wintypes
    import winreg

    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_READ | winreg.KEY_WRITE) as key:
        # Preflight all keys before changing any.
        for name, value in ENV.items():
            desired = [value, winreg.REG_SZ] if value is not None else None
            current = _windows_read(key, name)
            if current not in (changes[name], desired):
                raise ValueError("User environment changed independently; preserve user edits")
        for name, value in ENV.items():
            desired = [value, winreg.REG_SZ] if value is not None else None
            target = desired if enable else changes[name]
            if target is None:
                try:
                    winreg.DeleteValue(key, name)
                except FileNotFoundError:
                    pass
            else:
                winreg.SetValueEx(key, name, 0, target[1], target[0])
    broadcast = ctypes.WinDLL("user32", use_last_error=True).SendMessageTimeoutW
    broadcast.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPCWSTR,
                          wintypes.UINT, wintypes.UINT, ctypes.POINTER(ctypes.c_size_t)]
    broadcast.restype = wintypes.LPARAM
    result = ctypes.c_size_t()
    broadcast(0xffff, 0x1a, 0, "Environment", 2, 2000, ctypes.byref(result))


def manage_proxy(root, enable, writer):
    journal = root / "proxy-settings.json"
    kind = "windows-environment" if os.name == "nt" else "linux-shell"
    if journal.exists():
        state = json.loads(journal.read_bytes())
        if state.get("schema") not in (1, 2) or state.get("kind") != kind:
            raise ValueError("Unknown proxy settings journal")
        if state["schema"] == 2 and os.name != "nt":
            raise ValueError("Unexpected proxy settings schema")
    elif not enable:
        return
    else:
        check_available(root)
        if os.name != "nt":
            migrate_linux_legacy(root, writer)
        state = {"schema": 1, "kind": kind,
                 "changes": _windows_prepare() if os.name == "nt" else _linux_prepare()}
        # Write before touching settings; retry/recovery uses the original snapshot.
        if os.name == "nt":
            from wininet_settings import read
            state.update(schema=2, wininet=read())
        writer(journal, json.dumps(state, sort_keys=True).encode())
    if os.name == "nt":
        if state["schema"] == 1 and enable:
            from wininet_settings import read
            state.update(schema=2, wininet=read())
            writer(journal, json.dumps(state, sort_keys=True).encode())
        if state["schema"] == 2:
            from wininet_settings import read, write
            desired = [3, "127.0.0.1:17890", "<local>;localhost;127.0.0.1;[::1]", ""]
            current = read()
            if current not in (state["wininet"], desired):
                raise ValueError("WinINet settings changed independently; preserve user edits")
            target = desired if enable else state["wininet"]
            if current != target:
                write(target)
                if read() != target:
                    raise ValueError("WinINet setting readback did not match")
        _windows_apply(state["changes"], enable)
    else:
        _linux_apply(state["changes"], enable, writer)
    if not enable:
        journal.unlink()
