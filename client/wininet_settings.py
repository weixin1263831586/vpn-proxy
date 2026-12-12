"""Native current-user default LAN WinINet settings (not machine-wide WinHTTP)."""
import ctypes
from ctypes import wintypes

# INTERNET_OPTION_PER_CONNECTION_OPTION and the documented option identifiers.
PER_CONNECTION = 75
FLAGS, SERVER, BYPASS, PAC, FLAGS_UI = 1, 2, 3, 4, 10


class Value(ctypes.Union):
    _fields_ = [("number", wintypes.DWORD), ("string", ctypes.c_void_p),
                ("time", wintypes.FILETIME)]


class Option(ctypes.Structure):
    _fields_ = [("option", wintypes.DWORD), ("value", Value)]


class OptionList(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("connection", wintypes.LPWSTR),
                ("count", wintypes.DWORD), ("error", wintypes.DWORD),
                ("options", ctypes.POINTER(Option))]


def _api():
    api = ctypes.WinDLL("wininet", use_last_error=True)
    api.InternetQueryOptionW.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p,
                                        ctypes.POINTER(wintypes.DWORD)]
    api.InternetQueryOptionW.restype = wintypes.BOOL
    api.InternetSetOptionW.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD]
    api.InternetSetOptionW.restype = wintypes.BOOL
    return api


def _user_settings_only():
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings") as key:
            value, _ = winreg.QueryValueEx(key, "ProxySettingsPerUser")
            if value == 0:
                raise ValueError("Machine-wide proxy policy forbids per-user changes")
    except FileNotFoundError:
        pass


def read():
    _user_settings_only()
    api = _api()
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GlobalFree.argtypes = [ctypes.c_void_p]
    kernel.GlobalFree.restype = ctypes.c_void_p
    for flag in (FLAGS_UI, FLAGS):
        options = (Option * 4)()
        for entry, kind in zip(options, (flag, SERVER, BYPASS, PAC)):
            entry.option = kind
        values = OptionList(ctypes.sizeof(OptionList), None, 4, 0, options)
        size = wintypes.DWORD(ctypes.sizeof(values))
        try:
            if api.InternetQueryOptionW(None, PER_CONNECTION, ctypes.byref(values), ctypes.byref(size)):
                strings = [ctypes.wstring_at(o.value.string) if o.value.string else "" for o in options[1:]]
                return [options[0].value.number, *strings]
            error = ctypes.get_last_error()
        finally:
            for option in options[1:]:
                if option.value.string:
                    kernel.GlobalFree(option.value.string)
    raise ctypes.WinError(error)


def write(state):
    _user_settings_only()
    if (not isinstance(state, list) or len(state) != 4 or type(state[0]) is not int
            or not 0 <= state[0] <= 0xffffffff
            or any(not isinstance(v, str) or "\0" in v for v in state[1:])):
        raise ValueError("Invalid WinINet proxy state")
    api = _api()
    options = (Option * 4)()
    for entry, kind in zip(options, (FLAGS, SERVER, BYPASS, PAC)):
        entry.option = kind
    options[0].value.number = state[0]
    buffers = [ctypes.create_unicode_buffer(v) for v in state[1:]]
    for option, buffer in zip(options[1:], buffers):
        option.value.string = ctypes.cast(buffer, ctypes.c_void_p)
    values = OptionList(ctypes.sizeof(OptionList), None, 4, 0, options)
    if not api.InternetSetOptionW(None, PER_CONNECTION, ctypes.byref(values), ctypes.sizeof(values)):
        raise ctypes.WinError(ctypes.get_last_error())
    for flag in (39, 37):
        if not api.InternetSetOptionW(None, flag, None, 0):
            raise ctypes.WinError(ctypes.get_last_error())
