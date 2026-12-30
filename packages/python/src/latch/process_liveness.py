"""Best-effort process checks within the channel's local PID namespace."""
import os
import sys
from functools import lru_cache


@lru_cache(maxsize=1)
def _boot_id():
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as file:
            return file.read().strip()
    except OSError:
        return None


def process_start(pid):
    """Linux process identity across PID reuse; unavailable on other platforms."""
    if not sys.platform.startswith("linux") or not isinstance(pid, int) or pid <= 0:
        return None
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as file:
            ticks = file.read().rsplit(")", 1)[1].split()[19]
        boot = _boot_id()
        return f"linux:{boot}:{ticks}" if boot else None
    except (OSError, IndexError):
        return None


def process_alive(pid, started=None):
    if not isinstance(pid, int) or pid <= 0:
        return False
    if started:
        current = process_start(pid)
        if current and current != started:
            return False
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        kernel.OpenProcess.restype = wintypes.HANDLE
        kernel.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
        kernel.WaitForSingleObject.restype = wintypes.DWORD
        kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
        handle = kernel.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
        if not handle:
            return ctypes.get_last_error() == 5  # Access denied is inconclusive.
        try:
            return kernel.WaitForSingleObject(handle, 0) == 0x102
        finally:
            kernel.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        if sys.platform.startswith("linux"):
            try:
                with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as stat:
                    if stat.read().rsplit(")", 1)[1].split()[0] == "Z":
                        return False
            except (FileNotFoundError, IndexError, PermissionError):
                pass
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
