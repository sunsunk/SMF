"""Real-time resource monitor.

Collects RSS, file descriptor (handle on Windows) count and process CPU time.
``psutil`` is used when installed; otherwise a pure-standard-library backend
reads ``/proc`` on Linux or calls the Win32 process APIs through ``ctypes``.
"""

from __future__ import annotations

import ctypes
import os
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from smf.config import SMFConfig
from smf.model import ResourceDelta, ResourceSnapshot


try:  # optional
    import psutil  # type: ignore
except Exception:  # pragma: no cover - optional dependency
    psutil = None


# ---------------------------------------------------------------------------
# Windows bindings
# ---------------------------------------------------------------------------
if sys.platform == "win32":  # pragma: no cover - platform specific
    from ctypes import wintypes

    class PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
            ("PrivateUsage", ctypes.c_size_t),
        ]

    class FILETIME(ctypes.Structure):
        _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.GetProcessTimes.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(FILETIME), ctypes.POINTER(FILETIME),
        ctypes.POINTER(FILETIME), ctypes.POINTER(FILETIME),
    ]
    kernel32.GetProcessTimes.restype = wintypes.BOOL
    kernel32.GetProcessHandleCount.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetProcessHandleCount.restype = wintypes.BOOL
    psapi.GetProcessMemoryInfo.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(PROCESS_MEMORY_COUNTERS_EX), wintypes.DWORD,
    ]
    psapi.GetProcessMemoryInfo.restype = wintypes.BOOL

    PROCESS_QUERY_INFORMATION = 0x0400
    PROCESS_VM_READ = 0x0010


def _filetime_to_seconds(value: "FILETIME") -> float:
    return (value.dwHighDateTime << 32 | value.dwLowDateTime) / 10_000_000.0


class ResourceMonitor:
    def __init__(
        self,
        config: SMFConfig | None = None,
        pid: int | None = None,
        process_name: str | None = None,
    ) -> None:
        self.config = config or SMFConfig()
        self.pid = pid or self.config.broker_pid
        self.process_name = process_name or self.config.broker_name
        self.source = "unavailable"
        self.history: list[ResourceSnapshot] = []
        self._lock = threading.Lock()
        if self.pid is None and self.process_name:
            self.pid = self.discover_pid(self.process_name)
        if self.pid is not None:
            self.source = "psutil" if psutil is not None else ("win32" if sys.platform == "win32" else "procfs")

    # ------------------------------------------------------------------
    def discover_pid(self, name: str) -> int | None:
        if psutil is not None:
            target = name.lower()
            for proc in psutil.process_iter(["pid", "name"]):
                try:
                    if (proc.info.get("name") or "").lower() == target:
                        return int(proc.info["pid"])
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
            return None
        if sys.platform == "win32":  # pragma: no cover
            import ctypes.wintypes as wt

            TH32CS_SNAPPROCESS = 0x00000002
            class PROCESSENTRY32(ctypes.Structure):
                _fields_ = [
                    ("dwSize", wt.DWORD), ("cntUsage", wt.DWORD),
                    ("th32ProcessID", wt.DWORD), ("th32DefaultHeapID", ctypes.c_void_p),
                    ("th32ModuleID", wt.DWORD), ("cntThreads", wt.DWORD),
                    ("th32ParentProcessID", wt.DWORD), ("pcPriClassBase", ctypes.c_long),
                    ("dwFlags", wt.DWORD), ("szExeFile", ctypes.c_char * 260),
                ]
            kernel32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
            kernel32.CreateToolhelp32Snapshot.restype = wt.HANDLE
            snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
            if snapshot == wt.HANDLE(-1).value:
                return None
            entry = PROCESSENTRY32()
            entry.dwSize = ctypes.sizeof(PROCESSENTRY32)
            found = None
            try:
                ok = kernel32.Process32First(snapshot, ctypes.byref(entry))
                while ok:
                    exe = entry.szExeFile.decode("mbcs", errors="ignore").lower()
                    if exe == name.lower():
                        found = int(entry.th32ProcessID)
                        break
                    ok = kernel32.Process32Next(snapshot, ctypes.byref(entry))
            finally:
                kernel32.CloseHandle(snapshot)
            return found
        # Linux: /proc/<pid>/comm
        try:
            for entry in os.listdir("/proc"):
                if not entry.isdigit():
                    continue
                try:
                    with open(f"/proc/{entry}/comm", "r", encoding="utf-8") as handle:
                        if handle.read().strip().lower() == name.lower():
                            return int(entry)
                except OSError:
                    continue
        except OSError:
            pass
        return None

    def is_alive(self) -> bool:
        if self.pid is None:
            return True
        if psutil is not None:
            return psutil.pid_exists(self.pid)
        if sys.platform == "win32":  # pragma: no cover
            handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION, False, self.pid)
            if not handle:
                return False
            kernel32.CloseHandle(handle)
            return True
        try:
            os.kill(self.pid, 0)
            return True
        except OSError:
            return False

    # ------------------------------------------------------------------
    def snapshot(self) -> ResourceSnapshot:
        now = time.time()
        if self.pid is None:
            snap = ResourceSnapshot(now, None, None, None, None, True, "unavailable")
            self._record(snap)
            return snap
        if psutil is not None:
            snap = self._snapshot_psutil(now)
        elif sys.platform == "win32":
            snap = self._snapshot_windows(now)
        else:
            snap = self._snapshot_linux(now)
        self._record(snap)
        return snap

    def _record(self, snap: ResourceSnapshot) -> None:
        with self._lock:
            self.history.append(snap)
            if len(self.history) > 20000:
                del self.history[:5000]

    def _snapshot_psutil(self, now: float) -> ResourceSnapshot:  # pragma: no cover - optional
        try:
            proc = psutil.Process(self.pid)
            with proc.oneshot():
                mem = proc.memory_info()
                rss = int(getattr(mem, "rss", 0))
                fd = proc.num_handles() if hasattr(proc, "num_handles") else proc.num_fds()
                times = proc.cpu_times()
                cpu_time = float(times.user + times.system)
            return ResourceSnapshot(now, self.pid, rss, int(fd), cpu_time, True, "psutil")
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            return ResourceSnapshot(now, self.pid, None, None, None, self.is_alive(), "psutil")

    def _snapshot_windows(self, now: float) -> ResourceSnapshot:  # pragma: no cover
        handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, self.pid)
        if not handle:
            return ResourceSnapshot(now, self.pid, None, None, None, self.is_alive(), "win32")
        try:
            counters = PROCESS_MEMORY_COUNTERS_EX()
            counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS_EX)
            if not psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
                return ResourceSnapshot(now, self.pid, None, None, None, True, "win32")
            handles = ctypes.wintypes.DWORD(0)
            kernel32.GetProcessHandleCount(handle, ctypes.byref(handles))
            creation, exit_time, kernel_t, user_t = FILETIME(), FILETIME(), FILETIME(), FILETIME()
            cpu_time = None
            if kernel32.GetProcessTimes(handle, ctypes.byref(creation), ctypes.byref(exit_time),
                                        ctypes.byref(kernel_t), ctypes.byref(user_t)):
                cpu_time = _filetime_to_seconds(kernel_t) + _filetime_to_seconds(user_t)
            return ResourceSnapshot(
                now, self.pid, int(counters.WorkingSetSize), int(handles.value), cpu_time, True, "win32",
            )
        finally:
            kernel32.CloseHandle(handle)

    def _snapshot_linux(self, now: float) -> ResourceSnapshot:  # pragma: no cover
        try:
            with open(f"/proc/{self.pid}/statm", "r") as handle:
                fields = handle.read().split()
            page_size = os.sysconf("SC_PAGE_SIZE")
            rss = int(fields[1]) * page_size
            fd = len(os.listdir(f"/proc/{self.pid}/fd"))
            with open(f"/proc/{self.pid}/stat", "r") as handle:
                stat = handle.read()
            close = stat.rfind(")")
            parts = stat[close + 2:].split()
            ticks = os.sysconf("SC_CLK_TCK")
            cpu_time = (int(parts[11]) + int(parts[12])) / ticks
            return ResourceSnapshot(now, self.pid, rss, fd, cpu_time, True, "procfs")
        except (OSError, IndexError, ValueError):
            return ResourceSnapshot(now, self.pid, None, None, None, self.is_alive(), "procfs")

    # ------------------------------------------------------------------
    def delta(self, before: ResourceSnapshot, after: ResourceSnapshot) -> ResourceDelta:
        elapsed = max(1e-6, after.timestamp - before.timestamp)
        alive = after.alive
        mem_delta = 0
        if before.rss_bytes is not None and after.rss_bytes is not None:
            mem_delta = max(0, after.rss_bytes - before.rss_bytes)
            if mem_delta < self.config.mem_noise_bytes:
                mem_delta = 0
        fd_delta = 0
        if before.fd_count is not None and after.fd_count is not None:
            fd_delta = max(0, after.fd_count - before.fd_count)
        cpu_ratio = 0.0
        if before.cpu_time_s is not None and after.cpu_time_s is not None:
            cpu_ratio = max(0.0, (after.cpu_time_s - before.cpu_time_s) / elapsed)
            if cpu_ratio < self.config.cpu_noise:
                cpu_ratio = 0.0
        mem_norm = min(1.0, mem_delta / max(1, self.config.mem_ref_bytes))
        fd_norm = min(1.0, fd_delta / max(1, self.config.fd_ref))
        cpu_norm = min(1.0, cpu_ratio / max(1e-6, self.config.cpu_ref))
        score = (
            self.config.weight_mem * mem_norm
            + self.config.weight_fd * fd_norm
            + self.config.weight_cpu * cpu_norm
        )
        return ResourceDelta(
            mem_bytes=mem_delta,
            fd=fd_delta,
            cpu_ratio=cpu_ratio,
            mem_norm=mem_norm,
            fd_norm=fd_norm,
            cpu_norm=cpu_norm,
            score=min(1.0, score),
            alive=alive,
            elapsed_s=elapsed,
        )

    def info(self) -> dict[str, Any]:
        return {
            "pid": self.pid,
            "source": self.source,
            "psutil": psutil is not None,
            "process_name": self.process_name,
            "samples": len(self.history),
        }

    def timeline(self, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock:
            samples = self.history[-limit:]
        return [s.to_dict() for s in samples]
