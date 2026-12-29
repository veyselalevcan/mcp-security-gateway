"""Keeps a server and everything it starts together, so that nothing is left behind.

Windows: a job object that kills its processes when the last handle closes. That also
covers a gateway that is killed itself. Elsewhere: a process group.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _ntdll = ctypes.WinDLL("ntdll")
    _kernel32.CreateJobObjectW.argtypes = (wintypes.LPVOID, wintypes.LPCWSTR)
    _kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    _kernel32.SetInformationJobObject.argtypes = (wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID,
                                                  wintypes.DWORD)
    _kernel32.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
    _kernel32.TerminateJobObject.argtypes = (wintypes.HANDLE, wintypes.UINT)
    _kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    _ntdll.NtResumeProcess.argtypes = (wintypes.HANDLE,)
    _ntdll.NtResumeProcess.restype = ctypes.c_long

    _EXTENDED_LIMIT_INFORMATION = 9
    _KILL_ON_JOB_CLOSE = 0x2000
    _CREATE_SUSPENDED = 0x4

    class _BasicLimits(ctypes.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                    ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
                    ("SchedulingClass", wintypes.DWORD)]

    class _ExtendedLimits(ctypes.Structure):
        _fields_ = [("Basic", _BasicLimits), ("IoInfo", ctypes.c_uint64 * 6),
                    ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]

    def _check(ok: int) -> None:
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())

    # Suspended, so that the server cannot start a child before it is in the job.
    START_OPTIONS = {"creationflags": _CREATE_SUSPENDED | subprocess.CREATE_NO_WINDOW}

    class ProcessTree:
        def __init__(self, process: subprocess.Popen):
            """Take over a process that was started with START_OPTIONS."""
            handle = int(process._handle)
            self._job = _kernel32.CreateJobObjectW(None, None)
            try:
                _check(self._job)
                limits = _ExtendedLimits()
                limits.Basic.LimitFlags = _KILL_ON_JOB_CLOSE
                _check(_kernel32.SetInformationJobObject(
                    self._job, _EXTENDED_LIMIT_INFORMATION, ctypes.byref(limits), ctypes.sizeof(limits)))
                _check(_kernel32.AssignProcessToJobObject(self._job, handle))
                if _ntdll.NtResumeProcess(handle) < 0:
                    raise OSError("the server process could not be resumed")
            except OSError:
                process.kill()
                self.kill()
                raise

        def kill(self) -> None:
            job, self._job = self._job, None
            if job:
                _kernel32.TerminateJobObject(job, 1)
                _kernel32.CloseHandle(job)

else:
    START_OPTIONS = {"start_new_session": True}

    class ProcessTree:
        def __init__(self, process: subprocess.Popen):
            self._group: int | None = process.pid

        def kill(self) -> None:
            group, self._group = self._group, None
            if group:
                try:
                    os.killpg(group, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
