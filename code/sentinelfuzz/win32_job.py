"""Windows Job Object management for process tree isolation and limits via ctypes."""

import ctypes
from ctypes import wintypes
import logging
import platform
from typing import Optional

logger = logging.getLogger(__name__)

# Define structures for Job Object limits
class IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", wintypes.LARGE_INTEGER),
        ("PerJobUserTimeLimit", wintypes.LARGE_INTEGER),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryLimit", ctypes.c_size_t),
        ("PeakJobMemoryLimit", ctypes.c_size_t),
    ]


# Job Object Constants
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
JobObjectExtendedLimitInformation = 9

# Setup ctypes signatures if running on Windows
if platform.system().lower() == "windows":
    kernel32 = ctypes.windll.kernel32

    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE

    kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    kernel32.SetInformationJobObject.restype = wintypes.BOOL

    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel32.AssignProcessToJobObject.restype = wintypes.BOOL

    kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.TerminateJobObject.restype = wintypes.BOOL

    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    kernel32.GetLastError.argtypes = []
    kernel32.GetLastError.restype = wintypes.DWORD


class WindowsJobObject:
    """Encapsulates a Windows Job Object for process tree containment and resource limits."""

    def __init__(self, memory_limit_mb: Optional[int] = None) -> None:
        self.handle: Optional[wintypes.HANDLE] = None
        self.is_windows = platform.system().lower() == "windows"
        if not self.is_windows:
            return

        kernel32 = ctypes.windll.kernel32
        self.handle = kernel32.CreateJobObjectW(None, None)
        if not self.handle:
            err = kernel32.GetLastError()
            raise OSError(f"CreateJobObjectW failed with Win32 error code {err}")

        # Configure extended limit info
        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE

        if memory_limit_mb and memory_limit_mb > 0:
            limit_flags |= JOB_OBJECT_LIMIT_JOB_MEMORY
            info.JobMemoryLimit = memory_limit_mb * 1024 * 1024

        info.BasicLimitInformation.LimitFlags = limit_flags

        self.has_memory_limit: bool = False
        res = kernel32.SetInformationJobObject(
            self.handle,
            JobObjectExtendedLimitInformation,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if res:
            self.has_memory_limit = bool(memory_limit_mb and memory_limit_mb > 0)
        else:
            # Fall back without memory limit if OS restricts job memory assignment
            self.has_memory_limit = False
            logger.warning("Job Object kernel memory limit assignment failed; falling back to process containment only.")
            info_fallback = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            info_fallback.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            res_fallback = kernel32.SetInformationJobObject(
                self.handle,
                JobObjectExtendedLimitInformation,
                ctypes.byref(info_fallback),
                ctypes.sizeof(info_fallback),
            )
            if not res_fallback:
                err = kernel32.GetLastError()
                self.close()
                raise OSError(f"SetInformationJobObject failed with Win32 error code {err}")

    def assign_process(self, process_handle: int) -> bool:
        """Assign an existing process handle to the job object."""
        if not self.is_windows or not self.handle:
            return False
        kernel32 = ctypes.windll.kernel32
        res = kernel32.AssignProcessToJobObject(
            self.handle,
            wintypes.HANDLE(process_handle),
        )
        if not res:
            err = kernel32.GetLastError()
            raise OSError(f"AssignProcessToJobObject failed for handle {process_handle} with Win32 error code {err}")
        return True

    def terminate(self, exit_code: int = 1) -> bool:
        """Terminate all processes assigned to the job object."""
        if not self.is_windows or not self.handle:
            return False
        res = ctypes.windll.kernel32.TerminateJobObject(
            self.handle,
            wintypes.UINT(exit_code),
        )
        return bool(res)

    def close(self) -> None:
        """Close job object handle (kills member processes if KILL_ON_JOB_CLOSE was set)."""
        if self.is_windows and self.handle:
            ctypes.windll.kernel32.CloseHandle(self.handle)
            self.handle = None

    def __enter__(self) -> "WindowsJobObject":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()


def create_kill_on_close_job(memory_limit_mb: Optional[int] = None) -> WindowsJobObject:
    """Create a WindowsJobObject with KILL_ON_JOB_CLOSE enabled."""
    return WindowsJobObject(memory_limit_mb=memory_limit_mb)
