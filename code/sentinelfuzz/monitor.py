"""Process supervisor, resource monitoring, and process tree termination."""

import os
import signal
import sys
import time
from typing import List, Optional, Set, Tuple
import psutil


class ExecutionSupervisor:
    """Monitors and manages child process trees, enforces resource bounds and clean recovery."""

    @staticmethod
    def kill_process_tree(pid: int, timeout_sec: float = 1.5) -> None:
        """Recursively terminate and kill all processes in the process tree rooted at pid."""
        try:
            parent = psutil.Process(pid)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            parent = None

        children = []
        if parent:
            try:
                children = parent.children(recursive=True)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                children = []

        all_procs = children + ([parent] if parent else [])

        # First attempt graceful termination
        for p in all_procs:
            try:
                p.terminate()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

        # Wait for processes to exit
        if all_procs:
            _, alive = psutil.wait_procs(all_procs, timeout=timeout_sec)
        else:
            alive = []

        # Force kill any lingering processes
        for p in alive:
            try:
                p.kill()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

        # On POSIX systems with process groups, also kill by PGID to prevent orphan survival
        if not sys.platform.startswith("win32"):
            try:
                os.killpg(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                pass
            try:
                pgid = os.getpgid(pid)
                if pgid != pid:
                    os.killpg(pgid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                pass

        # Final wait
        if alive:
            psutil.wait_procs(alive, timeout=0.5)

    @staticmethod
    def sample_tree_memory(pid: int) -> int:
        """Sample current total RSS memory of process tree in bytes."""
        total_rss = 0
        try:
            parent = psutil.Process(pid)
            total_rss += parent.memory_info().rss
            for child in parent.children(recursive=True):
                try:
                    total_rss += child.memory_info().rss
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        return total_rss

    @staticmethod
    def get_process_children_pids(pid: int) -> List[int]:
        """Snapshot current child process PIDs in the tree."""
        try:
            parent = psutil.Process(pid)
            return [c.pid for c in parent.children(recursive=True)]
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return []


class ProcessWatcher:
    """Continuously watches a process for peak memory consumption and resource bounds."""

    def __init__(self, pid: int, memory_limit_mb: Optional[int] = None) -> None:
        self.pid = pid
        self.memory_limit_bytes = memory_limit_mb * 1024 * 1024 if memory_limit_mb and memory_limit_mb > 0 else None
        self.peak_rss = 0
        self.limit_exceeded = False
        self._known_children: Set[int] = set()

    def sample(self) -> int:
        """Sample current process tree memory and check limits."""
        try:
            current_rss = ExecutionSupervisor.sample_tree_memory(self.pid)
            if current_rss > self.peak_rss:
                self.peak_rss = current_rss

            for c_pid in ExecutionSupervisor.get_process_children_pids(self.pid):
                self._known_children.add(c_pid)

            if self.memory_limit_bytes and current_rss > self.memory_limit_bytes:
                self.limit_exceeded = True
                ExecutionSupervisor.kill_process_tree(self.pid, timeout_sec=0.2)
        except Exception:
            pass
        return self.peak_rss

    def cleanup_lingering(self) -> None:
        """Kill the process tree and any known child processes that outlived the parent."""
        ExecutionSupervisor.kill_process_tree(self.pid, timeout_sec=0.2)
        for c_pid in list(self._known_children):
            try:
                p = psutil.Process(c_pid)
                if p.is_running():
                    p.kill()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
