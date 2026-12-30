"""Dynamic process execution engine with isolation, input injection, and resource watchdog."""

import locale
import os
import platform
import subprocess
import threading
import time
import uuid
from pathlib import Path
from typing import Dict, Optional

from sentinelfuzz.adapters.base import InputBinding, LaunchSpec
from sentinelfuzz.models import ExecutionResult, TestCase
from sentinelfuzz.monitor import ExecutionSupervisor, ProcessWatcher
from sentinelfuzz.win32_job import WindowsJobObject



def decode_output(raw: bytes) -> str:
    """Decode child stdio: UTF-8 first, else the system code page.

    Windows children write pipes in the ANSI code page (e.g. GBK), so tracebacks
    with non-ASCII paths turned into U+FFFD under a blind UTF-8 decode. A failure
    only in the last 3 bytes is a multibyte char cut by output truncation, not a
    different encoding.
    """
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as e:
        if e.start >= len(raw) - 3:
            return raw.decode("utf-8", errors="replace")
    return raw.decode(locale.getpreferredencoding(False) or "utf-8", errors="replace")

def _stream_reader(
    stream,
    max_bytes: int,
    container: Dict[str, bytes],
    key: str,
    flags_container: Dict[str, bool],
    flag_key: str,
) -> None:
    """Read stream in chunks with a hard cap on memory consumption."""
    chunks = []
    total = 0
    truncated = False
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            total += len(chunk)
            if total <= max_bytes:
                chunks.append(chunk)
            else:
                truncated = True
                remaining = max_bytes - (total - len(chunk))
                if remaining > 0:
                    chunks.append(chunk[:remaining])
                # Discard further bytes so memory consumption is capped
            container[key] = b"".join(chunks)
    except Exception:
        pass
    finally:
        try:
            stream.close()
        except Exception:
            pass
        container[key] = b"".join(chunks)
        flags_container[flag_key] = truncated


def _stream_writer(stream, data: bytes) -> None:
    """Write input bytes to child stdin and close stream."""
    try:
        stream.write(data)
        stream.flush()
    except (BrokenPipeError, OSError):
        pass
    finally:
        try:
            stream.close()
        except Exception:
            pass


def execute_case(
    launch_spec: LaunchSpec,
    binding: InputBinding,
    case: TestCase,
    target_id: str,
) -> ExecutionResult:
    """Execute a single test case dynamically within an isolated process and watchdog."""
    run_id = f"run_{uuid.uuid4().hex[:12]}"
    is_windows = platform.system().lower() == "windows"
    timeout_sec = max(launch_spec.timeout_ms / 1000.0, 0.05)
    start_time = time.time()

    creationflags = 0
    preexec_fn = None
    if is_windows:
        creationflags = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        preexec_fn = os.setsid

    job: Optional[WindowsJobObject] = None
    proc: Optional[subprocess.Popen] = None
    watcher: Optional[ProcessWatcher] = None
    timed_out = False
    resource_limit_exceeded = False
    spawn_error: Optional[str] = None
    worker_error: Optional[str] = None
    exit_code: Optional[int] = None
    signal_code: Optional[int] = None
    exception_code: Optional[int] = None

    io_container: Dict[str, bytes] = {"stdout": b"", "stderr": b""}
    flags_container: Dict[str, bool] = {"stdout_trunc": False, "stderr_trunc": False}

    try:
        if is_windows:
            try:
                job = WindowsJobObject(memory_limit_mb=launch_spec.memory_mb)
            except Exception as e:
                # Job Object creation failed: abort execution immediately per containment policy
                worker_error = f"Windows Job Object creation failed: {e}"
                return ExecutionResult(
                    run_id=run_id,
                    case_id=case.case_id,
                    target_id=target_id,
                    start_time=start_time,
                    end_time=time.time(),
                    wall_ms=round((time.time() - start_time) * 1000.0, 2),
                    worker_error=worker_error,
                    environment={
                        "os": "windows",
                        "isolation": "job_object_failed",
                        "memory_enforcement": "none",
                    },
                )

        proc = subprocess.Popen(
            binding.argv,
            stdin=subprocess.PIPE if binding.stdin_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(launch_spec.cwd),
            env=launch_spec.env,
            creationflags=creationflags,
            preexec_fn=preexec_fn,
            shell=False,
        )

        if is_windows:
            if not job or not proc._handle:
                if proc:
                    proc.kill()
                    proc.wait()
                worker_error = "Windows Job Object handle or process handle is invalid"
                return ExecutionResult(
                    run_id=run_id,
                    case_id=case.case_id,
                    target_id=target_id,
                    start_time=start_time,
                    end_time=time.time(),
                    wall_ms=round((time.time() - start_time) * 1000.0, 2),
                    worker_error=worker_error,
                    environment={
                        "os": "windows",
                        "isolation": "job_object_missing",
                        "memory_enforcement": "none",
                    },
                )
            try:
                job.assign_process(int(proc._handle))
            except Exception as e:
                # Do not execute uncontained processes! Terminate immediately and abort.
                proc.kill()
                proc.wait()
                worker_error = f"AssignProcessToJobObject failed: {e}"
                return ExecutionResult(
                    run_id=run_id,
                    case_id=case.case_id,
                    target_id=target_id,
                    start_time=start_time,
                    end_time=time.time(),
                    wall_ms=round((time.time() - start_time) * 1000.0, 2),
                    worker_error=worker_error,
                    environment={
                        "os": "windows",
                        "isolation": "job_object_assign_failed",
                        "memory_enforcement": "none",
                    },
                )

        watcher = ProcessWatcher(proc.pid, memory_limit_mb=launch_spec.memory_mb)
        watcher.sample()

        # Start concurrent I/O threads
        t_out = threading.Thread(
            target=_stream_reader,
            args=(proc.stdout, launch_spec.max_output_bytes, io_container, "stdout", flags_container, "stdout_trunc"),
            daemon=True,
        )
        t_err = threading.Thread(
            target=_stream_reader,
            args=(proc.stderr, launch_spec.max_output_bytes, io_container, "stderr", flags_container, "stderr_trunc"),
            daemon=True,
        )
        t_out.start()
        t_err.start()

        if binding.stdin_bytes is not None and proc.stdin:
            t_in = threading.Thread(
                target=_stream_writer,
                args=(proc.stdin, binding.stdin_bytes),
                daemon=True,
            )
            t_in.start()

        # Active monitoring loop
        while proc.poll() is None:
            now = time.time()
            watcher.sample()

            if watcher.limit_exceeded:
                resource_limit_exceeded = True
                break

            if now - start_time >= timeout_sec:
                timed_out = True
                break

            time.sleep(0.01)

        # Handle termination if still running or exceeded
        if timed_out or resource_limit_exceeded:
            if watcher:
                watcher.cleanup_lingering()
            if job:
                job.terminate(1)
            try:
                proc.kill()
            except Exception:
                pass

        exit_code = proc.wait(timeout=0.5)

        # Allow I/O threads to finish reading with short timeout
        t_out.join(timeout=0.3)
        t_err.join(timeout=0.3)

    except subprocess.TimeoutExpired:
        timed_out = True
        if watcher:
            watcher.cleanup_lingering()
        if job:
            job.terminate(1)
        if proc:
            exit_code = proc.poll()
    except FileNotFoundError as e:
        spawn_error = f"Target executable not found: {e}"
    except PermissionError as e:
        spawn_error = f"Permission denied executing target: {e}"
    except OSError as e:
        spawn_error = f"OS error spawning process: {e}"
    except Exception as e:
        worker_error = f"Unexpected runner error: {e}"
    finally:
        if watcher:
            watcher.cleanup_lingering()
        elif proc and proc.poll() is None:
            ExecutionSupervisor.kill_process_tree(proc.pid, timeout_sec=0.3)

        if job:
            # Terminate all processes in the job object to prevent orphan leaks
            job.terminate(1)
            job.close()

    end_time = time.time()
    wall_ms = (end_time - start_time) * 1000.0
    peak_rss = watcher.peak_rss if watcher else 0

    raw_stdout = io_container.get("stdout", b"")
    raw_stderr = io_container.get("stderr", b"")
    stdout_truncated = flags_container.get("stdout_trunc", False)
    stderr_truncated = flags_container.get("stderr_trunc", False)

    stdout_text = decode_output(raw_stdout)
    stderr_text = decode_output(raw_stderr)

    if watcher and watcher.limit_exceeded:
        resource_limit_exceeded = True
    elif launch_spec.memory_mb and (
        "MemoryError" in stderr_text
        or "std::bad_alloc" in stderr_text
        or "out of memory" in stderr_text.lower()
    ):
        resource_limit_exceeded = True

    # Interpret exit status
    if exit_code is not None:
        if not is_windows and exit_code < 0:
            signal_code = -exit_code
        elif is_windows:
            u_code = exit_code & 0xFFFFFFFF
            if u_code >= 0x80000000 or exit_code < 0:
                exception_code = u_code

    if is_windows:
        if job and getattr(job, "has_memory_limit", False):
            mem_enforcement = "win32_job_object_kernel_hard_limit"
        elif job:
            mem_enforcement = "win32_job_containment_only_memory_soft_polling"
        else:
            mem_enforcement = "none"
    else:
        mem_enforcement = "psutil_rss_supervisor_soft_polling"

    return ExecutionResult(
        run_id=run_id,
        case_id=case.case_id,
        target_id=target_id,
        start_time=start_time,
        end_time=end_time,
        wall_ms=wall_ms,
        peak_rss_bytes=peak_rss,
        cpu_ms=0.0,
        stdout=stdout_text,
        stderr=stderr_text,
        stdout_truncated=stdout_truncated,
        stderr_truncated=stderr_truncated,
        exit_code=exit_code,
        signal_code=signal_code,
        exception_code=exception_code,
        timed_out=timed_out,
        resource_limit_exceeded=resource_limit_exceeded,
        spawn_error=spawn_error,
        worker_error=worker_error,
        environment={
            "os": platform.system().lower(),
            "memory_enforcement": mem_enforcement,
        },
    )
