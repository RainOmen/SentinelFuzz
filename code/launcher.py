"""SentinelFuzz One-Click Integrated Launcher.

Coordinates background startup, health checking, and graceful teardown of:
1. Vulnerable Target: Todo REST API (127.0.0.1:8001)
2. Security Platform: SentinelFuzz Web Dashboard (127.0.0.1:8000)
3. Automated Browser Launch with multi-tier fallback (Windows WMI -> CMD -> webbrowser)
4. Port conflict detection and failure log diagnostics
"""

import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

CODE_DIR = Path(__file__).resolve().parent
ROOT_DIR = CODE_DIR.parent


def short_path(path) -> str:
    """Show the home directory as ~ so the console does not reveal the OS user name."""
    return str(path).replace(str(Path.home()), "~")


def find_python() -> str:
    """Find the best Python executable to run SentinelFuzz."""
    if sys.platform == "win32":
        venv_py = CODE_DIR / ".venv" / "Scripts" / "python.exe"
    else:
        venv_py = CODE_DIR / ".venv" / "bin" / "python"

    if venv_py.exists():
        return str(venv_py)
    return sys.executable


def ensure_environment() -> str:
    """Validate runtime environment, auto-creating venv and installing packages if missing."""
    venv_dir = CODE_DIR / ".venv"
    if sys.platform == "win32":
        venv_py = venv_dir / "Scripts" / "python.exe"
    else:
        venv_py = venv_dir / "bin" / "python"

    # Step 1: Ensure venv exists
    if not venv_py.exists():
        print("[*] Virtual environment '.venv' not found. Creating new virtual environment...")
        res = subprocess.run(
            [sys.executable, "-m", "venv", str(venv_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            print(f"[!] Warning: Could not create .venv ({res.stderr.strip()}). Falling back to current interpreter.")
            py_target = sys.executable
        else:
            py_target = str(venv_py)
            print(f"[+] Virtual environment created at {short_path(venv_dir)}")
    else:
        py_target = str(venv_py)

    # Step 2: Ensure required packages are importable
    check_code = "import fastapi, uvicorn, typer, sentinelfuzz"
    res = subprocess.run(
        [py_target, "-c", check_code],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        print("[*] Required packages missing. Auto-installing SentinelFuzz and web dependencies...")
        print("    First run only. This can take several minutes, please keep this window open.")
        pip_res = subprocess.run(
            [py_target, "-m", "pip", "install", "-e", ".[dev,web]"],
            cwd=str(CODE_DIR),
            capture_output=True,
            text=True,
            check=False,
        )
        if pip_res.returncode != 0:
            print(f"[ERROR] Dependency installation failed:\n{pip_res.stderr.strip() or pip_res.stdout.strip()}")
            raise RuntimeError("Failed to install required dependencies into the environment.")
        print("[+] Dependencies successfully installed.")

    return py_target


def check_port_available(port: int, host: str = "127.0.0.1") -> tuple[bool, str]:
    """Check if a TCP port is free on host. Returns (is_free, detail_message)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.6)
        res = s.connect_ex((host, port))
        if res == 0:
            # Port is occupied. Probe if it's an existing SentinelFuzz instance
            is_sentinelfuzz = False
            for probe_url in [f"http://{host}:{port}/health", f"http://{host}:{port}/api/system/info"]:
                try:
                    req = urllib.request.Request(probe_url, headers={"User-Agent": "SentinelFuzz-PortCheck"})
                    with urllib.request.urlopen(req, timeout=1.0) as resp:
                        if resp.status == 200:
                            is_sentinelfuzz = True
                            break
                except Exception:
                    pass

            if is_sentinelfuzz:
                return False, f"Port {port} is occupied by an existing SentinelFuzz process."
            return False, f"Port {port} is occupied by another application or process."
        return True, "Port is available."


def wait_for_url(url: str, timeout_sec: float = 20.0, step: float = 0.5) -> bool:
    """Poll endpoint until it returns HTTP 200 or timeout expires."""
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "SentinelFuzz-Launcher"})
            with urllib.request.urlopen(req, timeout=1.5) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(step)
    return False


def read_recent_logs(log_path: Path, max_lines: int = 25) -> str:
    """Read the trailing lines of a log file for diagnostic display."""
    if not log_path.exists():
        return "(no log file generated)"
    try:
        content = log_path.read_text(encoding="utf-8", errors="replace")
        lines = content.strip().splitlines()
        if not lines:
            return "(log file is empty)"
        return "\n".join(lines[-max_lines:])
    except Exception as e:
        return f"(failed to read log: {e})"


def open_browser(url: str) -> bool:
    """Open default browser with multi-tier fallback: WMI -> CMD -> webbrowser -> manual URL."""
    print(f"[*] Opening browser to: {url}")

    # Tier 1: Windows WMI Create Process (guaranteed interactive desktop)
    if sys.platform == "win32":
        try:
            ps_cmd = (
                f"Invoke-CimMethod -ClassName Win32_Process -MethodName Create "
                f"-Arguments @{{CommandLine = 'cmd.exe /c start {url}'}}"
            )
            res = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                check=False,
                timeout=5.0,
            )
            if res.returncode == 0 and ("ReturnValue = 0" in res.stdout or "ProcessId" in res.stdout):
                return True
        except Exception as e:
            print(f"[!] WMI browser launch notice: {e}, falling back to command line start...")

        # Tier 2: Windows cmd.exe /c start
        try:
            res = subprocess.run(["cmd.exe", "/c", "start", url], capture_output=True, check=False, timeout=5.0)
            if res.returncode == 0:
                return True
        except Exception:
            pass

    # Tier 3: Python standard library webbrowser module
    try:
        import webbrowser
        if webbrowser.open(url):
            return True
    except Exception:
        pass

    # Tier 4: Fallback diagnostic message
    print("\n" + "!" * 66)
    print("  [!] Notice: Could not automatically pop up a browser window.")
    print(f"  [*] Please open your browser manually and visit: {url}")
    print("!" * 66 + "\n")
    return False


def kill_proc_tree(proc: subprocess.Popen) -> None:
    """Kill process and all its child processes cleanly."""
    if proc.poll() is not None:
        return
    try:
        if sys.platform == "win32":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        else:
            proc.terminate()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                proc.kill()
    except Exception:
        pass


def main() -> None:
    print("=" * 66)
    print("      SentinelFuzz Automated Web & Target System Launcher")
    print("=" * 66)

    # 1. Environment bootstrap & check
    try:
        python_exe = ensure_environment()
    except Exception as e:
        print(f"\n[FATAL] Environment setup failed: {e}")
        sys.exit(1)

    print(f"[*] Python interpreter : {short_path(python_exe)}")
    print(f"[*] Working directory  : {short_path(CODE_DIR)}")

    # 2. Port conflict verification
    print("\n[*] Probing required network ports...")
    free_8001, msg_8001 = check_port_available(8001)
    if not free_8001:
        print(f"\n[ERROR] Port 8001 conflict: {msg_8001}")
        print("Please terminate the conflicting process or free port 8001 before starting.")
        sys.exit(1)

    free_8000, msg_8000 = check_port_available(8000)
    if not free_8000:
        print(f"\n[ERROR] Port 8000 conflict: {msg_8000}")
        print("Please terminate the conflicting process or free port 8000 before starting.")
        sys.exit(1)

    print("[+] Port 8000 (Web Dashboard) and Port 8001 (Todo API) are free.")

    env = os.environ.copy()
    env["PYTHONPATH"] = str(CODE_DIR)

    todo_log_path = CODE_DIR / ".launcher_todo.log"
    web_log_path = CODE_DIR / ".launcher_web.log"

    todo_log_f = open(todo_log_path, "w", encoding="utf-8", errors="replace")
    web_log_f = open(web_log_path, "w", encoding="utf-8", errors="replace")

    procs = []

    try:
        print("\n[1/3] Starting vulnerable Todo REST API on http://127.0.0.1:8001 ...")
        todo_cmd = [python_exe, "-m", "vulnerable_targets.todo_api.server", "--host", "127.0.0.1", "--port", "8001"]
        todo_proc = subprocess.Popen(
            todo_cmd,
            cwd=str(CODE_DIR),
            env=env,
            stdout=todo_log_f,
            stderr=subprocess.STDOUT,
        )
        procs.append(("Todo API", todo_proc, todo_log_path))

        print("[2/3] Starting SentinelFuzz Web Service on http://127.0.0.1:8000 ...")
        web_cmd = [
            python_exe,
            "-m",
            "uvicorn",
            "sentinelfuzz.web.app:app",
            "--host",
            "127.0.0.1",
            "--port",
            "8000",
            "--log-level",
            "warning",
        ]
        web_proc = subprocess.Popen(
            web_cmd,
            cwd=str(CODE_DIR),
            env=env,
            stdout=web_log_f,
            stderr=subprocess.STDOUT,
        )
        procs.append(("SentinelFuzz Web", web_proc, web_log_path))

        print("\n[*] Performing automated health checks...")
        todo_ok = wait_for_url("http://127.0.0.1:8001/health", timeout_sec=15.0)
        if not todo_ok:
            print("\n" + "=" * 66)
            print("[ERROR] Todo REST API failed to become healthy within timeout.")
            todo_log_f.flush()
            print("Recent service logs:")
            print(read_recent_logs(todo_log_path))
            print("=" * 66)
            sys.exit(1)

        web_ok = wait_for_url("http://127.0.0.1:8000/api/system/info", timeout_sec=15.0)
        if not web_ok:
            print("\n" + "=" * 66)
            print("[ERROR] SentinelFuzz Web service failed to become healthy within timeout.")
            web_log_f.flush()
            print("Recent service logs:")
            print(read_recent_logs(web_log_path))
            print("=" * 66)
            sys.exit(1)

        print("[+] [HEALTHY] Todo REST API is listening on http://127.0.0.1:8001")
        print("[+] [HEALTHY] SentinelFuzz Web is listening on http://127.0.0.1:8000")

        print("\n[3/3] Opening user interactive dashboard...")
        open_browser("http://127.0.0.1:8000/")

        print("\n" + "=" * 66)
        print("  SentinelFuzz is running successfully in Web mode.")
        print("  - Web Dashboard : http://127.0.0.1:8000")
        print("  - Todo REST API : http://127.0.0.1:8001")
        print("  - Logs          : .launcher_todo.log, .launcher_web.log")
        print("  - To safely exit and stop all services, press Ctrl+C or Enter.")
        print("=" * 66 + "\n")

        try:
            input("Press [Enter] to stop SentinelFuzz...\n")
        except EOFError:
            while True:
                time.sleep(1)

    except KeyboardInterrupt:
        print("\n[*] Stopping SentinelFuzz services...")
    finally:
        print("[*] Gracefully terminating background processes...")
        for name, proc, _ in reversed(procs):
            print(f"[*] Terminating {name} (PID: {proc.pid})...")
            kill_proc_tree(proc)
        todo_log_f.close()
        web_log_f.close()
        print("[+] All SentinelFuzz processes terminated cleanly. Exiting.")


if __name__ == "__main__":
    main()
