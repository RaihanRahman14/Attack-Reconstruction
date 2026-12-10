"""Set up, start and stop the Attack Mapping app with one command.

    python run.py setup                    first time only: Python venv + npm packages
    python run.py                          start the API (port 8000) and the UI (port 5173)
    python run.py --case cases/ws01-demo   ... on a case exported from Wazuh
    python run.py stop                     stop it from any terminal

Ctrl+C in the terminal where it runs also stops both servers. Uses only the standard library,
so it runs with any Python 3.11+ on the machine (the backend itself runs in backend/.venv).
"""

from __future__ import annotations

import argparse
import logging
import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BACKEND = ROOT / "backend"
FRONTEND = ROOT / "frontend"
STATE_DIR = ROOT / ".run"  # git-ignored
PID_FILE = STATE_DIR / "run.pid"  # exists while a launcher is running
STOP_FILE = STATE_DIR / "stop"  # `python run.py stop` creates it; the launcher then shuts down

API_PORT = 8000
WEB_PORT = 5173
URL = f"http://localhost:{WEB_PORT}"

IS_WINDOWS = os.name == "nt"
VENV_PYTHON = BACKEND / ".venv" / ("Scripts/python.exe" if IS_WINDOWS else "bin/python")
VITE = FRONTEND / "node_modules" / "vite" / "bin" / "vite.js"

STARTUP_TIMEOUT_S = 60
STOP_TIMEOUT_S = 20

log = logging.getLogger("run")
_print_lock = threading.Lock()


def main(argv: list[str] | None = None) -> int:
    """Run one launcher command.

    Args:
        argv: Command-line arguments (default: sys.argv[1:]).

    Returns:
        Process exit code: 0 on success, 1 on an error the message explains.
    """
    parser = argparse.ArgumentParser(description="Set up, start and stop Attack Mapping.")
    parser.add_argument("command", nargs="?", default="start", choices=["start", "stop", "setup"],
                        help="start (default), stop, or setup (first-time install)")
    parser.add_argument("--case", type=Path,
                        help="case folder from the Wazuh export (archives.json, alerts.json); "
                             "default: the built-in demo case")
    args = parser.parse_args(argv)
    if args.case and args.command != "start":
        parser.error("--case only works when starting the app")

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # server output may hold non-ASCII symbols
    logging.basicConfig(level=logging.INFO, format="[run] %(message)s", stream=sys.stdout)

    if args.command == "setup":
        return _setup()
    if args.command == "stop":
        return _stop()
    return _start(args.case)


# --- start -----------------------------------------------------------------------------------

def _start(case: Path | None) -> int:
    node = shutil.which("node")
    if not VENV_PYTHON.exists() or not VITE.exists() or node is None:
        log.error("First-time setup is needed. Run:  python run.py setup")
        return 1
    for port, name in ((API_PORT, "API"), (WEB_PORT, "UI")):
        if _port_in_use(port):
            log.error("Port %d (%s) is already in use. If the app is already running, stop it "
                      "with:  python run.py stop  (otherwise close the program using that port)",
                      port, name)
            return 1
    try:
        api_env = _api_env(case)
    except ValueError as error:
        log.error("%s", error)
        return 1

    STATE_DIR.mkdir(exist_ok=True)
    STOP_FILE.unlink(missing_ok=True)
    PID_FILE.write_text(str(os.getpid()), encoding="utf-8")
    servers: dict[str, subprocess.Popen[str]] = {}
    exit_code = 0
    try:
        servers["api"] = _launch("api", [str(VENV_PYTHON), "-m", "uvicorn", "app.api.main:app",
                                         "--port", str(API_PORT)], BACKEND, api_env)
        servers["web"] = _launch("web", [node, str(VITE), "--port", str(WEB_PORT),
                                         "--strictPort"], FRONTEND, dict(os.environ))
        exit_code = _supervise(servers)
    except KeyboardInterrupt:
        pass
    finally:
        log.info("Stopping...")
        for proc in servers.values():
            _terminate(proc)
        PID_FILE.unlink(missing_ok=True)
        STOP_FILE.unlink(missing_ok=True)
        log.info("Stopped.")
    return exit_code


def _api_env(case: Path | None) -> dict[str, str]:
    env = dict(os.environ, PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8")
    if case is None:
        log.info("Using the built-in demo case.")
        return env
    folder = case if case.is_dir() else ROOT / case
    archives = folder / "archives.json"
    if not archives.is_file():
        raise ValueError(f"No archives.json in {case} (expected a folder made by the Wazuh export)")
    alerts = folder / "alerts.json"
    env["AM_CASE_FILE"] = str(archives.resolve())
    env["AM_ALERTS_FILE"] = str(alerts.resolve()) if alerts.is_file() else ""
    log.info("Using case %s", folder.resolve())
    return env


def _launch(name: str, command: list[str], cwd: Path, env: dict[str, str]) -> subprocess.Popen[str]:
    """Start one server in its own process group, with its output prefixed by `name`."""
    group: dict[str, object] = (
        {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if IS_WINDOWS
        else {"start_new_session": True}
    )
    proc = subprocess.Popen(  # noqa: S603 - fixed command, no shell
        command, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace", bufsize=1,
        **group,
    )
    threading.Thread(target=_relay_output, args=(name, proc), daemon=True).start()
    return proc


def _relay_output(name: str, proc: subprocess.Popen[str]) -> None:
    assert proc.stdout is not None
    for line in proc.stdout:
        with _print_lock:
            sys.stdout.write(f"[{name}] {line}")
            sys.stdout.flush()


def _supervise(servers: dict[str, subprocess.Popen[str]]) -> int:
    """Wait until both servers listen, then until Ctrl+C, a stop request or a server exits."""
    deadline = time.monotonic() + STARTUP_TIMEOUT_S
    ready = False
    while True:
        for name, proc in servers.items():
            if proc.poll() is not None:
                log.error("The %s server stopped unexpectedly (exit code %s); see its output "
                          "above.", name, proc.returncode)
                return 1
        if STOP_FILE.exists():
            return 0
        if not ready and _port_in_use(API_PORT) and _port_in_use(WEB_PORT):
            ready = True
            log.info("Attack Mapping is running: open %s", URL)
            log.info("To stop: press Ctrl+C here, or run  python run.py stop  in another terminal.")
        elif not ready and time.monotonic() > deadline:
            log.error("The servers did not start within %d s.", STARTUP_TIMEOUT_S)
            return 1
        time.sleep(0.3)


def _terminate(proc: subprocess.Popen[str]) -> None:
    """Stop a server and everything it started."""
    if proc.poll() is not None:
        return
    if IS_WINDOWS:
        subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                       capture_output=True, check=False)
    else:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


# --- stop ------------------------------------------------------------------------------------

def _stop() -> int:
    if not PID_FILE.exists():
        log.info("Nothing to stop: the app is not running from  python run.py.")
        return 0
    if not _port_in_use(API_PORT) and not _port_in_use(WEB_PORT):
        # Its terminal was closed: the servers went with it, only the state file is left.
        PID_FILE.unlink(missing_ok=True)
        log.info("Nothing to stop: the app had already stopped.")
        return 0
    STOP_FILE.touch()
    deadline = time.monotonic() + STOP_TIMEOUT_S
    while PID_FILE.exists() and time.monotonic() < deadline:
        time.sleep(0.3)
    if PID_FILE.exists():
        log.error("The app did not stop within %d s. Press Ctrl+C in its terminal or close "
                  "that terminal.", STOP_TIMEOUT_S)
        STOP_FILE.unlink(missing_ok=True)
        return 1
    log.info("Stopped.")
    return 0


# --- setup -----------------------------------------------------------------------------------

def _setup() -> int:
    if sys.version_info < (3, 11):
        log.error("Python 3.11 or newer is needed (this is %s).", sys.version.split()[0])
        return 1
    npm = shutil.which("npm")
    if npm is None or shutil.which("node") is None:
        log.error("Node.js is not installed (needs 20.19+ or 22.12+): https://nodejs.org")
        return 1
    steps: list[tuple[str, list[str], Path]] = []
    if not VENV_PYTHON.exists():
        steps.append(("Creating the Python virtual environment (backend/.venv)",
                      [sys.executable, "-m", "venv", ".venv"], BACKEND))
    steps += [
        ("Installing backend packages", [str(VENV_PYTHON), "-m", "pip", "install", "-e", ".[dev]"],
         BACKEND),
        ("Installing frontend packages", [npm, "install"], FRONTEND),
    ]
    for title, command, cwd in steps:
        log.info("%s...", title)
        result = subprocess.run(command, cwd=cwd, check=False)  # noqa: S603 - fixed command
        if result.returncode != 0:
            log.error("Setup failed while %s (exit code %d).", title.lower(), result.returncode)
            return 1
    log.info("Setup done. Start the app with:  python run.py")
    return 0


# --- helpers ---------------------------------------------------------------------------------

def _port_in_use(port: int) -> bool:
    # Vite listens on ::1 on Windows, uvicorn on 127.0.0.1: check both.
    for host in ("127.0.0.1", "::1"):
        try:
            with socket.create_connection((host, port), timeout=0.3):
                return True
        except OSError:
            continue
    return False


if __name__ == "__main__":
    sys.exit(main())
