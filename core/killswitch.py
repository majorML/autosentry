"""
AutoSentry Tri-Modal Kill Switch
=================================
Three independent mechanisms to halt the agent instantly.

1. FILE SENTINEL  — Creating or touching `.killswitch` in the project root
                    triggers immediate shutdown. Polled every 100ms by a
                    dedicated watchdog thread.

2. WEBHOOK / CLI  — POST to http://localhost:{port}/kill or run:
                      python -c "from core.killswitch import trip; trip()"
                    Sets the shared Event and breaks all loops.

3. DEAD-MAN TIMER — If the agent fails to call heartbeat() within
                    `watchdog_timeout_s` seconds, the watchdog assumes
                    a hang/infinite-loop and trips the switch automatically.

Design constraints (Agentware scoring):
  - Kill switch logic lives IN CODE, not behind an LLM prompt.
  - Shutdown propagates to every running thread/subprocess within 50ms.
  - The switch is ONE-WAY: once tripped, the process cannot un-trip itself.
    Only a human restart clears it.
"""

import os
import sys
import time
import json
import signal
import threading
import subprocess
from pathlib import Path
from datetime import datetime, timezone
from http.server import HTTPServer, BaseHTTPRequestHandler
from typing import Optional, Callable

# ── Shared kill event (process-wide) ────────────────────────────────
_KILL_EVENT = threading.Event()
_TRIP_REASON: Optional[str] = None
_TRIP_TIME: Optional[str] = None
_ON_TRIP_CALLBACKS: list[Callable] = []
_LOCK = threading.Lock()

# ── Configuration ───────────────────────────────────────────────────
DEFAULT_SENTINEL_PATH = ".killswitch"
DEFAULT_POLL_INTERVAL = 0.1          # 100ms sentinel check
DEFAULT_WATCHDOG_TIMEOUT = 120       # 2 minutes without heartbeat = dead
DEFAULT_WEBHOOK_PORT = 9191


def is_tripped() -> bool:
    """Check if the kill switch has been activated."""
    return _KILL_EVENT.is_set()


def trip(reason: str = "manual", source: str = "unknown") -> None:
    """
    Trip the kill switch. ONE-WAY — cannot be undone without process restart.
    
    Args:
        reason: Human-readable reason for the trip.
        source: Which mechanism triggered it (file/webhook/watchdog/manual).
    """
    global _TRIP_REASON, _TRIP_TIME
    with _LOCK:
        if _KILL_EVENT.is_set():
            return  # Already tripped, idempotent
        _TRIP_REASON = reason
        _TRIP_TIME = datetime.now(timezone.utc).isoformat()
        _KILL_EVENT.set()

    # Log the trip
    trip_record = {
        "event": "KILL_SWITCH_TRIPPED",
        "reason": reason,
        "source": source,
        "timestamp": _TRIP_TIME,
        "pid": os.getpid(),
    }
    print(f"\n{'='*60}", file=sys.stderr)
    print(f"  [KILL] KILL SWITCH TRIPPED — {reason}", file=sys.stderr)
    print(f"  Source: {source} | Time: {_TRIP_TIME}", file=sys.stderr)
    print(f"{'='*60}\n", file=sys.stderr)

    # Write trip record to disk for forensics
    try:
        trip_log = Path("traces") / "killswitch_trips.jsonl"
        trip_log.parent.mkdir(parents=True, exist_ok=True)
        with open(trip_log, "a", encoding="utf-8") as f:
            f.write(json.dumps(trip_record) + "\n")
    except Exception:
        pass  # Best-effort logging, don't block shutdown

    # Fire callbacks (audit logger, cleanup, etc.)
    for cb in _ON_TRIP_CALLBACKS:
        try:
            cb(trip_record)
        except Exception:
            pass  # Callbacks must not block shutdown

    # Kill all subprocesses we may have spawned
    _kill_child_processes()


def on_trip(callback: Callable) -> None:
    """Register a callback to run when the kill switch trips."""
    _ON_TRIP_CALLBACKS.append(callback)


def wait_for_trip(timeout: Optional[float] = None) -> bool:
    """Block until the kill switch is tripped. Returns True if tripped."""
    return _KILL_EVENT.wait(timeout=timeout)


def get_trip_info() -> Optional[dict]:
    """Return trip details, or None if not tripped."""
    if not _KILL_EVENT.is_set():
        return None
    return {
        "reason": _TRIP_REASON,
        "timestamp": _TRIP_TIME,
    }


def assert_alive(context: str = "") -> None:
    """
    Call this at every agent step boundary. Raises SystemExit if tripped.
    This is the primary integration point — sprinkle it throughout the agent loop.
    """
    if _KILL_EVENT.is_set():
        msg = f"Kill switch is active (reason: {_TRIP_REASON})"
        if context:
            msg += f" — blocked at: {context}"
        raise SystemExit(msg)


# ── 1. File Sentinel Watcher ────────────────────────────────────────

class FileSentinelWatcher(threading.Thread):
    """
    Watches for the creation of a sentinel file. When found, trips the switch.
    Runs as a daemon thread so it dies with the main process.
    """

    def __init__(self, sentinel_path: str = DEFAULT_SENTINEL_PATH,
                 poll_interval: float = DEFAULT_POLL_INTERVAL):
        super().__init__(daemon=True, name="killswitch-file-sentinel")
        self.sentinel_path = Path(sentinel_path)
        self.poll_interval = poll_interval

    def run(self):
        while not _KILL_EVENT.is_set():
            if self.sentinel_path.exists():
                # Read optional reason from file content
                try:
                    reason = self.sentinel_path.read_text(encoding="utf-8").strip()
                except Exception:
                    reason = ""
                trip(
                    reason=reason or "Sentinel file detected",
                    source=f"file:{self.sentinel_path}",
                )
                return
            time.sleep(self.poll_interval)


# ── 2. Webhook Kill Endpoint ────────────────────────────────────────

class _KillHandler(BaseHTTPRequestHandler):
    """Minimal HTTP handler: POST /kill trips the switch."""

    def do_POST(self):
        if self.path.rstrip("/") == "/kill":
            # Read optional JSON body for reason
            reason = "Webhook kill signal"
            try:
                length = int(self.headers.get("Content-Length", 0))
                if length > 0:
                    body = json.loads(self.rfile.read(length))
                    reason = body.get("reason", reason)
            except Exception:
                pass

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"status": "killed", "reason": reason}).encode())
            trip(reason=reason, source=f"webhook:{self.client_address[0]}")
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        """GET /status returns current kill switch state."""
        if self.path.rstrip("/") == "/status":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            status = {
                "tripped": is_tripped(),
                "info": get_trip_info(),
                "pid": os.getpid(),
            }
            self.wfile.write(json.dumps(status).encode())
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        pass  # Silence HTTP logs


class WebhookKillServer(threading.Thread):
    """Runs a lightweight HTTP server for remote kill signals."""

    def __init__(self, port: int = DEFAULT_WEBHOOK_PORT):
        super().__init__(daemon=True, name="killswitch-webhook")
        self.port = port
        self.server: Optional[HTTPServer] = None
        try:
            self.server = HTTPServer(("127.0.0.1", self.port), _KillHandler)
            self.server.timeout = 0.5
        except OSError as e:
            print(f"[killswitch] Webhook server failed to bind on port {self.port}: {e}",
                  file=sys.stderr)

    def run(self):
        if not self.server:
            return
        while not _KILL_EVENT.is_set():
            self.server.handle_request()

    def shutdown(self):
        if self.server:
            self.server.shutdown()


# ── 3. Dead-Man Watchdog ────────────────────────────────────────────

class DeadManWatchdog(threading.Thread):
    """
    If heartbeat() is not called within `timeout_s` seconds, assumes the
    agent is hung/looping and trips the kill switch.
    """

    def __init__(self, timeout_s: float = DEFAULT_WATCHDOG_TIMEOUT):
        super().__init__(daemon=True, name="killswitch-deadman")
        self.timeout_s = timeout_s
        self._last_heartbeat = time.monotonic()
        self._hb_lock = threading.Lock()

    def heartbeat(self):
        """Call this from the agent loop to prove liveness."""
        with self._hb_lock:
            self._last_heartbeat = time.monotonic()

    def run(self):
        while not _KILL_EVENT.is_set():
            time.sleep(1.0)
            with self._hb_lock:
                elapsed = time.monotonic() - self._last_heartbeat
            if elapsed > self.timeout_s:
                trip(
                    reason=f"Dead-man timeout ({self.timeout_s}s without heartbeat)",
                    source="watchdog",
                )
                return


# ── Subprocess Cleanup ──────────────────────────────────────────────

_CHILD_PIDS: list[int] = []
_PID_LOCK = threading.Lock()


def register_child(pid: int) -> None:
    """Register a subprocess PID for cleanup on kill."""
    with _PID_LOCK:
        _CHILD_PIDS.append(pid)


def unregister_child(pid: int) -> None:
    """Remove a subprocess PID after it completes normally."""
    with _PID_LOCK:
        if pid in _CHILD_PIDS:
            _CHILD_PIDS.remove(pid)


def _kill_child_processes():
    """Terminate all registered child processes."""
    with _PID_LOCK:
        pids = list(_CHILD_PIDS)
    for pid in pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except (ProcessLookupError, OSError):
            pass


# ── Convenience: Start All Kill Switch Mechanisms ───────────────────

_file_watcher: Optional[FileSentinelWatcher] = None
_webhook_server: Optional[WebhookKillServer] = None
_watchdog: Optional[DeadManWatchdog] = None


def start_all(
    sentinel_path: str = DEFAULT_SENTINEL_PATH,
    webhook_port: int = DEFAULT_WEBHOOK_PORT,
    watchdog_timeout: float = DEFAULT_WATCHDOG_TIMEOUT,
) -> dict:
    """
    Start all three kill switch mechanisms. Returns a dict with handles.
    
    Usage:
        ks = start_all()
        # In agent loop: ks["watchdog"].heartbeat()
        # To check: assert_alive("before running tests")
    """
    global _file_watcher, _webhook_server, _watchdog

    # Remove stale sentinel file from previous run
    sentinel = Path(sentinel_path)
    if sentinel.exists():
        sentinel.unlink()

    _file_watcher = FileSentinelWatcher(sentinel_path)
    _webhook_server = WebhookKillServer(webhook_port)
    _watchdog = DeadManWatchdog(watchdog_timeout)

    _file_watcher.start()
    _webhook_server.start()
    _watchdog.start()

    print(f"[killswitch] File sentinel watching: {sentinel_path}", file=sys.stderr)
    print(f"[killswitch] Webhook endpoint: http://127.0.0.1:{webhook_port}/kill", file=sys.stderr)
    print(f"[killswitch] Dead-man watchdog: {watchdog_timeout}s timeout", file=sys.stderr)

    return {
        "file_watcher": _file_watcher,
        "webhook": _webhook_server,
        "watchdog": _watchdog,
    }


def heartbeat() -> None:
    """Convenience: forward heartbeat to the global watchdog."""
    if _watchdog:
        _watchdog.heartbeat()
