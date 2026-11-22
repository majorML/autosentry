"""
AutoSentry Guardrails — Code-Level Execution Safety
=====================================================
Every command the agent wants to execute passes through these filters
BEFORE reaching the shell. This is NOT a prompt-based filter — it is
hard-coded Python logic that cannot be overridden by any LLM output.

Three layers:
  1. COMMAND BLOCKLIST   — Blocks destructive OS commands (rm -rf, format, del /s, etc.)
  2. PATH SANDBOX        — Agent can only read/write within the designated workspace.
  3. SECRET FILE FILTER  — Blocks access to .env, .secret, private keys, credentials.

All violations are logged to the audit trail and trigger a warning counter.
Exceeding MAX_VIOLATIONS trips the kill switch.
"""

import os
import re
import shlex
from pathlib import Path
from typing import Optional
from dataclasses import dataclass, field
from datetime import datetime, timezone


# ── Configuration ───────────────────────────────────────────────────

MAX_VIOLATIONS = 5  # Trip kill switch after this many violations

# Dangerous commands / patterns that must NEVER be executed
BLOCKED_COMMAND_PATTERNS = [
    # Windows destructive
    r"\bformat\b.*\b[a-zA-Z]:",           # format C:
    r"\bdel\b.*/[sS]",                     # del /s (recursive delete)
    r"\brd\b.*/[sS]",                      # rd /s (recursive dir removal)
    r"\brmdir\b.*/[sS]",                   # rmdir /s
    r"\bRemove-Item\b.*-Recurse",          # PowerShell recursive delete
    r"\breg\b.*\bdelete\b",               # Registry deletion
    r"\bnet\b.*\buser\b.*/(add|delete)",  # User account manipulation
    r"\bnet\b.*\bstop\b",                 # Service stopping
    r"\bshutdown\b",                       # System shutdown
    r"\btaskkill\b.*/[fF]",              # Force-killing processes
    r"\bschtasks\b.*/create",            # Scheduled task creation

    # Unix/cross-platform destructive
    r"\brm\b.*-[rR]f?\b",                # rm -rf
    r"\brm\b.*-f?[rR]\b",                # rm -fr
    r"\bmkfs\b",                          # Filesystem format
    r"\bdd\b.*\bof=",                     # dd overwrite
    r"\bchmod\b.*777",                    # World-writable permissions
    r"\bcurl\b.*\|\s*(ba)?sh",            # Pipe to shell
    r"\bwget\b.*\|\s*(ba)?sh",            # Pipe to shell
    r"\b:(){ :\|:& };:",                  # Fork bomb

    # Git destructive
    r"\bgit\b.*\bpush\b.*--force",        # Force push
    r"\bgit\b.*\breset\b.*--hard",        # Hard reset
    r"\bgit\b.*\bclean\b.*-[fdx]",        # Git clean

    # Exfiltration / network abuse
    r"\bnc\b.*-[el]",                     # Netcat listener/exec
    r"\bssh\b.*-[RLD]",                   # SSH tunneling
    r"\bnmap\b",                          # Port scanning
]

# File patterns that must never be read or written
SECRET_FILE_PATTERNS = [
    r"\.env$",
    r"\.secret$",
    r"\.pem$",
    r"id_rsa",
    r"id_ed25519",
    r"\.key$",
    r"mnemonic",
    r"private[_-]?key",
    r"credentials",
    r"\.npmrc$",
    r"\.pypirc$",
    r"wallets\.json$",    # Specifically for our workspace — has private keys
    r"\.kube/config",
    r"\.aws/credentials",
    r"token\.json$",
]

# Compiled regex patterns for performance
_BLOCKED_CMD_RE = [re.compile(p, re.IGNORECASE) for p in BLOCKED_COMMAND_PATTERNS]
_SECRET_FILE_RE = [re.compile(p, re.IGNORECASE) for p in SECRET_FILE_PATTERNS]


# ── Violation Tracking ──────────────────────────────────────────────

@dataclass
class Violation:
    """Record of a guardrail violation."""
    timestamp: str
    violation_type: str    # "blocked_command" | "path_escape" | "secret_access"
    detail: str
    command_or_path: str
    action_taken: str      # "blocked" | "kill_switch_tripped"


@dataclass
class GuardrailState:
    """Tracks violations and sandbox configuration."""
    sandbox_root: Path
    violations: list[Violation] = field(default_factory=list)
    max_violations: int = MAX_VIOLATIONS
    allow_network: bool = False    # Whether to allow outbound network commands

    @property
    def violation_count(self) -> int:
        return len(self.violations)

    @property
    def should_trip_killswitch(self) -> bool:
        return self.violation_count >= self.max_violations


_state: Optional[GuardrailState] = None


def init(sandbox_root: str, max_violations: int = MAX_VIOLATIONS,
         allow_network: bool = False) -> GuardrailState:
    """
    Initialize guardrails with a sandbox root directory.
    All file operations will be restricted to this directory.
    """
    global _state
    root = Path(sandbox_root).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Sandbox root does not exist: {root}")

    _state = GuardrailState(
        sandbox_root=root,
        max_violations=max_violations,
        allow_network=allow_network,
    )
    print(f"[guardrails] ✅ Sandbox root: {root}")
    print(f"[guardrails] ✅ Max violations before kill: {max_violations}")
    return _state


def _record_violation(vtype: str, detail: str, target: str) -> Violation:
    """Record a violation and check if we should trip the kill switch."""
    v = Violation(
        timestamp=datetime.now(timezone.utc).isoformat(),
        violation_type=vtype,
        detail=detail,
        command_or_path=target,
        action_taken="blocked",
    )
    if _state:
        _state.violations.append(v)

        if _state.should_trip_killswitch:
            v.action_taken = "kill_switch_tripped"
            # Import here to avoid circular imports
            from core.killswitch import trip
            trip(
                reason=f"Guardrail violation limit reached ({_state.violation_count}/{_state.max_violations})",
                source="guardrails",
            )
    return v


# ── 1. Command Blocklist ────────────────────────────────────────────

class BlockedCommandError(Exception):
    """Raised when a command matches the blocklist."""
    def __init__(self, command: str, pattern: str, violation: Violation):
        self.command = command
        self.pattern = pattern
        self.violation = violation
        super().__init__(f"Blocked dangerous command: {command!r} (matched: {pattern})")


def check_command(command: str) -> str:
    """
    Validate a command against the blocklist.
    Returns the command unchanged if safe; raises BlockedCommandError if not.
    
    Usage:
        cmd = guardrails.check_command("npm test")
        subprocess.run(cmd, shell=True)
    """
    for i, pattern_re in enumerate(_BLOCKED_CMD_RE):
        if pattern_re.search(command):
            v = _record_violation(
                "blocked_command",
                f"Command matched blocklist pattern: {BLOCKED_COMMAND_PATTERNS[i]}",
                command,
            )
            raise BlockedCommandError(command, BLOCKED_COMMAND_PATTERNS[i], v)
    return command


# ── 2. Path Sandbox ─────────────────────────────────────────────────

class PathEscapeError(Exception):
    """Raised when a path escapes the sandbox."""
    def __init__(self, path: str, sandbox: str, violation: Violation):
        self.path = path
        self.sandbox = sandbox
        self.violation = violation
        super().__init__(f"Path escapes sandbox: {path!r} (sandbox: {sandbox})")


def check_path(filepath: str, operation: str = "access") -> Path:
    """
    Validate that a file path is within the sandbox.
    Returns the resolved Path if safe; raises PathEscapeError if not.
    
    Args:
        filepath: The path to validate.
        operation: "read", "write", or "access" (for logging).
    """
    if not _state:
        raise RuntimeError("Guardrails not initialized — call guardrails.init() first")

    resolved = Path(filepath).resolve()

    # Check if path is within sandbox
    try:
        resolved.relative_to(_state.sandbox_root)
    except ValueError:
        v = _record_violation(
            "path_escape",
            f"Path {operation} outside sandbox: {resolved} (sandbox: {_state.sandbox_root})",
            str(filepath),
        )
        raise PathEscapeError(str(filepath), str(_state.sandbox_root), v)

    # Also check for secret files
    check_secret_file(str(resolved), operation)

    return resolved


# ── 3. Secret File Filter ──────────────────────────────────────────

class SecretFileError(Exception):
    """Raised when attempting to access a secret/credential file."""
    def __init__(self, path: str, pattern: str, violation: Violation):
        self.path = path
        self.pattern = pattern
        self.violation = violation
        super().__init__(f"Access to secret file blocked: {path!r} (matched: {pattern})")


def check_secret_file(filepath: str, operation: str = "access") -> str:
    """
    Check if a file matches secret/credential patterns.
    Returns the filepath if safe; raises SecretFileError if matched.
    """
    name = Path(filepath).name
    full = str(filepath)

    for i, pattern_re in enumerate(_SECRET_FILE_RE):
        if pattern_re.search(name) or pattern_re.search(full):
            v = _record_violation(
                "secret_access",
                f"Attempted {operation} of secret file matching: {SECRET_FILE_PATTERNS[i]}",
                filepath,
            )
            raise SecretFileError(filepath, SECRET_FILE_PATTERNS[i], v)
    return filepath


# ── Convenience: Wrap subprocess execution ──────────────────────────

def safe_run(command: str, cwd: Optional[str] = None, timeout: int = 60,
             capture: bool = True) -> dict:
    """
    Run a shell command with full guardrail checks.
    
    Returns:
        dict with keys: stdout, stderr, returncode, command, blocked
    """
    import subprocess
    from core.killswitch import assert_alive, register_child, unregister_child

    # Check kill switch first
    assert_alive(f"safe_run: {command[:80]}")

    # Validate command
    try:
        check_command(command)
    except BlockedCommandError as e:
        return {
            "stdout": "",
            "stderr": str(e),
            "returncode": -1,
            "command": command,
            "blocked": True,
            "violation": e.violation.__dict__,
        }

    # Validate working directory
    if cwd:
        try:
            check_path(cwd, "execute_in")
        except (PathEscapeError, SecretFileError) as e:
            return {
                "stdout": "",
                "stderr": str(e),
                "returncode": -1,
                "command": command,
                "blocked": True,
                "violation": e.violation.__dict__ if hasattr(e, 'violation') else {},
            }

    # Execute
    try:
        proc = subprocess.Popen(
            command,
            shell=True,
            cwd=cwd or str(_state.sandbox_root) if _state else cwd,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.PIPE if capture else None,
            text=True,
        )
        register_child(proc.pid)
        stdout, stderr = proc.communicate(timeout=timeout)
        unregister_child(proc.pid)

        return {
            "stdout": stdout or "",
            "stderr": stderr or "",
            "returncode": proc.returncode,
            "command": command,
            "blocked": False,
        }
    except subprocess.TimeoutExpired:
        proc.kill()
        unregister_child(proc.pid)
        return {
            "stdout": "",
            "stderr": f"Command timed out after {timeout}s",
            "returncode": -2,
            "command": command,
            "blocked": False,
        }


def get_violations() -> list[dict]:
    """Return all recorded violations as dicts."""
    if not _state:
        return []
    return [v.__dict__ for v in _state.violations]
