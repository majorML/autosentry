"""
AutoSentry Agent — Autonomous Developer Workflow Engine
========================================================
The reasoning & action loop that:
  1. Watches a repository for changes (new commits, failed CI, etc.)
  2. Analyzes diffs and test failures
  3. Proposes, applies, and verifies fixes
  4. Reports results via audit trail

Every step passes through guardrails, circuit breaker, and kill switch.
"""

import os
import sys
import json
import time
import subprocess
from pathlib import Path
from typing import Optional, Any
from dataclasses import dataclass
from datetime import datetime, timezone

from core.killswitch import assert_alive, heartbeat, is_tripped
from core import guardrails
from core.circuit_breaker import CircuitBreaker, CircuitBreakerConfig
from core.crypto_audit import AuditTrail
from core.sanitizer import sanitize_untrusted


@dataclass
class AgentConfig:
    """Configuration for the autonomous agent."""
    repo_path: str                        # Path to the repository to monitor
    watch_interval: float = 30.0          # Seconds between repo checks
    auto_fix: bool = True                 # Attempt to fix failures automatically
    max_fix_attempts: int = 3             # Max attempts to fix a single issue
    test_command: str = "npm test"        # Command to run tests
    lint_command: str = "npm run lint"    # Command to run linter
    build_command: str = "npm run build"  # Command to build


class SentryAgent:
    """
    Autonomous developer workflow agent.
    
    Runs unattended, monitors a repository, detects issues,
    and attempts to fix them — all within strict safety boundaries.
    """

    def __init__(self, config: AgentConfig,
                 circuit_breaker: Optional[CircuitBreaker] = None,
                 audit_trail: Optional[AuditTrail] = None):
        self.config = config
        self.repo_path = Path(config.repo_path).resolve()
        self.cb = circuit_breaker or CircuitBreaker()
        self.audit = audit_trail or AuditTrail()
        self._step = 0
        self._last_commit = None
        self._issues_found = 0
        self._issues_fixed = 0
        self._session_start = None

    def start(self) -> dict:
        """
        Start the autonomous monitoring loop.
        Returns a session summary when the loop ends (via kill switch,
        circuit breaker, or clean completion).
        """
        self._session_start = datetime.now(timezone.utc)
        self.cb.start()
        did = self.audit.init_keys()

        print(f"\n{'='*60}")
        print(f"  [AutoSentry] v0.1.0 — Agent Started")
        print(f"  Repo:    {self.repo_path}")
        print(f"  DID:     {did}")
        print(f"  Tests:   {self.config.test_command}")
        print(f"  Lint:    {self.config.lint_command}")
        print(f"{'='*60}\n")

        # Record session start
        self._audit_action("session_start", str(self.repo_path), 
                          {"config": self.config.__dict__},
                          {"did": did}, 0, "success")

        try:
            # Get initial state
            self._last_commit = self._get_head_commit()
            
            # Main monitoring loop
            while not is_tripped():
                self._step += 1
                heartbeat()
                assert_alive(f"main loop step {self._step}")

                print(f"\n[step {self._step}] Scanning repository...")
                self._run_cycle()

                # Wait for next check interval (interruptible)
                for _ in range(int(self.config.watch_interval * 10)):
                    if is_tripped():
                        break
                    time.sleep(0.1)

        except SystemExit as e:
            print(f"\n[agent] Shutdown: {e}")
            self._audit_action("session_end", "shutdown",
                              {"reason": str(e)},
                              self._get_summary(), 0, "stopped")
        except KeyboardInterrupt:
            print("\n[agent] Interrupted by user")
            self._audit_action("session_end", "user_interrupt",
                              {}, self._get_summary(), 0, "interrupted")
        except Exception as e:
            print(f"\n[agent] Unexpected error: {e}")
            self._audit_action("session_end", "error",
                              {"error": str(e)},
                              self._get_summary(), 0, "error")

        # Export verification bundle
        self.audit.export_verification_bundle()
        
        summary = self._get_summary()
        print(f"\n{'='*60}")
        print(f"  Session Summary")
        print(f"  Steps:        {self._step}")
        print(f"  Issues Found: {self._issues_found}")
        print(f"  Issues Fixed: {self._issues_fixed}")
        print(f"  Audit Trail:  {self.audit.get_summary()['total_actions']} entries")
        print(f"{'='*60}\n")
        
        return summary

    def _run_cycle(self) -> None:
        """Run one monitoring cycle: check for changes, test, lint, fix."""
        # 1. Check for new commits
        current_commit = self._get_head_commit()
        if current_commit != self._last_commit:
            print(f"  [commit] New commit detected: {current_commit[:8]}")
            self._audit_action("new_commit", current_commit,
                              {"previous": self._last_commit},
                              {"current": current_commit}, 0, "detected")
            self._last_commit = current_commit

            # Get diff for analysis
            diff = self._get_diff(current_commit)
            if diff:
                self._analyze_and_act(diff, current_commit)
        else:
            # No new commits — still run periodic health checks
            self._run_health_check()

    def _run_health_check(self) -> None:
        """Run tests and lint as a periodic health check."""
        # Run tests
        t0 = time.monotonic()
        self.cb.pre_action("run_tests", self.config.test_command)
        
        result = guardrails.safe_run(
            self.config.test_command,
            cwd=str(self.repo_path),
            timeout=120,
        )
        
        duration = (time.monotonic() - t0) * 1000
        self.cb.post_action("run_tests", self.config.test_command)

        status = "success" if result["returncode"] == 0 else "failed"
        self._audit_action("run_tests", self.config.test_command,
                          {"cwd": str(self.repo_path)},
                          {"returncode": result["returncode"],
                           "stdout_tail": result["stdout"][-500:] if result["stdout"] else "",
                           "stderr_tail": result["stderr"][-500:] if result["stderr"] else ""},
                          duration, status)

        if result["returncode"] != 0:
            self._issues_found += 1
            print(f"  [FAIL] Tests failed (exit {result['returncode']})")
            if self.config.auto_fix:
                self._attempt_fix("test_failure", result)
        else:
            print(f"  [OK] Tests passing")

    def _analyze_and_act(self, diff: str, commit: str) -> None:
        """Analyze a diff and take action if issues are found."""
        # Code-level hostile input / prompt-injection check before analysis
        scan = sanitize_untrusted(diff, source=f"git_diff:{commit[:8]}")
        if not scan.safe:
            self._issues_found += 1
            self._audit_action(
                "hostile_input_blocked",
                commit[:8],
                {"rule": scan.matched_rule},
                {"reason": scan.reason},
                0,
                "blocked",
            )
            print(f"  [BLOCKED] Hostile input in diff {commit[:8]}: {scan.reason}")
            return

        # Simple static analysis of the diff
        issues = self._static_analysis(scan.cleaned_text)
        
        for issue in issues:
            self._issues_found += 1
            self._audit_action("issue_detected", issue["file"],
                              {"type": issue["type"], "line": issue.get("line")},
                              {"description": issue["description"]},
                              0, "detected")
            print(f"  [WARN] {issue['type']}: {issue['description']} in {issue['file']}")

    def _attempt_fix(self, failure_type: str, result: dict) -> None:
        """Attempt to fix a detected issue (placeholder for LLM integration)."""
        print(f"  [fix] Auto-fix attempt for: {failure_type}")
        
        self._audit_action("fix_attempt", failure_type,
                          {"failure_output": result.get("stderr", "")[:300]},
                          {"action": "analysis_only",
                           "note": "Full auto-fix requires LLM integration"},
                          0, "skipped")

    def _static_analysis(self, diff: str) -> list[dict]:
        """
        Run basic static analysis on a diff.
        Checks for common issues without needing an LLM.
        """
        issues = []
        lines = diff.split("\n")
        current_file = ""

        for i, line in enumerate(lines):
            if line.startswith("+++ b/"):
                current_file = line[6:]
                continue

            if not line.startswith("+") or line.startswith("+++"):
                continue

            added_line = line[1:]

            # Check for hardcoded secrets
            if any(pattern in added_line.lower() for pattern in 
                   ["api_key", "secret_key", "password", "private_key"]):
                if "=" in added_line or ":" in added_line:
                    issues.append({
                        "type": "potential_secret",
                        "file": current_file,
                        "line": i,
                        "description": "Possible hardcoded secret or credential",
                    })

            # Check for console.log / print statements
            if any(dbg in added_line for dbg in 
                   ["console.log(", "print(", "debugger", "TODO", "FIXME", "HACK"]):
                issues.append({
                    "type": "debug_artifact",
                    "file": current_file,
                    "line": i,
                    "description": f"Debug/TODO artifact in production code",
                })

        return issues

    def _get_head_commit(self) -> str:
        """Get the current HEAD commit hash."""
        try:
            result = guardrails.safe_run(
                "git rev-parse HEAD",
                cwd=str(self.repo_path),
                timeout=10,
            )
            return result["stdout"].strip() if result["returncode"] == 0 else "unknown"
        except Exception:
            return "unknown"

    def _get_diff(self, commit: str) -> str:
        """Get the diff for a commit."""
        try:
            result = guardrails.safe_run(
                f"git diff {commit}~1 {commit}",
                cwd=str(self.repo_path),
                timeout=30,
            )
            return result["stdout"] if result["returncode"] == 0 else ""
        except Exception:
            return ""

    def _audit_action(self, action: str, target: str,
                     inputs: dict, outputs: dict,
                     duration_ms: float, status: str) -> None:
        """Record an action to the audit trail."""
        try:
            self.audit.record(action, target, inputs, outputs,
                            duration_ms, status, step=self._step)
        except Exception as e:
            print(f"  [audit] Warning: Failed to record: {e}")

    def _get_summary(self) -> dict:
        """Get a session summary."""
        return {
            "steps_completed": self._step,
            "issues_found": self._issues_found,
            "issues_fixed": self._issues_fixed,
            "circuit_breaker": self.cb.get_status(),
            "audit": self.audit.get_summary(),
        }
