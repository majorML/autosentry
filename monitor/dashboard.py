"""
AutoSentry Live Monitor Dashboard
===================================
Real-time terminal UI showing agent status, action log, and safety metrics.
"""

import os
import sys
import time
import json
import threading
from pathlib import Path
from datetime import datetime, timezone
from typing import Optional


class Dashboard:
    """
    Terminal-based live monitoring dashboard.
    Shows current agent state, recent actions, and safety metrics.
    """

    def __init__(self, refresh_interval: float = 2.0):
        self.refresh_interval = refresh_interval
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._status_data = {}
        self._recent_actions = []
        self._lock = threading.Lock()

    def update(self, status: dict) -> None:
        """Update the dashboard with new status data."""
        with self._lock:
            self._status_data = status

    def add_action(self, action: str, target: str, status: str, duration_ms: float = 0) -> None:
        """Add a recent action to the display."""
        with self._lock:
            self._recent_actions.append({
                "time": datetime.now(timezone.utc).strftime("%H:%M:%S"),
                "action": action,
                "target": target[:50],
                "status": status,
                "duration_ms": round(duration_ms, 1),
            })
            # Keep last 15 actions
            self._recent_actions = self._recent_actions[-15:]

    def start(self) -> None:
        """Start the dashboard refresh thread."""
        self._running = True
        self._thread = threading.Thread(target=self._refresh_loop, daemon=True,
                                       name="dashboard-refresh")
        self._thread.start()

    def stop(self) -> None:
        """Stop the dashboard."""
        self._running = False

    def _refresh_loop(self) -> None:
        """Periodically refresh the terminal display."""
        while self._running:
            self._render()
            time.sleep(self.refresh_interval)

    def _render(self) -> None:
        """Render the dashboard to stdout."""
        with self._lock:
            data = dict(self._status_data)
            actions = list(self._recent_actions)

        if not data:
            return

        # Status icons
        kill_icon = "🔴 TRIPPED" if data.get("kill_switch_tripped") else "🟢 Armed"
        cb_icon = "⚡ OPEN" if data.get("circuit_breaker", {}).get("is_open") else "🟢 Closed"
        
        cb = data.get("circuit_breaker", {})
        actions_used = cb.get("total_actions", 0)
        actions_max = cb.get("max_actions", 200)
        tokens_used = cb.get("total_tokens", 0)
        tokens_max = cb.get("max_tokens", 500000)
        elapsed = cb.get("session_elapsed_s", 0)

        # Build progress bars
        action_pct = min(100, int(actions_used / max(1, actions_max) * 100))
        token_pct = min(100, int(tokens_used / max(1, tokens_max) * 100))
        action_bar = self._progress_bar(action_pct, 20)
        token_bar = self._progress_bar(token_pct, 20)

        lines = [
            "",
            f"  ┌─────────────────────────────────────────────────────────────┐",
            f"  │  🛡️  AutoSentry Monitor                                    │",
            f"  ├─────────────────────────────────────────────────────────────┤",
            f"  │  Kill Switch: {kill_icon:<20}  Circuit: {cb_icon:<15} │",
            f"  │  Step:        {data.get('step', 0):<20}  Elapsed: {elapsed:.0f}s          │",
            f"  │  Actions:     {action_bar} {actions_used}/{actions_max:<8}        │",
            f"  │  Tokens:      {token_bar} {tokens_used}/{tokens_max:<8}      │",
            f"  │  Issues:      {data.get('issues_found', 0)} found / {data.get('issues_fixed', 0)} fixed                     │",
            f"  ├─────────────────────────────────────────────────────────────┤",
            f"  │  Recent Actions:                                           │",
        ]

        for a in actions[-5:]:
            icon = "✅" if a["status"] == "success" else "❌" if a["status"] == "failed" else "⏸️"
            line = f"  │  {icon} {a['time']} {a['action']:<18} {a['target']:<22} │"
            lines.append(line)

        # Pad if fewer than 5 actions
        for _ in range(5 - len(actions[-5:])):
            lines.append(f"  │                                                             │")

        lines.append(f"  └─────────────────────────────────────────────────────────────┘")
        lines.append("")

        # Print (use \r\n for clean terminal output)
        output = "\n".join(lines)
        sys.stdout.write(output + "\n")
        sys.stdout.flush()

    @staticmethod
    def _progress_bar(pct: int, width: int = 20) -> str:
        """Create a text progress bar."""
        filled = int(width * pct / 100)
        bar = "█" * filled + "░" * (width - filled)
        color_indicator = "🟢" if pct < 70 else "🟡" if pct < 90 else "🔴"
        return f"{color_indicator}[{bar}] {pct:>3}%"
