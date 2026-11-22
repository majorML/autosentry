"""
AutoSentry Circuit Breaker — Anti-Loop & Cost Protection
=========================================================
Prevents the agent from getting stuck in infinite loops, burning through
API tokens, or running indefinitely. Four protection mechanisms:

1. CYCLE DETECTION    — Tracks recent (action, target) pairs. If the same
                        pair repeats N times in a window, the circuit breaks.
2. TOKEN BURN LIMITER — Caps total estimated token spend per session.
3. ACTION COUNTER     — Hard cap on total actions per session.
4. SESSION TIMER      — Maximum wall-clock time per session.

When a circuit breaks, it trips the kill switch with a clear reason.
"""

import time
import threading
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional


@dataclass
class CircuitBreakerConfig:
    """Configuration for the circuit breaker."""
    # Cycle detection
    cycle_window_size: int = 20          # Look at last N actions
    cycle_repeat_threshold: int = 4      # Same (action, target) this many times = loop

    # Token burn limit (estimated)
    max_tokens_per_session: int = 500_000  # ~$5 worth at typical API pricing
    
    # Action counter
    max_actions_per_session: int = 200     # Hard ceiling on total actions
    
    # Session timer
    max_session_seconds: float = 3600.0    # 1 hour max per run

    # Recursion depth
    max_recursion_depth: int = 10          # Nested agent calls


@dataclass
class CircuitBreakerState:
    """Live state of the circuit breaker."""
    config: CircuitBreakerConfig
    action_history: deque = field(default_factory=lambda: deque(maxlen=100))
    total_actions: int = 0
    total_tokens: int = 0
    session_start: float = 0.0
    current_depth: int = 0
    is_open: bool = False       # True = circuit is BROKEN (halted)
    break_reason: str = ""


class CircuitBreaker:
    """
    Monitors agent activity and breaks the circuit (trips kill switch)
    when anomalous patterns are detected.
    
    Usage:
        cb = CircuitBreaker()
        cb.start()
        
        # Before each action:
        cb.pre_action("run_command", "npm test", estimated_tokens=150)
        
        # After each action:
        cb.post_action("run_command", "npm test", tokens_used=142)
    """

    def __init__(self, config: Optional[CircuitBreakerConfig] = None):
        self.config = config or CircuitBreakerConfig()
        self.state = CircuitBreakerState(
            config=self.config,
            action_history=deque(maxlen=self.config.cycle_window_size * 2),
        )
        self._lock = threading.Lock()

    def start(self) -> None:
        """Mark the start of a session."""
        self.state.session_start = time.monotonic()
        self.state.is_open = False
        print(f"[circuit-breaker] ✅ Armed — max {self.config.max_actions_per_session} actions, "
              f"{self.config.max_session_seconds}s timeout, "
              f"{self.config.max_tokens_per_session} token budget")

    def pre_action(self, action: str, target: str,
                   estimated_tokens: int = 0) -> None:
        """
        Call BEFORE every agent action. Checks all circuit conditions.
        Raises SystemExit if the circuit is broken.
        """
        from core.killswitch import assert_alive, trip

        # Check kill switch first
        assert_alive(f"circuit-breaker pre: {action}")

        with self._lock:
            if self.state.is_open:
                raise SystemExit(f"Circuit breaker is OPEN: {self.state.break_reason}")

            # 1. Session timer check
            elapsed = time.monotonic() - self.state.session_start
            if elapsed > self.config.max_session_seconds:
                self._break(
                    f"Session time limit exceeded ({elapsed:.0f}s > {self.config.max_session_seconds}s)",
                    trip_kill=True,
                )

            # 2. Action counter check
            if self.state.total_actions >= self.config.max_actions_per_session:
                self._break(
                    f"Action limit exceeded ({self.state.total_actions} >= {self.config.max_actions_per_session})",
                    trip_kill=True,
                )

            # 3. Token budget check
            projected = self.state.total_tokens + estimated_tokens
            if projected > self.config.max_tokens_per_session:
                self._break(
                    f"Token budget exceeded ({projected} > {self.config.max_tokens_per_session})",
                    trip_kill=True,
                )

            # 4. Cycle detection
            action_key = (action, target)
            self.state.action_history.append(action_key)
            
            # Count recent occurrences of this exact (action, target) pair
            recent = list(self.state.action_history)[-self.config.cycle_window_size:]
            repeat_count = recent.count(action_key)
            
            if repeat_count >= self.config.cycle_repeat_threshold:
                self._break(
                    f"Cycle detected: ({action}, {target}) repeated "
                    f"{repeat_count}x in last {len(recent)} actions",
                    trip_kill=True,
                )

    def post_action(self, action: str, target: str,
                    tokens_used: int = 0) -> None:
        """Call AFTER every agent action to update counters."""
        with self._lock:
            self.state.total_actions += 1
            self.state.total_tokens += tokens_used

    def enter_depth(self) -> int:
        """Call when entering a nested/recursive agent call."""
        with self._lock:
            self.state.current_depth += 1
            if self.state.current_depth > self.config.max_recursion_depth:
                self._break(
                    f"Recursion depth exceeded ({self.state.current_depth} > "
                    f"{self.config.max_recursion_depth})",
                    trip_kill=True,
                )
            return self.state.current_depth

    def exit_depth(self) -> int:
        """Call when exiting a nested/recursive agent call."""
        with self._lock:
            self.state.current_depth = max(0, self.state.current_depth - 1)
            return self.state.current_depth

    def get_status(self) -> dict:
        """Return current circuit breaker status."""
        with self._lock:
            elapsed = time.monotonic() - self.state.session_start if self.state.session_start else 0
            return {
                "is_open": self.state.is_open,
                "break_reason": self.state.break_reason,
                "total_actions": self.state.total_actions,
                "max_actions": self.config.max_actions_per_session,
                "total_tokens": self.state.total_tokens,
                "max_tokens": self.config.max_tokens_per_session,
                "session_elapsed_s": round(elapsed, 1),
                "max_session_s": self.config.max_session_seconds,
                "current_depth": self.state.current_depth,
                "max_depth": self.config.max_recursion_depth,
                "recent_actions": len(self.state.action_history),
            }

    def _break(self, reason: str, trip_kill: bool = True) -> None:
        """Open the circuit (halt the agent)."""
        self.state.is_open = True
        self.state.break_reason = reason
        print(f"\n[circuit-breaker] ⚡ CIRCUIT OPEN: {reason}")

        if trip_kill:
            from core.killswitch import trip
            trip(reason=reason, source="circuit_breaker")
