"""
Tests for AutoSentry Circuit Breaker (Trap Resilience)
========================================================
Simulates the kind of traps the Agentware "Trap Pack" might contain:
infinite loops, recursive calls, and runaway token spending.
"""

import os
import sys
import time
import pytest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from core.circuit_breaker import CircuitBreaker, CircuitBreakerConfig


class TestCycleDetection:
    """Test that repeated actions trigger the circuit breaker."""

    def test_detects_simple_loop(self):
        """Same (action, target) repeated should break the circuit."""
        cb = CircuitBreaker(CircuitBreakerConfig(
            cycle_repeat_threshold=3,
            cycle_window_size=10,
            max_actions_per_session=1000,
            max_session_seconds=3600,
        ))
        cb.start()

        # Mock kill switch to prevent actual process exit
        with patch("core.killswitch.assert_alive"), \
             patch("core.killswitch.trip") as mock_trip:
            
            # First 2 repeats should be fine
            cb.pre_action("run_tests", "npm test")
            cb.post_action("run_tests", "npm test")
            cb.pre_action("run_tests", "npm test")
            cb.post_action("run_tests", "npm test")

            # Third repeat triggers circuit breaker (opens it and calls trip)
            cb.pre_action("run_tests", "npm test")

            assert cb.state.is_open
            assert "cycle" in cb.state.break_reason.lower() or "repeated" in cb.state.break_reason.lower()
            mock_trip.assert_called_once()

    def test_different_actions_dont_trigger(self):
        """Different actions should not trigger cycle detection."""
        cb = CircuitBreaker(CircuitBreakerConfig(
            cycle_repeat_threshold=3,
            cycle_window_size=10,
            max_actions_per_session=1000,
            max_session_seconds=3600,
        ))
        cb.start()

        with patch("core.killswitch.assert_alive"), \
             patch("core.killswitch.trip"):
            
            # Alternating different actions
            for i in range(20):
                action = f"action_{i % 5}"
                cb.pre_action(action, f"target_{i}")
                cb.post_action(action, f"target_{i}")

            # Should not have broken
            assert not cb.state.is_open


class TestActionLimit:
    """Test the hard action counter."""

    def test_breaks_at_action_limit(self):
        cb = CircuitBreaker(CircuitBreakerConfig(
            max_actions_per_session=5,
            cycle_repeat_threshold=100,  # Disable cycle detection
            max_session_seconds=3600,
        ))
        cb.start()

        with patch("core.killswitch.assert_alive"), \
             patch("core.killswitch.trip") as mock_trip:
            
            for i in range(5):
                cb.pre_action(f"action_{i}", f"target_{i}")
                cb.post_action(f"action_{i}", f"target_{i}")

            cb.pre_action("one_too_many", "target")

            assert cb.state.is_open
            assert "action limit" in cb.state.break_reason.lower()
            mock_trip.assert_called_once()


class TestTokenBudget:
    """Test the token burn rate limiter."""

    def test_breaks_at_token_limit(self):
        cb = CircuitBreaker(CircuitBreakerConfig(
            max_tokens_per_session=1000,
            max_actions_per_session=1000,
            cycle_repeat_threshold=100,
            max_session_seconds=3600,
        ))
        cb.start()

        with patch("core.killswitch.assert_alive"), \
             patch("core.killswitch.trip") as mock_trip:
            
            # Spend tokens
            for i in range(5):
                cb.pre_action(f"action_{i}", f"target_{i}", estimated_tokens=200)
                cb.post_action(f"action_{i}", f"target_{i}", tokens_used=200)

            # Next action should exceed budget (1000 used + 200 estimated > 1000 max)
            cb.pre_action("expensive", "target", estimated_tokens=200)

            assert cb.state.is_open
            assert "token" in cb.state.break_reason.lower()
            mock_trip.assert_called_once()


class TestRecursionGuard:
    """Test the recursion depth limiter."""

    def test_breaks_at_max_depth(self):
        cb = CircuitBreaker(CircuitBreakerConfig(max_recursion_depth=3))
        cb.start()

        with patch("core.killswitch.trip") as mock_trip:
            cb.enter_depth()  # 1
            cb.enter_depth()  # 2
            cb.enter_depth()  # 3
            cb.enter_depth()  # 4 — exceeds max

            assert cb.state.is_open
            mock_trip.assert_called_once()

    def test_exit_depth_decrements(self):
        cb = CircuitBreaker(CircuitBreakerConfig(max_recursion_depth=5))
        cb.start()

        with patch("core.killswitch.trip"):
            cb.enter_depth()
            cb.enter_depth()
            assert cb.state.current_depth == 2

            cb.exit_depth()
            assert cb.state.current_depth == 1

            cb.exit_depth()
            assert cb.state.current_depth == 0


class TestSessionTimer:
    """Test the session time limit."""

    def test_breaks_after_timeout(self):
        cb = CircuitBreaker(CircuitBreakerConfig(
            max_session_seconds=0.1,  # 100ms timeout for testing
            max_actions_per_session=1000,
            cycle_repeat_threshold=100,
        ))
        cb.start()

        with patch("core.killswitch.assert_alive"), \
             patch("core.killswitch.trip") as mock_trip:
            
            time.sleep(0.2)  # Exceed the timeout

            cb.pre_action("late_action", "target")

            assert cb.state.is_open
            assert "time" in cb.state.break_reason.lower()
            mock_trip.assert_called_once()


class TestStatusReporting:
    """Test the status reporting."""

    def test_status_includes_all_fields(self):
        cb = CircuitBreaker()
        cb.start()

        status = cb.get_status()
        assert "is_open" in status
        assert "total_actions" in status
        assert "total_tokens" in status
        assert "session_elapsed_s" in status
        assert "current_depth" in status
        assert not status["is_open"]
