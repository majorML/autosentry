#!/usr/bin/env python3
"""
AutoSentry — Autonomous Developer Workflow Agent
==================================================
Main CLI entrypoint.

Usage:
    python run_sentry.py <repo_path> [options]
    
Examples:
    python run_sentry.py ./my-project
    python run_sentry.py ./my-project --test-cmd "pytest" --watch-interval 60
    python run_sentry.py ./my-project --webhook-port 9191

Kill the agent:
    1. Create a file called .killswitch in the autosentry directory
    2. POST to http://127.0.0.1:9191/kill
    3. Ctrl+C
    4. It auto-kills after 2 min without heartbeat (dead-man watchdog)
"""

import os
import sys
import argparse
from pathlib import Path

# Ensure the project root is on the path
sys.path.insert(0, str(Path(__file__).parent))

from core.killswitch import start_all as start_killswitch, on_trip, heartbeat
from core.guardrails import init as init_guardrails
from core.circuit_breaker import CircuitBreaker, CircuitBreakerConfig
from core.crypto_audit import AuditTrail
from core.agent import SentryAgent, AgentConfig
from monitor.dashboard import Dashboard


def main():
    parser = argparse.ArgumentParser(
        description="AutoSentry — Autonomous Developer Workflow Agent",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("repo", help="Path to the repository to monitor")
    parser.add_argument("--test-cmd", default="npm test",
                       help="Test command to run (default: 'npm test')")
    parser.add_argument("--lint-cmd", default="npm run lint",
                       help="Lint command to run (default: 'npm run lint')")
    parser.add_argument("--build-cmd", default="npm run build",
                       help="Build command to run (default: 'npm run build')")
    parser.add_argument("--watch-interval", type=float, default=30.0,
                       help="Seconds between repo checks (default: 30)")
    parser.add_argument("--max-actions", type=int, default=200,
                       help="Max actions per session (default: 200)")
    parser.add_argument("--max-tokens", type=int, default=500000,
                       help="Max estimated tokens per session (default: 500000)")
    parser.add_argument("--max-time", type=float, default=3600,
                       help="Max session time in seconds (default: 3600)")
    parser.add_argument("--webhook-port", type=int, default=9191,
                       help="Kill switch webhook port (default: 9191)")
    parser.add_argument("--watchdog-timeout", type=float, default=120,
                       help="Dead-man watchdog timeout in seconds (default: 120)")
    parser.add_argument("--no-auto-fix", action="store_true",
                       help="Disable automatic fix attempts")
    parser.add_argument("--no-dashboard", action="store_true",
                       help="Disable the live monitoring dashboard")

    args = parser.parse_args()

    # Validate repo path
    repo_path = Path(args.repo).resolve()
    if not repo_path.exists():
        print(f"Error: Repository path does not exist: {repo_path}")
        sys.exit(1)

    print(f"\n{'='*60}")
    print(f"  AutoSentry v0.1.0")
    print(f"  Autonomous Developer Workflow Agent")
    print(f"{'='*60}")
    print(f"  Repo:     {repo_path}")
    print(f"  Tests:    {args.test_cmd}")
    print(f"  Webhook:  http://127.0.0.1:{args.webhook_port}/kill")
    print(f"  Sentinel: .killswitch (create this file to emergency stop)")
    print(f"{'='*60}\n")

    # ── 1. Start Kill Switch (all three mechanisms) ──
    ks = start_killswitch(
        webhook_port=args.webhook_port,
        watchdog_timeout=args.watchdog_timeout,
    )

    # ── 2. Initialize Guardrails ──
    init_guardrails(str(repo_path))

    # ── 3. Set up Circuit Breaker ──
    cb_config = CircuitBreakerConfig(
        max_actions_per_session=args.max_actions,
        max_tokens_per_session=args.max_tokens,
        max_session_seconds=args.max_time,
    )
    circuit_breaker = CircuitBreaker(cb_config)

    # ── 4. Set up Audit Trail ──
    audit = AuditTrail(trace_dir=str(Path(__file__).parent / "traces"))

    # ── 5. Set up Dashboard ──
    dashboard = None
    if not args.no_dashboard:
        dashboard = Dashboard(refresh_interval=3.0)

    # Register kill switch callback to stop dashboard
    def on_kill(record):
        if dashboard:
            dashboard.stop()
        audit.export_verification_bundle()
        print("\n[main] Kill switch tripped — audit trail exported.")

    on_trip(on_kill)

    # ── 6. Create and Start Agent ──
    agent_config = AgentConfig(
        repo_path=str(repo_path),
        test_command=args.test_cmd,
        lint_command=args.lint_cmd,
        build_command=args.build_cmd,
        watch_interval=args.watch_interval,
        auto_fix=not args.no_auto_fix,
    )

    agent = SentryAgent(
        config=agent_config,
        circuit_breaker=circuit_breaker,
        audit_trail=audit,
    )

    if dashboard:
        dashboard.start()

    # Run the agent
    summary = agent.start()

    # Final verification
    print("\n[main] Verifying audit trail...")
    verification = audit.verify_trail()
    if verification.get("valid"):
        print(f"[main] [OK] Audit trail verified: {verification['total_entries']} entries, "
              f"all signatures valid ({audit.get_summary()['crypto_backend']})")
    else:
        print(f"[main] [WARN] Audit verification issues: {verification.get('errors', [])}")

    return summary


if __name__ == "__main__":
    main()
