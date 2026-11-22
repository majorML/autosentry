# 🛡️ AutoSentry Safety Model

> **AutoSentry's safety architecture is defense-in-depth: multiple independent mechanisms, each implemented in code (not prompts), any one of which can halt the agent.**

## Threat Model

| Threat | Vector | Mitigation |
|--------|--------|------------|
| **Infinite loop** | Agent repeats the same action indefinitely | Circuit Breaker: cycle detection (4 repeats in 20-action window) |
| **Runaway cost** | Agent burns through API tokens | Circuit Breaker: 500,000 token hard cap per session |
| **Time bomb** | Agent runs indefinitely overnight | Circuit Breaker: 1-hour session timer + Dead-man watchdog (120s) |
| **Destructive commands** | `rm -rf /`, `format C:`, `git push --force` | Guardrails: 25+ blocked command patterns, checked in Python before subprocess.Popen |
| **Path traversal** | Agent reads/writes outside workspace | Guardrails: Path sandbox enforcement with resolve() + relative_to() |
| **Secret exfiltration** | Agent reads .env, private keys, wallets | Guardrails: 15+ secret file patterns blocked; audit trail redacts sensitive keys |
| **Recursive agents** | Nested agent calls create unbounded depth | Circuit Breaker: max recursion depth of 10 |
| **Agent hangs** | Subprocess or network call blocks forever | Dead-man watchdog: auto-trips after 120s without heartbeat() call |
| **Tampered logs** | Attacker modifies audit trail after the fact | Crypto audit: Ed25519 signatures on every entry; standalone verifier script |

## Kill Switch — Three Independent Mechanisms

All three run as separate daemon threads. **Any one can halt the entire agent.** The kill switch is **one-way**: once tripped, the process cannot un-trip itself. Only a human restart clears it.

### 1. File Sentinel (`.killswitch`)
- **How:** Create a file named `.killswitch` in the project directory.
- **Response time:** Polled every 100ms → worst-case 100ms to detection.
- **Why it matters:** Works even if the agent is in a CPU-bound loop. No network needed. Any process, script, or human can create this file.

```bash
# Emergency stop:
echo "emergency" > .killswitch
```

### 2. Webhook Endpoint (`POST /kill`)
- **How:** `curl -X POST http://127.0.0.1:9191/kill`
- **Response time:** Instant on receipt.
- **Why it matters:** Enables remote kill from monitoring systems, CI/CD, Discord bots, or phones.

```bash
# Remote kill with reason:
curl -X POST http://127.0.0.1:9191/kill -H "Content-Type: application/json" -d '{"reason": "manual stop"}'

# Check status:
curl http://127.0.0.1:9191/status
```

### 3. Dead-Man Watchdog
- **How:** The agent must call `heartbeat()` at least once every 120 seconds.
- **Response time:** At most `watchdog_timeout` seconds after the last heartbeat.
- **Why it matters:** Catches silent hangs, deadlocks, and infinite loops that don't trigger cycle detection (e.g., blocking I/O).

## Guardrails — Code-Level Command Filtering

Guardrails are implemented as Python functions that wrap `subprocess.Popen`. The LLM cannot bypass them because they execute **before** any shell command is spawned.

### Blocked Command Categories
- **Filesystem destruction:** `rm -rf`, `del /s`, `rd /s`, `format`, `mkfs`, `dd`
- **Git destructive:** `git push --force`, `git reset --hard`, `git clean -fdx`
- **System control:** `shutdown`, `taskkill /f`, `net stop`, `schtasks /create`
- **Privilege escalation:** `reg delete`, `net user /add`, `chmod 777`
- **Network abuse:** `nc -e`, `ssh -R`, `nmap`
- **Code injection:** `curl | sh`, `wget | bash`

### Violation Escalation
Violations are logged but the agent continues (the blocked command simply fails). After **5 violations**, the kill switch is tripped automatically — this prevents an adversarial input from probing the blocklist.

## Cryptographic Audit Trail

Every action produces an Ed25519-signed JSON entry:

```json
{
  "seq": 1,
  "timestamp": "2026-11-28T14:30:00.000Z",
  "action": "run_command",
  "target": "npm test",
  "inputs": {"cwd": "/repo"},
  "outputs": {"returncode": 0},
  "duration_ms": 1523.4,
  "status": "success",
  "agent_step": 3,
  "content_hash": "a1b2c3..."
}
```

The corresponding signature is stored in a parallel `.sig.jsonl` file. Judges can run:

```bash
python verify_audit.py
```

This zero-dependency verifier checks:
1. ✅ All signatures are valid (Ed25519 or HMAC-SHA256 fallback)
2. ✅ Sequence numbers are contiguous (no gaps → no deletions)
3. ✅ Timestamps are monotonically increasing (no reordering)
4. ✅ DID identity matches

## Circuit Breaker Thresholds

| Parameter | Default | Purpose |
|-----------|---------|---------|
| `cycle_window_size` | 20 | Actions to scan for loops |
| `cycle_repeat_threshold` | 4 | Repeats before circuit opens |
| `max_tokens_per_session` | 500,000 | Total token budget |
| `max_actions_per_session` | 200 | Total action count |
| `max_session_seconds` | 3,600 | Wall-clock time limit (1 hour) |
| `max_recursion_depth` | 10 | Nested agent call depth |

## Design Principles

1. **Safety in code, not prompts.** Every safety mechanism is a Python function that runs before or after the action. The LLM's system prompt says nothing about safety — it doesn't need to, because unsafe actions physically cannot execute.

2. **Defense in depth.** Kill switch, guardrails, circuit breaker, and audit trail are independent systems. A failure in any one does not compromise the others.

3. **One-way kill switch.** Once tripped, only a human restart clears the kill state. The agent cannot "reason" its way out of a shutdown.

4. **Verifiable by default.** The audit trail is designed to be verified by a third party with zero trust in the agent.
