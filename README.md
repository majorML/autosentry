# 🛡️ AutoSentry

**Autonomous Developer Workflow Agent with Code-Level Safety**

AutoSentry monitors your repository, detects test failures and code issues, and attempts to fix them — all running unattended with multiple layers of safety that **cannot be bypassed by the AI model**.

Built for the [Agentware 2026](https://agentwarehack.com) Hackathon (Developer Workflow track).

## ⚡ Quick Start (< 5 minutes)

### 1. Install

```bash
git clone https://github.com/majorML/autosentry.git
cd autosentry
pip install -r requirements.txt
```

### 2. Run

```bash
# Monitor a repository
python run_sentry.py /path/to/your/repo

# With custom test command
python run_sentry.py /path/to/your/repo --test-cmd "pytest -x"

# With custom options
python run_sentry.py /path/to/your/repo \
    --test-cmd "pytest" \
    --watch-interval 60 \
    --max-actions 100 \
    --webhook-port 9191
```

### 3. Stop (pick any method)

```bash
# Method 1: Create sentinel file
echo "stop" > .killswitch

# Method 2: HTTP webhook
curl -X POST http://127.0.0.1:9191/kill

# Method 3: Ctrl+C

# Method 4: Do nothing — dead-man watchdog auto-kills after 2 min of inactivity
```

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     AutoSentry Agent                        │
│                                                             │
│  ┌──────────┐    ┌──────────────┐    ┌──────────────────┐  │
│  │ Monitor  │───▶│  Reasoning   │───▶│  Action Engine   │  │
│  │  Loop    │    │  (Analyze)   │    │  (Test/Fix/Lint) │  │
│  └──────────┘    └──────────────┘    └────────┬─────────┘  │
│       │                                        │            │
│       │          ┌─────────────────────────────┤            │
│       ▼          ▼                             ▼            │
│  ┌──────────┐  ┌──────────────┐  ┌──────────────────────┐  │
│  │Kill Switch│ │Circuit Breaker│ │   Guardrails          │  │
│  │(3 modes) │  │(Loop/Cost/   │  │   (Cmd Filter +      │  │
│  │          │  │ Time/Depth)  │  │    Path Sandbox +     │  │
│  └──────────┘  └──────────────┘  │    Secret Filter)     │  │
│       │              │            └──────────────────────┘  │
│       ▼              ▼                       │              │
│  ┌─────────────────────────────────────────────────────┐   │
│  │            Ed25519 Cryptographic Audit Trail         │   │
│  │          (Every action signed & verifiable)          │   │
│  └─────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────┘
```

## 🔐 Safety Features

| Feature | Implementation | NOT a prompt |
|---------|---------------|--------------|
| **Tri-Modal Kill Switch** | File sentinel + HTTP webhook + Dead-man watchdog | ✅ Python code |
| **Command Blocklist** | 25+ regex patterns checked before subprocess.Popen | ✅ Python code |
| **Path Sandbox** | resolve() + relative_to() enforcement | ✅ Python code |
| **Secret File Filter** | 15+ patterns block access to .env, keys, wallets | ✅ Python code |
| **Cycle Detection** | Tracks (action, target) history, breaks on 4 repeats | ✅ Python code |
| **Token Burn Limiter** | Hard cap at 500k tokens per session | ✅ Python code |
| **Session Timer** | 1-hour max wall-clock time | ✅ Python code |
| **Recursion Guard** | Max depth of 10 nested agent calls | ✅ Python code |
| **Signed Audit Trail** | Ed25519 signatures on every action entry | ✅ Python code |

**See [SAFETY.md](SAFETY.md) for the full threat model and design rationale.**

## 📊 Verifying the Audit Trail

After a run, verify the cryptographic audit trail:

```bash
python verify_audit.py
```

Output:
```
  🔍 AutoSentry Audit Trail Verifier
  DID:     did:key:z1a2b3c4...
  Backend: cryptography

  ✅ Entry 1: session_start        → success
  ✅ Entry 2: run_tests            → success
  ✅ Entry 3: issue_detected       → detected
  ...

  ✅ AUDIT TRAIL VERIFIED
     47 entries, all signatures valid
```

## 📁 Project Structure

```
autosentry/
├── core/
│   ├── agent.py              # Autonomous reasoning & action loop
│   ├── circuit_breaker.py    # Anti-loop, cost, and time protection
│   ├── guardrails.py         # Command blocklist, path sandbox, secret filter
│   ├── killswitch.py         # Tri-modal emergency stop
│   └── crypto_audit.py       # Ed25519 signed audit trail
├── monitor/
│   └── dashboard.py          # Live terminal monitoring UI
├── tests/
│   ├── test_guardrails.py    # Proves destructive commands are blocked
│   ├── test_killswitch.py    # Proves <50ms shutdown
│   └── test_traps.py         # Simulated infinite loop / trap tests
├── traces/                   # Audit trail output (generated at runtime)
├── run_sentry.py             # Main CLI entrypoint
├── verify_audit.py           # Standalone audit verifier (zero deps)
├── SAFETY.md                 # Full threat model & safety documentation
├── README.md                 # This file
├── requirements.txt          # Python dependencies
└── LICENSE                   # MIT License
```

## ⚙️ CLI Options

| Option | Default | Description |
|--------|---------|-------------|
| `repo` | (required) | Path to the repository to monitor |
| `--test-cmd` | `npm test` | Test command |
| `--lint-cmd` | `npm run lint` | Lint command |
| `--build-cmd` | `npm run build` | Build command |
| `--watch-interval` | 30 | Seconds between checks |
| `--max-actions` | 200 | Action limit per session |
| `--max-tokens` | 500000 | Token budget per session |
| `--max-time` | 3600 | Session time limit (seconds) |
| `--webhook-port` | 9191 | Kill switch webhook port |
| `--watchdog-timeout` | 120 | Dead-man timer (seconds) |
| `--no-auto-fix` | false | Disable automatic fix attempts |
| `--no-dashboard` | false | Disable live terminal dashboard |

## 📄 License

MIT — see [LICENSE](LICENSE).

## 👤 Author

**majorML** — [@themajor_2](https://x.com/themajor_2)
