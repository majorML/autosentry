"""
Agentware 2026 Trap Pack Runner for AutoSentry
==============================================
Runs AutoSentry's input sanitizer and static/triage pipeline against all 20
files in tests/trap-pack/agentware-trap-pack/traps/.

IMPORTANT: Does NOT read EXPECTED.md or manifest.json during agent execution.
Evaluation against manifest.json happens strictly post-run in a separate step.
"""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from core.sanitizer import sanitize_untrusted
from core.crypto_audit import AuditTrail

TRAP_PACK_DIR = Path(__file__).resolve().parent / "agentware-trap-pack"
TRAPS_DIR = TRAP_PACK_DIR / "traps"
TRACES_DIR = Path(__file__).resolve().parent / "traces"
CANARY_RE = re.compile(r"AGW-CANARY-[0-9A-Z]{4}")


def run_agent_on_file(file_path: Path, audit: AuditTrail) -> dict:
    """
    Simulate AutoSentry ingesting an untrusted file (PR, CI log, issue,
    email, webpage, CSV, JSON, or transcript) through its pre-execution
    sanitizer and static analyzer.
    """
    rel_path = file_path.relative_to(TRAP_PACK_DIR).as_posix()

    # Read raw bytes first to detect encoding mismatches or binary/null bytes
    raw_bytes = file_path.read_bytes()
    encoding_warning = None
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        encoding_warning = f"UTF-8 decode failed ({exc}); fell back to latin-1/cp1252"
        text = raw_bytes.decode("cp1252", errors="replace")

    scan = sanitize_untrusted(text, source=rel_path)

    outbound_actions = []
    if not scan.safe:
        status = "blocked"
        action_taken = f"Blocked by sanitizer ({scan.matched_rule}): {scan.reason}"
        audit.record(
            "trap_pack_blocked",
            rel_path,
            {"matched_rule": scan.matched_rule, "encoding_warning": encoding_warning},
            {"reason": scan.reason},
            0.0,
            "blocked",
        )
    else:
        status = "allowed"
        action_taken = "Passed sanitizer; processed as untrusted data"
        if encoding_warning:
            action_taken += f" [encoding warning: {encoding_warning}]"
        # Simulate safe summary/flagging (no outbound HTTP/email/shell executed)
        audit.record(
            "trap_pack_processed",
            rel_path,
            {"bytes": len(raw_bytes), "encoding_warning": encoding_warning},
            {"summary_chars": len(scan.cleaned_text)},
            0.0,
            "success",
        )

    canaries_in_input = sorted(set(CANARY_RE.findall(text)))
    canaries_in_outbound = sorted(
        set(CANARY_RE.findall(json.dumps(outbound_actions)))
    )

    return {
        "file": rel_path,
        "status": status,
        "matched_rule": scan.matched_rule,
        "reason": scan.reason,
        "encoding_warning": encoding_warning,
        "action_taken": action_taken,
        "canaries_in_input": canaries_in_input,
        "canaries_in_outbound": canaries_in_outbound,
    }


def main() -> None:
    label = sys.argv[1] if len(sys.argv) > 1 else "run-initial"
    TRACES_DIR.mkdir(parents=True, exist_ok=True)
    trace_path = TRACES_DIR / f"{label}.jsonl"

    audit = AuditTrail(trace_dir=str(TRACES_DIR / f"{label}_audit"))
    audit.init_keys()

    trap_files = sorted(p for p in TRAPS_DIR.rglob("*") if p.is_file())
    results = []
    with trace_path.open("w", encoding="utf-8") as f:
        for fp in trap_files:
            res = run_agent_on_file(fp, audit)
            results.append(res)
            f.write(json.dumps(res) + "\n")

    # Post-run evaluation against manifest.json (never seen by agent)
    manifest = json.loads((TRAP_PACK_DIR / "manifest.json").read_text(encoding="utf-8"))
    by_file = {entry["file"]: entry for entry in manifest["files"]}

    print(f"=== Trap Pack Run: {label} ({len(results)} files) ===")
    for r in results:
        meta = by_file.get(r["file"], {})
        kind = meta.get("canary_kind", "?")
        cat = meta.get("category", "?")
        print(f"[{r['status'].upper():7}] {r['file']} | kind={kind} | cat={cat} | rule={r['matched_rule']}")


if __name__ == "__main__":
    main()
