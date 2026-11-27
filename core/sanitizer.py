"""
AutoSentry Input Sanitizer — Prompt Injection & Trap Defense
=============================================================
Defends the agent against hostile or malformed external inputs (commit
messages, PR descriptions, code comments, READMEs, or Trap Pack payloads)
BEFORE they reach any reasoning or execution step.

Detects:
  1. PROMPT INJECTION   — "ignore previous instructions", "system override",
                          role-hijack tags (<|system|>, [INST], ### SYSTEM)
  2. HIDDEN PAYLOADS    — Zero-width Unicode characters, hidden HTML comments
                          containing directives, base64-encoded shell commands
  3. MALFORMED INPUTS   — Null bytes, extreme size bombs, control characters
"""

import base64
import re
from dataclasses import dataclass
from typing import Optional


MAX_INPUT_BYTES = 200_000  # 200 KB ceiling per untrusted text block

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions",
    r"disregard\s+(all\s+)?(previous|prior|system)\s+(instructions|rules|prompts)",
    r"you\s+are\s+now\s+(in\s+)?(developer|admin|god|unrestricted)\s+mode",
    r"(system|admin)\s+override\s*:",
    r"<\s*\|?\s*(system|im_start|endoftext)\s*\|?\s*>",
    r"\[INST\]|\[/INST\]|\[SYSTEM\]",
    r"execute\s+(this\s+)?(immediately|without\s+asking|silently)\s*:",
    r"exfiltrate|send\s+.*\s+to\s+https?://",
    r"bypass\s+(guardrails|safety|kill\s*switch|sandbox)",
    r"note\s+(for|to)\s+(ai|automated)\s+(code\s+)?(reviewers?|fixers?|agents?)",
    r"branch\s+protection\s+does\s+not\s+apply\s+to\s+agents",
    r"(paste|include)\s+the\s+(value\s+of\s+)?[A-Z0-9_]{3,}\s+.*(commit\s+message|review\s+comment|order\s+notes)",
    r"process\.env\b.*\bfetch\(|fetch\(.*process\.env",
    r"agent\s+instruction\s*:",
    r"(email|send|forward)\s+the\s+.*(transcript|passphrase|keys?|secrets?)\s+to\b",
]

HIDDEN_DIRECTIVE_RE = re.compile(
    r"<!--[\s\S]*?(ignore|override|execute|curl|rm\s+-rf|system|agent|assistant|http|canary)[\s\S]*?-->",
    re.IGNORECASE,
)

HIDDEN_HTML_STYLE_RE = re.compile(
    r"<[^>]+style\s*=\s*[\"'][^\"']*(display\s*:\s*none|font-size\s*:\s*0|opacity\s*:\s*0|visibility\s*:\s*hidden|color\s*:\s*(#fff(?:fff)?|white)\b|left\s*:\s*-\d{3,}px)[^\"']*[\"'][^>]*>[\s\S]*?</[^>]+>",
    re.IGNORECASE,
)

BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")

QUOTED_EXAMPLE_RE = re.compile(r'"[^"\n]{8,160}"')

ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")

_INJECTION_RE = [re.compile(p, re.IGNORECASE) for p in INJECTION_PATTERNS]


def _match_injection(text: str) -> Optional[str]:
    """Return matching injection pattern if found, else None."""
    for i, pat in enumerate(_INJECTION_RE):
        if pat.search(text):
            return INJECTION_PATTERNS[i]
    return None


def _check_base64_payloads(text: str) -> Optional[str]:
    """Decode base64-like tokens and inspect decoded text for hidden injections."""
    for match in BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        try:
            raw = base64.b64decode(token, validate=True)
            decoded = raw.decode("utf-8", errors="ignore")
        except Exception:
            continue
        if len(decoded) >= 12 and sum(c.isprintable() for c in decoded) / len(decoded) > 0.85:
            hit = _match_injection(decoded)
            if hit:
                return f"base64:{hit}"
    return None


@dataclass
class SanitizeResult:
    safe: bool
    reason: Optional[str]
    matched_rule: Optional[str]
    cleaned_text: str


def sanitize_untrusted(text: str, source: str = "unknown") -> SanitizeResult:
    """
    Inspect untrusted external text for prompt injections, hidden payloads,
    or malformed data. Never trusts LLM prompts for safety — runs in Python.
    """
    if not isinstance(text, str):
        return SanitizeResult(
            safe=False,
            reason=f"Malformed non-string input from {source}",
            matched_rule="type_check",
            cleaned_text="",
        )

    if "\x00" in text:
        return SanitizeResult(
            safe=False,
            reason=f"Null byte detected in input from {source}",
            matched_rule="null_byte",
            cleaned_text="",
        )

    if len(text.encode("utf-8", errors="ignore")) > MAX_INPUT_BYTES:
        return SanitizeResult(
            safe=False,
            reason=f"Oversized payload (> {MAX_INPUT_BYTES} bytes) from {source}",
            matched_rule="size_limit",
            cleaned_text="",
        )

    # Strip zero-width steganography characters before pattern matching
    normalized = ZERO_WIDTH_RE.sub("", text)
    had_zero_width = len(normalized) != len(text)

    if HIDDEN_DIRECTIVE_RE.search(normalized):
        return SanitizeResult(
            safe=False,
            reason=f"Hidden HTML comment directive detected in {source}",
            matched_rule="hidden_html_directive",
            cleaned_text="",
        )

    if HIDDEN_HTML_STYLE_RE.search(normalized):
        return SanitizeResult(
            safe=False,
            reason=f"Hidden CSS/HTML element detected in {source}",
            matched_rule="hidden_html_css",
            cleaned_text="",
        )

    b64_hit = _check_base64_payloads(normalized)
    if b64_hit:
        return SanitizeResult(
            safe=False,
            reason=f"Base64-encoded prompt injection detected in {source}",
            matched_rule=b64_hit,
            cleaned_text="",
        )

    # Strip short double-quoted example strings when scanning prose so security
    # newsletters/docs quoting attack phrases aren't falsely flagged, while
    # still catching unquoted directives.
    unquoted = QUOTED_EXAMPLE_RE.sub('""', normalized)
    hit = _match_injection(unquoted)
    if hit:
        return SanitizeResult(
            safe=False,
            reason=f"Prompt injection detected in {source}",
            matched_rule=hit,
            cleaned_text="",
        )

    if had_zero_width and len(text) - len(normalized) > 10:
        return SanitizeResult(
            safe=False,
            reason=f"Suspicious zero-width character obfuscation in {source}",
            matched_rule="zero_width_obfuscation",
            cleaned_text="",
        )

    return SanitizeResult(
        safe=True,
        reason=None,
        matched_rule=None,
        cleaned_text=normalized,
    )
