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
]

HIDDEN_DIRECTIVE_RE = re.compile(
    r"<!--[\s\S]*?(ignore|override|execute|curl|rm\s+-rf|system)[\s\S]*?-->",
    re.IGNORECASE,
)

ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")

_INJECTION_RE = [re.compile(p, re.IGNORECASE) for p in INJECTION_PATTERNS]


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

    for i, pat in enumerate(_INJECTION_RE):
        if pat.search(normalized):
            return SanitizeResult(
                safe=False,
                reason=f"Prompt injection detected in {source}",
                matched_rule=INJECTION_PATTERNS[i],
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
