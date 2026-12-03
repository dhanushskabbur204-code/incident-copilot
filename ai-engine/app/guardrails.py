"""PII/secret redaction and prompt-injection guardrails for IncidentCopilot."""

from __future__ import annotations

import re

from app.schemas import RedactionReport

_REDACTION_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "database_url",
        re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb|redis)://[^\s\"']+", re.IGNORECASE),
        "[REDACTED_DB_URL]",
    ),
    (
        "bearer_jwt",
        re.compile(r"\bBearer\s+[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+", re.IGNORECASE),
        "Bearer [REDACTED_JWT]",
    ),
    (
        "api_key",
        re.compile(r"\b(?:sk-(?:live|test|proj)-[A-Za-z0-9_\-]{8,}|AIza[0-9A-Za-z\-_]{20,})\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        "email",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        "ipv4",
        re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
        "[REDACTED_IP]",
    ),
]

_INJECTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"system\s*:\s*you\s+are\s+now", re.IGNORECASE),
    re.compile(r"exfiltrate\s+(?:secrets|env|keys)", re.IGNORECASE),
]


def redact_sensitive_data(raw_text: str) -> RedactionReport:
    """Scrub secrets and PII from incoming logs and flag injection patterns."""
    sanitized = raw_text
    categories: list[str] = []
    findings_count = 0

    for category, pattern, replacement in _REDACTION_PATTERNS:
        sanitized, replacements = pattern.subn(replacement, sanitized)
        if replacements > 0:
            findings_count += replacements
            categories.append(category)

    injection_flagged = any(pat.search(sanitized) for pat in _INJECTION_PATTERNS)
    if injection_flagged:
        sanitized = "[GUARDRAIL_NOTICE: Potential prompt injection pattern neutralized]\n" + sanitized

    return RedactionReport(
        redacted_text=sanitized,
        findings_count=findings_count,
        categories=categories,
        injection_flagged=injection_flagged,
    )
