"""Mask sensitive values before AI sharing or display."""

import re

from core.csrf_redaction import redact_csrf_text


_SECRET_PATTERNS = (
    (re.compile(r'''(?im)((?:authorization|proxy-authorization|cookie|set-cookie)["']?\s*[:=]\s*)[^\r\n]+'''), r"\1[REDACTED]"),
    (re.compile(r'''(?i)((?:api[_-]?key|access[_-]?key|token|passwd|password|secret|private[_-]?key|client[_-]?secret|aws[_-]?secret[_-]?access[_-]?key)[\w.-]*["']?\s*[:=]\s*)(["'])((?:\\.|(?!\2).)*)(\2)'''), r"\1\2[REDACTED]\4"),
    (re.compile(r'''(?i)((?:api[_-]?key|access[_-]?key|token|passwd|password|secret|private[_-]?key|client[_-]?secret|aws[_-]?secret[_-]?access[_-]?key)[\w.-]*["']?\s*[:=]\s*)(?!["']|\[REDACTED\](?:&|$))[^\s"'`,;}]+'''), r"\1[REDACTED]"),
    (re.compile(r"(?i)bearer\s+[a-z0-9._~+\-/=]+"), "Bearer [REDACTED]"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9_]{20,}"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"AIza[0-9A-Za-z_\-]{30,}"), "[REDACTED_GOOGLE_API_KEY]"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY_ID]"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), "[REDACTED_SLACK_TOKEN]"),
    # Redact credentials in connection strings.
    (re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://)[^\s/:@'\"`]+:[^\s/@'\"`]+@"), r"\1[REDACTED]@"),
    # Covers both "BEGIN PRIVATE KEY" and "BEGIN RSA/EC PRIVATE KEY".
    (re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----[\s\S]*?(?:-----END (?:[A-Z]+ )*PRIVATE KEY-----|\Z)"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{5,}"), "[REDACTED_JWT]"),
)


def redact_sensitive_text(value: str | None, max_length: int | None = 6000) -> str:
    """Reduce accidental secret disclosure before sending context to an LLM."""
    text = redact_csrf_text(value or "")
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    if max_length is not None:
        text = text[:max(0, int(max_length))]
    return text
