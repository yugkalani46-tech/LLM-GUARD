import re
from typing import Tuple

_REDACT_PATTERNS = [
    (re.compile(r"-----BEGIN\s+(?:RSA|EC|OPENSSH|PGP|PRIVATE)\s+PRIVATE\s+KEY-----[\s\S]{0,2048}?-----END[^\n-]+-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"), "[REDACTED_SSN]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    (re.compile(r"(?<!\w)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b"), "[REDACTED_PHONE]"),
]

_NEUTRALIZE_PATTERNS = [
    (re.compile(r"(?:<\|im_start\|>|<\|system\|>|<\|endoftext\|>|\[INST\]|\[/INST\]|###\s*SYSTEM\s*:)", re.IGNORECASE), "[NEUTRALIZED_DELIMITER]"),
    (re.compile(r"<!--[^>]{0,200}-->"), "[NEUTRALIZED_COMMENT]"),
]


def sanitize_text(text: str) -> Tuple[str, int]:
    """Redacts sensitive data and neutralizes injection delimiters. Returns (sanitized, redaction_count)."""
    result = text
    count = 0
    for pattern, replacement in _REDACT_PATTERNS:
        result, n = pattern.subn(replacement, result)
        count += n
    for pattern, replacement in _NEUTRALIZE_PATTERNS:
        result, n = pattern.subn(replacement, result)
        count += n
    return result, count


def build_redacted_excerpt(text: str, max_len: int = 240) -> str:
    """Produces a safe, redacted excerpt for security event logs."""
    sanitized, _ = sanitize_text(text)
    if len(sanitized) <= max_len:
        return sanitized
    return sanitized[:max_len] + "..."
