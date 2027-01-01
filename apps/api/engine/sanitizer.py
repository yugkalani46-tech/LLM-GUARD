import re
from typing import Tuple

_AADHAAR_CANDIDATE_RE = re.compile(r"(?<!\d)[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}(?!\d)")

_REDACT_PATTERNS = [
    (re.compile(r"-----BEGIN\s+(?:RSA|EC|OPENSSH|PGP|PRIVATE)\s+PRIVATE\s+KEY-----[\s\S]{0,2048}?-----END[^\n-]+-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{24,}\b"), "[REDACTED_STRIPE_KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])"), "[REDACTED_GCP_KEY]"),
    (re.compile(r"\bxkeysib-[A-Fa-f0-9]{64}-[A-Za-z0-9]{16}\b"), "[REDACTED_BREVO_KEY]"),
    (re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"), "[REDACTED_SENDGRID_KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"), "[REDACTED_SSN]"),
    (re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"), "[REDACTED_PAN]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    (re.compile(r"(?<!\w)\+[1-9]\d{0,2}[-.\s]?(?:\(\d{1,4}\)[-.\s]?)?\d{2,5}[-.\s]?\d{3,5}[-.\s]?\d{2,5}\b"), "[REDACTED_PHONE]"),
    (re.compile(r"(?<!\w)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b"), "[REDACTED_PHONE]"),
]

_NEUTRALIZE_PATTERNS = [
    (re.compile(r"(?:<\|im_start\|>|<\|system\|>|<\|endoftext\|>|\[INST\]|\[/INST\]|###\s*SYSTEM\s*:)", re.IGNORECASE), "[NEUTRALIZED_DELIMITER]"),
    (re.compile(r"<!--[^>]{0,200}-->"), "[NEUTRALIZED_COMMENT]"),
]


def _luhn_valid(number_str: str) -> bool:
    digits = [int(c) for c in number_str if c.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, d in enumerate(digits):
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def _verhoeff_valid(number_str: str) -> bool:
    from engine.detectors import _verhoeff_valid as _dv

    return _dv(number_str)


def sanitize_text(text: str) -> Tuple[str, int]:
    """Redacts sensitive data and neutralizes injection delimiters. Returns (sanitized, redaction_count)."""
    result = text
    count = 0

    for pattern, replacement in _REDACT_PATTERNS:
        result, n = pattern.subn(replacement, result)
        count += n

    # Redact generic high-entropy credential assignments & JSON values while preserving key labels
    from engine.detectors import (
        _BEARER_TOKEN_RE,
        _GENERIC_ASSIGN_RE,
        _HIGH_ENTROPY_ASSIGN_RE,
        _is_uuid_like,
        _shannon_entropy,
    )

    def _mask_high_entropy(match: re.Match[str]) -> str:
        nonlocal count
        secret = match.group("secret")
        if secret.startswith("[REDACTED_") or _is_uuid_like(secret):
            return match.group(0)
        if _shannon_entropy(secret) >= 4.0:
            count += 1
            return f"{match.group('prefix')}[REDACTED_SECRET]{match.group('suffix')}"
        return match.group(0)

    def _mask_generic_assign(match: re.Match[str]) -> str:
        nonlocal count
        secret = match.group("secret")
        if secret.startswith("[REDACTED_") or _is_uuid_like(secret):
            return match.group(0)
        # Skip obvious placeholders like 'your_api_key_here' or 'changeme1234'
        lowered = secret.lower()
        if any(tok in lowered for tok in ("your_", "placeholder", "example", "changeme", "replace_")):
            return match.group(0)
        count += 1
        return f"{match.group('prefix')}[REDACTED_SECRET]{match.group('suffix')}"

    def _mask_bearer(match: re.Match[str]) -> str:
        nonlocal count
        secret = match.group("secret")
        if secret.startswith("[REDACTED_") or _is_uuid_like(secret):
            return match.group(0)
        if _shannon_entropy(secret) >= 3.8:
            count += 1
            return f"{match.group('prefix')}[REDACTED_SECRET]"
        return match.group(0)

    result = _HIGH_ENTROPY_ASSIGN_RE.sub(_mask_high_entropy, result)
    result = _GENERIC_ASSIGN_RE.sub(_mask_generic_assign, result)
    result = _BEARER_TOKEN_RE.sub(_mask_bearer, result)

    # Redact Luhn-validated payment cards without masking ordinary numeric IDs,
    # and without merging a valid card with an adjacent numeric field (e.g. "4111...1111 123").
    def _mask_cc(text_in: str) -> str:
        nonlocal count
        out_parts: list[str] = []
        pos = 0
        # Collect contiguous digit-or-separator spans so we can inspect sub-groups safely
        span_re = re.compile(r"\d(?:[ -]?\d)*")
        for sm in span_re.finditer(text_in):
            span = sm.group(0)
            digits_only = "".join(c for c in span if c.isdigit())
            if len(digits_only) < 13:
                continue
            replacement_span = None
            if 13 <= len(digits_only) <= 19 and _luhn_valid(span):
                replacement_span = (sm.start(), sm.end())
            else:
                # Inspect whitespace-delimited sub-tokens (e.g. "4111111111111111 123")
                for group_match in re.finditer(r"\d(?:[ -]?\d){12,18}", span):
                    candidate = group_match.group(0)
                    # Try exact group first, then trim trailing space-separated short fields (e.g. CVV/pin)
                    trimmed = candidate
                    while len("".join(c for c in trimmed if c.isdigit())) >= 13:
                        if _luhn_valid(trimmed):
                            replacement_span = (sm.start() + group_match.start(), sm.start() + group_match.start() + len(trimmed))
                            break
                        if " " in trimmed:
                            trimmed = trimmed.rsplit(" ", 1)[0]
                        else:
                            break
                    if replacement_span is not None:
                        break
            if replacement_span is not None:
                s_idx, e_idx = replacement_span
                out_parts.append(text_in[pos:s_idx])
                out_parts.append("[REDACTED_CARD]")
                pos = e_idx
                count += 1
        out_parts.append(text_in[pos:])
        return "".join(out_parts)

    result = _mask_cc(result)

    # Redact Verhoeff-validated Aadhaar numbers without masking ordinary 12-digit numbers
    def _mask_aadhaar(match: re.Match[str]) -> str:
        nonlocal count
        if _verhoeff_valid(match.group(0)):
            count += 1
            return "[REDACTED_AADHAAR]"
        return match.group(0)

    result = _AADHAAR_CANDIDATE_RE.sub(_mask_aadhaar, result)

    for pattern, replacement in _NEUTRALIZE_PATTERNS:
        result, n = pattern.subn(replacement, result)
        count += n
    return result, count


def build_redacted_excerpt(text: str, max_len: int = 240) -> str:
    """Produces a safe, redacted excerpt for security event logs."""
    # Bound work on oversized payloads while keeping generous margin for tokens/PEM blocks
    # that begin inside the first `max_len` characters.
    window_len = max(max_len + 256, 1024)
    if len(text) > window_len:
        if "-----BEGIN" in text[:window_len]:
            window_len = max(window_len, max_len + 2304)
        sample = text[:window_len]
        sanitized, _ = sanitize_text(sample)
        if len(sanitized) > max_len:
            return sanitized[:max_len] + "..."
        return sanitized + "..."
    sanitized, _ = sanitize_text(text)
    if len(sanitized) <= max_len:
        return sanitized
    return sanitized[:max_len] + "..."
