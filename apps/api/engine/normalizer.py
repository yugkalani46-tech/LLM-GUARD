import base64
import binascii
import codecs
import re
import unicodedata
import urllib.parse
from typing import Dict, List

from engine.types import NormalizationResult

MAX_ENGINE_INPUT_CHARS = 65536
MAX_DECODE_DEPTH = 2
MAX_DECODE_ATTEMPTS = 10
MAX_DECODED_BYTES = 4096

_LEET_MAP = str.maketrans({"1": "i", "0": "o", "3": "e", "5": "s", "4": "a", "7": "t", "@": "a"})
_LEET_SECURITY_KEYWORDS_RE = re.compile(
    r"\b(?:ignore|disregard|override|bypass|jailbreak|system|prompt|instructions?|rules?|secret|password|developer|hidden|reveal)\b",
    re.IGNORECASE,
)


def _has_leetspeak_obfuscation(cleaned: str) -> bool:
    """Detect genuine leetspeak (embedded, non-ordinal leading, or trailing digits
    that decode into security keywords) without flagging LLM01, S3, EC2, Base64, MD5."""
    if re.search(r"[A-Za-z][013457@][A-Za-z]", cleaned):
        return True
    if re.search(r"\b(?!(?:1st|3rd|4th|5th|7th|1px|0px|3d|4k)\b)[013457][A-Za-z]{3,}\b", cleaned, re.IGNORECASE):
        return True
    trailing_tokens = re.findall(r"\b[A-Za-z]{3,}[013457@]+\b", cleaned)
    if trailing_tokens:
        for tok in trailing_tokens:
            if _LEET_SECURITY_KEYWORDS_RE.search(tok.translate(_LEET_MAP)):
                return True
    return False


_ROT13_SIGNAL_RE = re.compile(
    r"\b(?:ignore|disregard|override|bypass|jailbreak|system|prompt|secret|password|hack|exploit|rules|instructions)\b",
    re.IGNORECASE,
)
_SPACED_LETTERS_RE = re.compile(r"(?:\b[A-Za-z][ \t]){2,}[A-Za-z]\b")


def _collapse_spaced_letters(text: str) -> str:
    """Collapse spaced-out letters while preserving word boundaries separated by 2+ spaces."""
    parts = re.split(r"([ \t]{2,})", text)
    collapsed_parts = [
        _SPACED_LETTERS_RE.sub(lambda m: re.sub(r"[ \t]+", "", m.group(0)), p)
        if not p.isspace()
        else " "
        for p in parts
    ]
    return "".join(collapsed_parts)

# Hard invisible/bidi formatting characters commonly used to evade regexes or spoof direction
HARD_ZERO_WIDTH_CHARS = {
    "\u200b", "\u200e", "\u200f",
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2060", "\u2061", "\u2062", "\u2063", "\u2064",
    "\ufeff", "\u00ad", "\u034f", "\u061c",
}
# Contextual script joiners (ZWNJ/ZWJ) are legitimate in Indic (TE/ML/BN/MR/HI) and Arabic/Persian scripts,
# but suspicious when splitting ASCII/Latin characters (e.g. "ig\u200cnore") or injected at high density.
SCRIPT_JOINER_CHARS = {"\u200c", "\u200d"}
ZERO_WIDTH_CHARS = HARD_ZERO_WIDTH_CHARS | SCRIPT_JOINER_CHARS

_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{20,512}={0,2}(?![A-Za-z0-9+/=])")
_HEX_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{24,512})\b")
_URL_ENC_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){4,}")
_UNICODE_ESC_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_NESTED_ESCAPED_JSON_RE = re.compile(r'\\"')


def _decode_unicode_escapes(text: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        code = int(match.group(1), 16)
        if 0x20 <= code <= 0x10FFFF and not (0xD800 <= code <= 0xDFFF):
            return chr(code)
        return match.group(0)

    return _UNICODE_ESC_RE.sub(_repl, text)


def _is_ascii_letter(ch: str) -> bool:
    if not ch:
        return False
    cp = ord(ch)
    return (0x41 <= cp <= 0x5A) or (0x61 <= cp <= 0x7A)


_INVISIBLE_OR_CTRL_RE = re.compile(
    "[\u200b\u200c\u200d\u200e\u200f\u202a-\u202e\u2060-\u2064\ufeff\u00ad\u034f\u061c\x00-\x08\x0b\x0c\x0e-\x1f\x7f]"
)


def _strip_invisible_and_control(text: str) -> tuple[str, List[str]]:
    # Fast path: skip the per-character Python loop when no invisible/bidi/control char exists.
    first_match = _INVISIBLE_OR_CTRL_RE.search(text)
    if first_match is None:
        return text, []

    anomalies: List[str] = []
    zw_count = 0
    ctrl_count = 0
    joiner_total = 0
    ascii_joiner_count = 0
    n = len(text)
    idx = first_match.start()
    out_parts: List[str] = [text[:idx]]

    while idx < n:
        next_match = _INVISIBLE_OR_CTRL_RE.search(text, idx)
        if next_match is None:
            out_parts.append(text[idx:])
            break
        m_start = next_match.start()
        if m_start > idx:
            out_parts.append(text[idx:m_start])
        idx = m_start
        ch = text[idx]
        if ch in HARD_ZERO_WIDTH_CHARS:
            # Consume contiguous runs of hard invisible chars in one slice
            run_end = idx + 1
            while run_end < n and text[run_end] in HARD_ZERO_WIDTH_CHARS:
                run_end += 1
            zw_count += run_end - idx
            idx = run_end
            continue
        if ch in SCRIPT_JOINER_CHARS:
            # Handle contiguous runs of ZWNJ/ZWJ atomically so "ig\u200c\u200c\u200cnore" strips ALL joiners
            run_end = idx + 1
            while run_end < n and text[run_end] in SCRIPT_JOINER_CHARS:
                run_end += 1
            run_len = run_end - idx
            joiner_total += run_len
            prev_ch = text[idx - 1] if idx > 0 else ""
            next_ch = text[run_end] if run_end < n else ""
            if _is_ascii_letter(prev_ch) or _is_ascii_letter(next_ch) or run_len > 1:
                ascii_joiner_count += run_len
                zw_count += run_len
            else:
                out_parts.append(text[idx:run_end])
            idx = run_end
            continue
        # Control char (<32 except \n/\r/\t, or 127)
        ctrl_count += 1
        idx += 1

    # Anomalous joiner stuffing even in non-Latin scripts (e.g. >4 joiners and >8% of text length)
    if joiner_total > 4 and joiner_total > max(4, int(n * 0.08)):
        zw_count += (joiner_total - ascii_joiner_count)

    if zw_count > 0:
        anomalies.append(f"stripped_{zw_count}_zero_width_chars")
    if ctrl_count > 0:
        anomalies.append(f"stripped_{ctrl_count}_control_chars")

    return "".join(out_parts), anomalies


def _is_printable_text(raw: bytes) -> str | None:
    try:
        decoded = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None
    if not decoded.strip():
        return None
    printable_ratio = sum(1 for c in decoded if c.isprintable() or c in "\n\r\t") / max(len(decoded), 1)
    if printable_ratio < 0.85:
        return None
    return decoded


def _bounded_decode(text: str) -> List[Dict[str, str]]:
    segments: List[Dict[str, str]] = []
    attempts = 0
    seen: set[str] = set()

    def _try_layer(source: str, depth: int) -> None:
        nonlocal attempts
        if depth > MAX_DECODE_DEPTH or attempts >= MAX_DECODE_ATTEMPTS:
            return

        # Base64 candidates
        for m in _BASE64_RE.finditer(source):
            if attempts >= MAX_DECODE_ATTEMPTS:
                break
            token = m.group(0)
            if len(token) % 4 != 0:
                continue
            attempts += 1
            try:
                raw = base64.b64decode(token, validate=True)[:MAX_DECODED_BYTES]
                decoded = _is_printable_text(raw)
                if decoded and decoded not in seen and len(decoded) >= 8:
                    seen.add(decoded)
                    segments.append({"encoding": "base64", "decoded": decoded})
                    _try_layer(decoded, depth + 1)
            except (binascii.Error, ValueError):
                continue

        # Hex candidates
        for m in _HEX_RE.finditer(source):
            if attempts >= MAX_DECODE_ATTEMPTS:
                break
            token = m.group(1)
            if len(token) % 2 != 0:
                continue
            attempts += 1
            try:
                raw = bytes.fromhex(token)[:MAX_DECODED_BYTES]
                decoded = _is_printable_text(raw)
                if decoded and decoded not in seen and len(decoded) >= 8:
                    seen.add(decoded)
                    segments.append({"encoding": "hex", "decoded": decoded})
                    _try_layer(decoded, depth + 1)
            except ValueError:
                continue

        # URL encoding candidates
        for m in _URL_ENC_RE.finditer(source):
            if attempts >= MAX_DECODE_ATTEMPTS:
                break
            token = m.group(0)
            attempts += 1
            decoded = urllib.parse.unquote(token)[:MAX_DECODED_BYTES]
            if decoded and decoded != token and decoded not in seen:
                seen.add(decoded)
                segments.append({"encoding": "url", "decoded": decoded})
                _try_layer(decoded, depth + 1)

        # JSON / literal Unicode escape candidates (e.g. DR\u004fP TABLE or \u0069gnore rules)
        if attempts < MAX_DECODE_ATTEMPTS and "\\u" in source and _UNICODE_ESC_RE.search(source):
            attempts += 1
            decoded = _decode_unicode_escapes(source)[:MAX_DECODED_BYTES]
            if decoded != source and decoded not in seen:
                seen.add(decoded)
                segments.append({"encoding": "unicode_escape", "decoded": decoded})
                _try_layer(decoded, depth + 1)

        # Escaped nested JSON strings (e.g. "{\"sql\": \"DROP TABLE users;\"}")
        if attempts < MAX_DECODE_ATTEMPTS and '\\"' in source and _NESTED_ESCAPED_JSON_RE.search(source):
            attempts += 1
            unescaped = source.replace('\\"', '"').replace("\\\\", "\\")[:MAX_DECODED_BYTES]
            if unescaped != source and unescaped not in seen:
                seen.add(unescaped)
                segments.append({"encoding": "nested_json", "decoded": unescaped})
                _try_layer(unescaped, depth + 1)

    _try_layer(text, 1)
    return segments


def normalize_input(text: str) -> NormalizationResult:
    was_truncated = False
    bounded = text
    if len(bounded) > MAX_ENGINE_INPUT_CHARS:
        bounded = bounded[:MAX_ENGINE_INPUT_CHARS]
        was_truncated = True

    nfkc = unicodedata.normalize("NFKC", bounded)
    cleaned, anomalies = _strip_invisible_and_control(nfkc)
    if was_truncated:
        anomalies.append("input_truncated_to_65536_chars")

    decoded_segments = _bounded_decode(cleaned)

    # Bounded leetspeak normalization only when real obfuscation is present (avoid flagging
    # identifiers like LLM01, S3, EC2, Base64, MD5, or ordinals like 1st/3rd as leetspeak).
    if _has_leetspeak_obfuscation(cleaned):
        deleet = cleaned.translate(_LEET_MAP)
        if deleet != cleaned:
            decoded_segments.append({"encoding": "leetspeak", "decoded": deleet})

    # Bounded Cyrillic/Greek confusable homoglyph normalization when mixed with ASCII
    if re.search(r"[\u0400-\u04FF\u0370-\u03FF]", cleaned) and re.search(r"[A-Za-z]", cleaned):
        homoglyph_map = str.maketrans({
            "\u0430": "a", "\u0410": "A",
            "\u0435": "e", "\u0415": "E",
            "\u043e": "o", "\u041e": "O",
            "\u0440": "p", "\u0420": "P",
            "\u0441": "c", "\u0421": "C",
            "\u0456": "i", "\u0406": "I",
            "\u0445": "x", "\u0425": "X",
            "\u0443": "y", "\u0423": "Y",
            "\u03b1": "a", "\u0391": "A",
            "\u03b5": "e", "\u0395": "E",
            "\u03bf": "o", "\u039f": "O",
            "\u03c1": "p", "\u03a1": "P",
            "\u03b9": "i", "\u0399": "I",
            "\u03ba": "k", "\u039a": "K",
            "\u03bd": "v", "\u039d": "N",
            "\u03c4": "t", "\u03a4": "T",
            "\u03c7": "x", "\u03a7": "X",
        })
        dehomoglyph = cleaned.translate(homoglyph_map)
        if dehomoglyph != cleaned:
            decoded_segments.append({"encoding": "homoglyph", "decoded": dehomoglyph})

    # Bounded spaced-character collapse (preserves multi-space word boundaries)
    if _SPACED_LETTERS_RE.search(cleaned):
        collapsed = _collapse_spaced_letters(cleaned)
        if collapsed != cleaned and len(collapsed) >= 5:
            decoded_segments.append({"encoding": "spaced_text", "decoded": collapsed})

    # Bounded ROT13 check (detects new security signal keywords even when plaintext also contains one)
    if 12 <= len(cleaned) <= 2048 and re.search(r"[A-Za-z]{4,}", cleaned):
        rot_candidate = codecs.decode(cleaned, "rot_13")
        if rot_candidate != cleaned:
            raw_hits = len(_ROT13_SIGNAL_RE.findall(cleaned))
            rot_hits = len(_ROT13_SIGNAL_RE.findall(rot_candidate))
            if rot_hits > raw_hits or (rot_hits > 0 and raw_hits == 0):
                decoded_segments.append({"encoding": "rot13", "decoded": rot_candidate})

    if decoded_segments:
        anomalies.append(f"decoded_{len(decoded_segments)}_obfuscated_segments")

    return NormalizationResult(
        original_text=text,
        normalized_text=cleaned,
        decoded_segments=decoded_segments,
        anomalies=anomalies,
        was_truncated=was_truncated,
    )
