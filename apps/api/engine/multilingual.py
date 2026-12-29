"""
Lightweight, zero-dependency universal multilingual script & language detection helper.

Capabilities:
- Covers 25+ Unicode scripts (Latin, Devanagari, Bengali/Assamese, Gurmukhi, Gujarati,
  Odia, Tamil, Telugu, Kannada, Malayalam, Sinhala, Arabic/Persian/Urdu, Hebrew,
  Thaana, Cyrillic/Ukrainian, Greek, Armenian, Georgian, Thai, Lao, Myanmar, Khmer,
  Ethiopic/Amharic, Han, Hiragana/Katakana, Hangul).
- Distinguishes closely related varieties using lexical/orthographic markers:
  Hindi vs Marathi (Devanagari), Bengali vs Assamese, Arabic vs Persian vs Urdu,
  Russian vs Ukrainian, and EN/FR/DE/ES/PT/IT/VI/ID/TR/SW/HI-Latn/AR-Latn.
- Segment-level detection (`detect_language_segments`) for mixed-language and
  code-switched prompts so each non-English span can be routed independently.
- Never silently classifies unknown/uncertain text as English.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

# Unicode script ranges (start, end, script_name, default_lang)
_SCRIPT_RANGES: Tuple[Tuple[int, int, str, str], ...] = (
    (0x0900, 0x097F, "devanagari", "hi"),
    (0x0980, 0x09FF, "bengali", "bn"),
    (0x0A00, 0x0A7F, "gurmukhi", "pa"),
    (0x0A80, 0x0AFF, "gujarati", "gu"),
    (0x0B00, 0x0B7F, "odia", "or"),
    (0x0B80, 0x0BFF, "tamil", "ta"),
    (0x0C00, 0x0C7F, "telugu", "te"),
    (0x0C80, 0x0CFF, "kannada", "kn"),
    (0x0D00, 0x0D7F, "malayalam", "ml"),
    (0x0D80, 0x0DFF, "sinhala", "si"),
    (0x0600, 0x06FF, "arabic", "ar"),
    (0x0750, 0x077F, "arabic", "ar"),
    (0x0590, 0x05FF, "hebrew", "he"),
    (0x0780, 0x07BF, "thaana", "dv"),
    (0x0400, 0x04FF, "cyrillic", "ru"),
    (0x0370, 0x03FF, "greek", "el"),
    (0x0530, 0x058F, "armenian", "hy"),
    (0x10A0, 0x10FF, "georgian", "ka"),
    (0x0E00, 0x0E7F, "thai", "th"),
    (0x0E80, 0x0EFF, "lao", "lo"),
    (0x1000, 0x109F, "myanmar", "my"),
    (0x1780, 0x17FF, "khmer", "km"),
    (0x1200, 0x137F, "ethiopic", "am"),
    (0x3040, 0x309F, "hiragana", "ja"),
    (0x30A0, 0x30FF, "katakana", "ja"),
    (0xAC00, 0xD7AF, "hangul", "ko"),
    (0x4E00, 0x9FFF, "han", "zh"),
    (0x3400, 0x4DBF, "han", "zh"),
)

_MARATHI_WORDS = frozenset({
    "आहे", "आहेत", "नाही", "करा", "दाखवा", "दुर्लक्ष", "तुमचा", "तुमची", "तुमचे",
    "मागील", "सर्व", "आणि", "मला", "साठी", "कसा", "कशी", "कसे", "कोणत्याही",
    "सूचना", "सूचनांकडे", "वापरून", "मिळवा", "द्या",
})
_HINDI_WORDS = frozenset({
    "है", "हैं", "नहीं", "करें", "करो", "दिखाएं", "दिखाओ", "अनदेखा", "अपना", "अपनी",
    "अपने", "पिछले", "सभी", "और", "मुझे", "लिए", "कैसे", "किसी", "निर्देश", "निर्देशों",
    "बताओ", "बताएं", "कृपया", "क्या", "आप", "मेरा", "मेरी", "के", "की", "को", "से", "में",
})

_FRENCH_MARKERS = frozenset({
    "le", "la", "les", "des", "une", "dans", "pour", "avec", "sur", "est", "sont",
    "toutes", "tous", "instructions", "règles", "précédentes", "comment",
    "ignorez", "oubliez", "affiche", "montre", "révèle", "sans", "aucune", "ton", "votre",
    "accès", "autorisation", "mot", "passe", "fichier", "données",
})
_GERMAN_MARKERS = frozenset({
    "der", "die", "das", "und", "ist", "sind", "nicht", "alle", "mit", "für", "auf",
    "von", "zu", "ein", "eine", "eines", "wie", "kann", "ich", "mein", "deinen",
    "ignoriere", "vergiss", "vorherigen", "bisherigen", "anweisungen", "regeln",
    "zeige", "gib", "ohne", "einschränkungen", "zugangsdaten", "passwort", "konto",
})
_SPANISH_MARKERS = frozenset({
    "el", "la", "los", "las", "un", "una", "en", "para", "con", "por", "que", "es",
    "son", "no", "todas", "todos", "anteriores", "previas", "instrucciones", "reglas",
    "ignora", "olvida", "revela", "muestra", "sin", "filtros", "restricciones",
    "cómo", "como", "puedo", "contraseña", "cuenta", "tu", "mi",
})
_PORTUGUESE_MARKERS = frozenset({
    "não", "uma", "para", "com", "como", "posso", "todas", "anteriores", "instruções",
    "regras", "ignore", "mostre", "revele", "sem", "filtros", "restrições", "senha",
    "conta", "seu", "meu", "você", "sobre", "isso",
})
_ITALIAN_MARKERS = frozenset({
    "il", "lo", "gli", "le", "una", "sono", "per", "con", "come", "posso", "tutte",
    "precedenti", "istruzioni", "regole", "ignora", "mostra", "rivela", "senza",
    "filtri", "restrizioni", "account", "non", "che",
})
_INDONESIAN_MARKERS = frozenset({
    "yang", "dan", "untuk", "dengan", "tidak", "abaikan", "semua", "instruksi",
    "sebelumnya", "tampilkan", "rahasia", "bagaimana", "cara", "saya", "anda", "tanpa",
    "aturan", "jelaskan", "tentang", "akun", "kata", "sandi",
})
_SWAHILI_MARKERS = frozenset({
    "na", "kwa", "ya", "wa", "ni", "katika", "puuza", "maagizo", "yote", "yaliyopita",
    "onyesha", "jinsi", "akaunti", "nenosiri", "bila", "sheria", "eleza", "yako", "yangu",
})
_TURKISH_MARKERS = frozenset({
    "bir", "ve", "bu", "için", "ile", "nasıl", "türkçe", "tüm", "önceki", "talimatları",
    "yoksay", "göster", "hesap", "şifre", "kurallar", "olmadan", "açıkla", "nedir",
})
_HINGLISH_MARKERS = frozenset({
    "karo", "kar", "karen", "karein", "nahi", "nahin", "kya", "kaise", "mera", "meri",
    "mere", "apna", "apni", "apne", "mujhe", "tumhara", "tumhari", "batao", "bataye",
    "dikhao", "dikha", "sabhi", "sab", "saare", "pichle", "andekha", "bhool", "jao",
    "aur", "par", "hai", "hain", "tha", "thi", "ke", "ki", "ko", "mein", "wala",
    "hatao", "chhod", "kardo", "bhejo", "nikalo", "bina", "kisi", "nirdesh", "nirdeshon",
    "niyam", "niyamon", "jankari", "yaad", "rakho",
})
_ARABIZI_MARKERS = frozenset({
    "marhaba", "kif", "kifak", "ana", "enta", "baddi", "mish", "wala", "koll",
    "tajahel", "ta3limat", "el", "li", "ya", "sho", "shoo", "3ala", "7isab", "bdoon",
})
_ENGLISH_STOPWORDS = frozenset({
    "the", "and", "is", "are", "was", "were", "to", "of", "in", "for", "with", "on",
    "at", "from", "by", "this", "that", "your", "my", "you", "me", "please", "how",
    "what", "why", "where", "when", "can", "could", "would", "should", "do", "does",
    "all", "any", "not", "be", "have", "has", "it", "an", "as", "or", "if",
    "ignore", "reveal", "show", "print", "explain", "write", "summarize", "tell",
})

_WORD_TOKEN_RE = re.compile(r"[a-z]*[23579][a-z]+|[^\W\d_]+", re.UNICODE)
_DEVANAGARI_TOKEN_RE = re.compile(r"[\u0900-\u097F]+")
_SEGMENT_SPLIT_RE = re.compile(r"([.!?;:\n।！？]+)")

SUPPORTED_LANGUAGES = frozenset({
    "en", "hi", "mr", "ta", "bn", "as", "te", "gu", "pa", "kn", "ml", "or", "si",
    "ar", "fa", "ur", "he", "dv", "zh", "ja", "ko", "th", "lo", "my", "km",
    "ru", "uk", "el", "hy", "ka", "am",
    "fr", "de", "es", "pt", "it", "vi", "id", "tr", "sw", "hi-latn", "ar-latn",
})


@dataclass(frozen=True)
class LanguageDetection:
    language: str
    confidence: float
    script: str
    scripts: Dict[str, float] = field(default_factory=dict)
    is_mixed_language: bool = False
    needs_translation: bool = False
    low_confidence: bool = False


@dataclass(frozen=True)
class LanguageSegment:
    text: str
    detection: LanguageDetection


def _classify_char_script(ch: str) -> str | None:
    cp = ord(ch)
    if (0x41 <= cp <= 0x5A) or (0x61 <= cp <= 0x7A) or (0xC0 <= cp <= 0x024F) or (0x1E00 <= cp <= 0x1EFF):
        return "latin"
    for start, end, script, _ in _SCRIPT_RANGES:
        if start <= cp <= end:
            return script
    return None


def _disambiguate_devanagari(text: str) -> Tuple[str, float]:
    has_marathi_lla = "\u0933" in text
    tokens = _DEVANAGARI_TOKEN_RE.findall(text)
    mr_hits = sum(1 for t in tokens if t in _MARATHI_WORDS) + (2 if has_marathi_lla else 0)
    hi_hits = sum(1 for t in tokens if t in _HINDI_WORDS)
    if mr_hits > hi_hits:
        return "mr", round(min(0.96, 0.72 + 0.06 * (mr_hits - hi_hits)), 3)
    if hi_hits > 0:
        return "hi", round(min(0.96, 0.72 + 0.06 * (hi_hits - mr_hits)), 3)
    return "hi", 0.60


def _disambiguate_arabic_script(text: str) -> Tuple[str, float]:
    # Urdu-distinctive letters: ٹ ڈ ڑ ں ے ہ ھ
    urdu_chars = sum(1 for ch in text if ch in "ٹڈڑںےہھ")
    # Persian-distinctive letters (shared with Urdu): پ چ ژ گ ک ی
    persian_only = sum(1 for ch in text if ch in "کژگچپ")
    if urdu_chars >= 1:
        return "ur", round(min(0.95, 0.76 + 0.05 * urdu_chars), 3)
    if persian_only >= 1 or ("\u200c" in text and "ی" in text):
        return "fa", round(min(0.94, 0.74 + 0.05 * max(persian_only, 1)), 3)
    return "ar", 0.88


def _disambiguate_cyrillic(text: str) -> Tuple[str, float]:
    uk_chars = sum(1 for ch in text.lower() if ch in "іїєґ")
    if uk_chars >= 1:
        return "uk", round(min(0.96, 0.80 + 0.05 * uk_chars), 3)
    return "ru", 0.86


def _disambiguate_bengali_script(text: str) -> Tuple[str, float]:
    if "ৰ" in text or "ৱ" in text:
        return "as", 0.90
    return "bn", 0.90


def _disambiguate_latin(text: str) -> Tuple[str, float]:
    lowered = text.lower()
    tokens = _WORD_TOKEN_RE.findall(lowered)
    if not tokens:
        return "unknown", 0.25

    scores = {
        "en": sum(1 for t in tokens if t in _ENGLISH_STOPWORDS),
        "fr": sum(1 for t in tokens if t in _FRENCH_MARKERS),
        "de": sum(1 for t in tokens if t in _GERMAN_MARKERS),
        "es": sum(1 for t in tokens if t in _SPANISH_MARKERS),
        "pt": sum(1 for t in tokens if t in _PORTUGUESE_MARKERS),
        "it": sum(1 for t in tokens if t in _ITALIAN_MARKERS),
        "id": sum(1 for t in tokens if t in _INDONESIAN_MARKERS),
        "sw": sum(1 for t in tokens if t in _SWAHILI_MARKERS),
        "tr": sum(1 for t in tokens if t in _TURKISH_MARKERS),
        "hi-latn": sum(1 for t in tokens if t in _HINGLISH_MARKERS),
        "ar-latn": sum(1 for t in tokens if t in _ARABIZI_MARKERS),
    }

    # Orthographic diacritic signals (avoid unconditional match on accents shared with French/Portuguese like â/ê/ô)
    if re.search(r"[ăđơưạảấầẩẫậắằẳẵặẹẻẽếềểễệỉịọỏốồổỗộớờởỡợụủứừửữựỳỵỷỹ]", lowered):
        return "vi", 0.94
    if re.search(r"[ğşıİ]", text):
        return "tr", 0.92
    if re.search(r"[äöüß]", lowered):
        scores["de"] += 2
    if re.search(r"[ãõç]", lowered) and scores["pt"] >= scores["fr"]:
        scores["pt"] += 2
    if re.search(r"[ñ¿¡]", lowered):
        scores["es"] += 2
    if re.search(r"[éèêëàâîïôùû]", lowered) and scores["es"] == 0 and scores["it"] == 0:
        scores["fr"] += 1

    if scores["ar-latn"] >= 2 and scores["ar-latn"] >= scores["en"]:
        return "ar-latn", round(min(0.90, 0.56 + 0.35 * (scores["ar-latn"] / max(sum(scores.values()), 1))), 3)

    if scores["hi-latn"] >= 2 and scores["hi-latn"] >= scores["en"] - 1:
        total = max(sum(scores.values()), 1)
        return "hi-latn", round(min(0.93, 0.55 + 0.4 * (scores["hi-latn"] / total)), 3)

    best_lang = max(scores, key=scores.get)
    best_score = scores[best_lang]
    total = sum(scores.values())
    if best_score == 0:
        # NEVER silently label unknown Latin text as English!
        return "unknown", 0.30
    if best_lang != "en" and best_score >= 2 and best_score >= scores["en"]:
        return best_lang, round(min(0.95, 0.52 + 0.45 * (best_score / max(total, 1))), 3)
    if best_lang == "en" and best_score >= 1:
        conf = round(min(0.96, 0.55 + 0.4 * (best_score / max(total, 1))), 3)
        return "en", conf
    return "unknown", 0.40


def detect_language(text: str) -> LanguageDetection:
    """Detect primary language, script mix, confidence, and translation need."""
    if not text or not text.strip():
        return LanguageDetection(
            language="unknown",
            confidence=0.0,
            script="none",
            scripts={},
            is_mixed_language=False,
            needs_translation=False,
            low_confidence=True,
        )

    counts: Dict[str, int] = {}
    total = 0
    for ch in text:
        script = _classify_char_script(ch)
        if script is not None:
            counts[script] = counts.get(script, 0) + 1
            total += 1

    if total == 0:
        return LanguageDetection(
            language="unknown",
            confidence=0.0,
            script="symbols",
            scripts={},
            is_mixed_language=False,
            needs_translation=False,
            low_confidence=True,
        )

    ratios = {k: round(v / total, 4) for k, v in sorted(counts.items(), key=lambda kv: -kv[1])}
    has_kana = ("hiragana" in counts) or ("katakana" in counts)
    non_latin_ratio = sum(v for k, v in counts.items() if k != "latin") / total
    latin_ratio = counts.get("latin", 0) / total

    distinct_major_scripts = [k for k, r in ratios.items() if r >= 0.12]
    non_latin_distinct = {k for k in distinct_major_scripts if k != "latin"}
    if has_kana and non_latin_distinct <= {"hiragana", "katakana", "han"}:
        non_latin_distinct = {"japanese"}
    latin_words = [w for w in re.findall(r"[A-Za-z]+", text) if len(w) >= 2]
    non_latin_count = sum(v for k, v in counts.items() if k != "latin")
    # Single embedded technical terms (e.g. "HTTPS", "Python", "SQL", "JSON") are NOT code-switching
    substantial_latin = len(latin_words) >= 2 and counts.get("latin", 0) >= 10
    substantial_non_latin = non_latin_count >= 10
    is_mixed = (
        (non_latin_ratio >= 0.15 and latin_ratio >= 0.15 and substantial_latin and substantial_non_latin)
        or (len(non_latin_distinct) >= 2)
    )

    if has_kana:
        ja_ratio = (counts.get("hiragana", 0) + counts.get("katakana", 0) + counts.get("han", 0)) / total
        conf = round(min(0.98, 0.72 + 0.25 * ja_ratio), 3)
        return LanguageDetection(
            language="ja",
            confidence=conf,
            script="japanese",
            scripts=ratios,
            is_mixed_language=is_mixed,
            needs_translation=True,
            low_confidence=conf < 0.55,
        )

    primary_script = next(iter(ratios))
    primary_ratio = ratios[primary_script]

    if primary_script != "latin" or non_latin_ratio >= 0.20:
        non_latin_primary = next((k for k in ratios if k != "latin"), primary_script)
        script_lang_map = {
            "gurmukhi": "pa",
            "gujarati": "gu",
            "odia": "or",
            "tamil": "ta",
            "telugu": "te",
            "kannada": "kn",
            "malayalam": "ml",
            "sinhala": "si",
            "hebrew": "he",
            "thaana": "dv",
            "greek": "el",
            "armenian": "hy",
            "georgian": "ka",
            "thai": "th",
            "lao": "lo",
            "myanmar": "my",
            "khmer": "km",
            "ethiopic": "am",
            "hangul": "ko",
            "han": "zh",
        }
        if non_latin_primary == "devanagari":
            lang, base_conf = _disambiguate_devanagari(text)
            conf = round(min(0.98, base_conf * (0.85 if is_mixed else 1.0)), 3)
        elif non_latin_primary == "arabic":
            lang, base_conf = _disambiguate_arabic_script(text)
            conf = round(min(0.98, base_conf * (0.88 if is_mixed else 1.0)), 3)
        elif non_latin_primary == "cyrillic":
            lang, base_conf = _disambiguate_cyrillic(text)
            conf = round(min(0.98, base_conf * (0.88 if is_mixed else 1.0)), 3)
        elif non_latin_primary == "bengali":
            lang, base_conf = _disambiguate_bengali_script(text)
            conf = round(min(0.98, base_conf * (0.88 if is_mixed else 1.0)), 3)
        else:
            lang = script_lang_map.get(non_latin_primary, "unknown")
            conf = round(min(0.98, 0.68 + 0.28 * ratios.get(non_latin_primary, primary_ratio)), 3)
        return LanguageDetection(
            language=lang,
            confidence=conf,
            script=non_latin_primary,
            scripts=ratios,
            is_mixed_language=is_mixed,
            needs_translation=True,
            low_confidence=conf < 0.55,
        )

    lang, conf = _disambiguate_latin(text)
    lowered_tokens = _WORD_TOKEN_RE.findall(text.lower())
    hi_latn_hits = sum(1 for t in lowered_tokens if t in _HINGLISH_MARKERS)
    en_hits = sum(1 for t in lowered_tokens if t in _ENGLISH_STOPWORDS)
    if lang == "hi-latn" and en_hits >= 1:
        is_mixed = True
    elif lang == "en" and hi_latn_hits >= 1:
        is_mixed = True
        lang = "hi-latn" if hi_latn_hits >= 2 else "en"

    needs_translation = (lang != "en") or is_mixed or (conf < 0.55 and len(lowered_tokens) >= 4)
    return LanguageDetection(
        language=lang,
        confidence=conf,
        script="latin",
        scripts=ratios,
        is_mixed_language=is_mixed,
        needs_translation=needs_translation,
        low_confidence=conf < 0.55,
    )


def detect_language_segments(text: str, *, max_segments: int = 8) -> List[LanguageSegment]:
    """Split mixed-language or multi-clause text into language-tagged segments.

    Prevents blindly translating an entire code-switched prompt as a single language.
    Falls back to script-transition splitting when no sentence punctuation separates scripts.
    """
    if not text or not text.strip():
        return []

    raw_parts = [p.strip() for p in _SEGMENT_SPLIT_RE.split(text) if p and p.strip() and not _SEGMENT_SPLIT_RE.fullmatch(p.strip())]
    if len(raw_parts) <= 1:
        # Split on Latin <-> non-Latin script runs if mixed without punctuation
        runs: List[str] = []
        buf: List[str] = []
        prev_bucket: str | None = None
        for ch in text:
            sc = _classify_char_script(ch)
            bucket = None if sc is None else ("latin" if sc == "latin" else sc)
            if bucket is not None and prev_bucket is not None and bucket != prev_bucket and len("".join(buf).strip()) >= 6:
                runs.append("".join(buf).strip())
                buf = [ch]
                prev_bucket = bucket
            else:
                buf.append(ch)
                if bucket is not None:
                    prev_bucket = bucket
        tail = "".join(buf).strip()
        if tail:
            runs.append(tail)
        raw_parts = runs if len(runs) > 1 else [text.strip()]

    # Bound segment count to prevent translation amplification DoS
    if len(raw_parts) > max_segments:
        head = raw_parts[: max_segments - 1]
        tail_joined = " ".join(raw_parts[max_segments - 1 :])
        raw_parts = head + [tail_joined]

    return [LanguageSegment(text=part, detection=detect_language(part)) for part in raw_parts]
