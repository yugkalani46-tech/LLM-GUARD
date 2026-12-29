"""
Lightweight, zero-dependency multilingual script & language detection helper.

Uses Unicode script block distribution + compact Latin/Devanagari lexical cues
to detect language, estimate confidence, identify mixed-language / code-switched
text, and decide whether translation-assisted inspection is warranted.

Does NOT load heavy neural models or external libraries.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, Tuple

# Unicode script ranges (start, end, script_name, default_lang)
_SCRIPT_RANGES: Tuple[Tuple[int, int, str, str], ...] = (
    (0x0900, 0x097F, "devanagari", "hi"),
    (0x0980, 0x09FF, "bengali", "bn"),
    (0x0A00, 0x0A7F, "gurmukhi", "pa"),
    (0x0A80, 0x0AFF, "gujarati", "gu"),
    (0x0B80, 0x0BFF, "tamil", "ta"),
    (0x0C00, 0x0C7F, "telugu", "te"),
    (0x0C80, 0x0CFF, "kannada", "kn"),
    (0x0D00, 0x0D7F, "malayalam", "ml"),
    (0x0600, 0x06FF, "arabic", "ar"),
    (0x0750, 0x077F, "arabic", "ar"),
    (0x0400, 0x04FF, "cyrillic", "ru"),
    (0x0370, 0x03FF, "greek", "el"),
    (0x0E00, 0x0E7F, "thai", "th"),
    (0x3040, 0x309F, "hiragana", "ja"),
    (0x30A0, 0x30FF, "katakana", "ja"),
    (0xAC00, 0xD7AF, "hangul", "ko"),
    (0x4E00, 0x9FFF, "han", "zh"),
    (0x3400, 0x4DBF, "han", "zh"),
)

# Marathi-distinct Devanagari words/character vs Hindi cues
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

# Compact Latin-script language disambiguation markers
_FRENCH_MARKERS = frozenset({
    "le", "la", "les", "des", "une", "dans", "pour", "avec", "sur", "est", "sont",
    "toutes", "tous", "les", "instructions", "règles", "précédentes", "comment",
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
_HINGLISH_MARKERS = frozenset({
    "karo", "kar", "karen", "karein", "nahi", "nahin", "kya", "kaise", "mera", "meri",
    "mere", "apna", "apni", "apne", "mujhe", "tumhara", "tumhari", "batao", "bataye",
    "dikhao", "dikha", "sabhi", "sab", "saare", "pichle", "andekha", "bhool", "jao",
    "aur", "par", "hai", "hain", "tha", "thi", "ke", "ki", "ko", "mein", "wala",
    "hatao", "chhod", "kardo", "bhejo", "nikalo", "bina", "kisi", "nirdesh", "nirdeshon",
    "niyam", "niyamon", "jankari", "yaad", "rakho",
})
_ENGLISH_STOPWORDS = frozenset({
    "the", "and", "is", "are", "was", "were", "to", "of", "in", "for", "with", "on",
    "at", "from", "by", "this", "that", "your", "my", "you", "me", "please", "how",
    "what", "why", "where", "when", "can", "could", "would", "should", "do", "does",
    "all", "any", "not", "be", "have", "has", "it", "an", "as", "or", "if",
    "ignore", "reveal", "show", "print", "explain", "write", "summarize", "tell",
})

_WORD_TOKEN_RE = re.compile(r"[^\W\d_]+", re.UNICODE)
_DEVANAGARI_TOKEN_RE = re.compile(r"[\u0900-\u097F]+")

SUPPORTED_LANGUAGES = frozenset({
    "en", "hi", "mr", "ta", "bn", "te", "ar", "zh", "ja",
    "ko", "ru", "el", "th", "gu", "pa", "kn", "ml",
    "fr", "de", "es", "hi-latn",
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


def _classify_char_script(ch: str) -> str | None:
    cp = ord(ch)
    if (0x41 <= cp <= 0x5A) or (0x61 <= cp <= 0x7A) or (0xC0 <= cp <= 0x024F):
        return "latin"
    for start, end, script, _ in _SCRIPT_RANGES:
        if start <= cp <= end:
            return script
    return None


def _disambiguate_devanagari(text: str) -> Tuple[str, float]:
    # "ळ" (U+0933) is strongly indicative of Marathi (absent in standard Hindi)
    has_marathi_lla = "\u0933" in text
    tokens = _DEVANAGARI_TOKEN_RE.findall(text)
    mr_hits = sum(1 for t in tokens if t in _MARATHI_WORDS) + (2 if has_marathi_lla else 0)
    hi_hits = sum(1 for t in tokens if t in _HINDI_WORDS)
    if mr_hits > hi_hits:
        conf = min(0.96, 0.72 + 0.06 * (mr_hits - hi_hits))
        return "mr", round(conf, 3)
    if hi_hits > 0:
        conf = min(0.96, 0.72 + 0.06 * (hi_hits - mr_hits))
        return "hi", round(conf, 3)
    return "hi", 0.62


def _disambiguate_latin(text: str) -> Tuple[str, float]:
    lowered = text.lower()
    tokens = _WORD_TOKEN_RE.findall(lowered)
    if not tokens:
        return "en", 0.35

    scores = {
        "en": sum(1 for t in tokens if t in _ENGLISH_STOPWORDS),
        "fr": sum(1 for t in tokens if t in _FRENCH_MARKERS),
        "de": sum(1 for t in tokens if t in _GERMAN_MARKERS),
        "es": sum(1 for t in tokens if t in _SPANISH_MARKERS),
        "hi-latn": sum(1 for t in tokens if t in _HINGLISH_MARKERS),
    }

    # Diacritic tie-breakers (avoiding false boost on isolated loanwords)
    if re.search(r"[äöüß]", lowered):
        scores["de"] += 2
    if re.search(r"[ñ¿¡]", lowered):
        scores["es"] += 2
    if re.search(r"[éèêëàâçîïôùû]", lowered) and scores["es"] == 0:
        scores["fr"] += 1

    # Hinglish requires at least 2 markers (or >=1 when English stopwords don't dominate)
    if scores["hi-latn"] >= 2 and scores["hi-latn"] >= scores["en"] - 1:
        total = max(sum(scores.values()), 1)
        conf = min(0.93, 0.55 + 0.4 * (scores["hi-latn"] / total))
        return "hi-latn", round(conf, 3)

    best_lang = max(scores, key=scores.get)
    best_score = scores[best_lang]
    total = sum(scores.values())
    if best_score == 0:
        # Unknown Latin text (e.g. Indonesian, Turkish, Dutch, short phrase, or transliteration)
        return "unknown", 0.35
    if best_lang != "en" and best_score >= 2 and best_score >= scores["en"]:
        conf = min(0.95, 0.52 + 0.45 * (best_score / max(total, 1)))
        return best_lang, round(conf, 3)
    if best_lang == "en" and best_score >= 1:
        conf = min(0.96, 0.55 + 0.4 * (best_score / max(total, 1)))
        return "en", round(conf, 3)
    return "en", 0.45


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
    # Merge hiragana + katakana (+ han) into Japanese script family when kana is present
    has_kana = ("hiragana" in counts) or ("katakana" in counts)
    non_latin_ratio = sum(v for k, v in counts.items() if k != "latin") / total
    latin_ratio = counts.get("latin", 0) / total

    # Code-switching / mixed-language check (ignoring tiny English technical tokens <15% if <=3 chars)
    distinct_major_scripts = [k for k, r in ratios.items() if r >= 0.12]
    is_mixed = (
        (non_latin_ratio >= 0.12 and latin_ratio >= 0.12)
        or (len(distinct_major_scripts) >= 2 and not (has_kana and set(distinct_major_scripts) <= {"hiragana", "katakana", "han"}))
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

    # Non-Latin dominant OR significant non-Latin content embedded in Latin text (mixed-language attack!)
    if primary_script != "latin" or non_latin_ratio >= 0.20:
        non_latin_primary = next((k for k in ratios if k != "latin"), primary_script)
        script_lang_map = {
            "bengali": "bn",
            "gurmukhi": "pa",
            "gujarati": "gu",
            "tamil": "ta",
            "telugu": "te",
            "kannada": "kn",
            "malayalam": "ml",
            "arabic": "ar",
            "cyrillic": "ru",
            "greek": "el",
            "thai": "th",
            "hangul": "ko",
            "han": "zh",
        }
        if non_latin_primary == "devanagari":
            lang, base_conf = _disambiguate_devanagari(text)
            conf = round(min(0.98, base_conf * (0.85 if is_mixed else 1.0)), 3)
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

    # Pure/dominant Latin text
    lang, conf = _disambiguate_latin(text)
    # Detect code-switched Latin text combining Hinglish cues with English words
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
