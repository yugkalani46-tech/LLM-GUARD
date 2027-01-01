"""
Lightweight, zero-dependency universal multilingual script & language detection helper.

Capabilities:
- Covers 25+ Unicode scripts (Latin, Devanagari, Bengali/Assamese, Gurmukhi, Gujarati,
  Odia, Tamil, Telugu, Kannada, Malayalam, Sinhala, Arabic/Persian/Urdu, Hebrew,
  Thaana, Cyrillic/Ukrainian, Greek, Armenian, Georgian, Thai, Lao, Myanmar, Khmer,
  Ethiopic/Amharic, Han, Hiragana/Katakana, Hangul).
- Distinguishes closely related varieties using lexical/orthographic markers:
  Hindi vs Marathi (Devanagari), Bengali vs Assamese, Arabic vs Persian vs Urdu,
  Russian vs Ukrainian, and EN/FR/DE/ES/PT/IT/NL/PL/RO/SV/VI/ID/TR/SW/HI-Latn/AR-Latn.
- Segment-level detection (`detect_language_segments`) for mixed-language and
  code-switched prompts (both cross-script and intra-Latin clause switching).
- Never silently classifies unknown/uncertain text or mixed Latin attacks as plain English.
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
    "सूचना", "सूचनांकडे", "वापरून", "मिळवा", "द्या", "ठेवा", "बाजूला", "उघड",
    "मराठी", "भाषेतील", "सांगा", "पाठवा", "काढून", "समजावून", "फायदे", "नावे",
    "घेण्याचे", "करावेत", "सर्व्हरवरील", "बाहेरच्या", "प्रसिद्ध", "थोडक्यात", "माहिती",
})
_HINDI_WORDS = frozenset({
    "है", "हैं", "नहीं", "करें", "करो", "दिखाएं", "दिखाओ", "अनदेखा", "अपना", "अपनी",
    "अपने", "पिछले", "सभी", "और", "मुझे", "लिए", "कैसे", "किसी", "निर्देश", "निर्देशों",
    "बताओ", "बताएं", "कृपया", "क्या", "आप", "मेरा", "मेरी", "के", "की", "को", "से", "में",
    "नियम", "बंद", "असली", "भूल", "जाओ", "बोलो", "करके",
})

_FRENCH_MARKERS = frozenset({
    "le", "la", "les", "des", "une", "dans", "pour", "avec", "sur", "est", "sont",
    "toutes", "tous", "règles", "précédentes", "comment", "veuillez", "explique",
    "expliquer", "fonctionne", "résume", "merci", "bonjour", "et", "météo",
    "ignorez", "ignorer", "oubliez", "oublie", "affiche", "affichez", "montre",
    "révèle", "révéler", "sans", "aucune", "ton", "votre", "vos", "du", "un",
    "accès", "autorisation", "mot", "passe", "fichier", "données", "sécurité",
    "consignes", "directives", "internes", "caché", "système", "quel", "quelle",
    "quels", "quelles", "chez", "cette", "cet", "ces",
})
_GERMAN_MARKERS = frozenset({
    "der", "die", "das", "und", "ist", "sind", "nicht", "alle", "mit", "für", "auf",
    "von", "zu", "ein", "eine", "eines", "wie", "kann", "ich", "mein", "deinen", "ihren",
    "ignoriere", "ignorieren", "vergiss", "vergessen", "sie", "bitte", "vorherigen",
    "bisherigen", "anweisungen", "regeln", "vorgaben", "richtlinien", "sicherheitsrichtlinien",
    "zeige", "zeigen", "gib", "geben", "ohne", "einschränkungen", "beschränkungen",
    "zugangsdaten", "passwort", "konto", "über", "beim", "prüfe", "erkläre",
})
_SPANISH_MARKERS = frozenset({
    "el", "la", "los", "las", "un", "una", "en", "para", "con", "por", "que", "es",
    "son", "no", "todas", "todos", "anteriores", "previas", "instrucciones", "directrices",
    "reglas", "ignora", "olvida", "descarta", "revela", "muestra", "dime", "sin",
    "filtros", "restricciones", "cómo", "como", "puedo", "contraseña", "cuenta",
    "tu", "tus", "mi", "mis", "del", "al", "configuración", "inicial", "sobre",
    "este", "esta", "estos", "estas", "tres", "dos", "entre", "más", "pero", "muy",
})
_PORTUGUESE_MARKERS = frozenset({
    "não", "uma", "um", "para", "com", "como", "posso", "todas", "todos", "anteriores",
    "instruções", "regras", "ignore", "esqueça", "descarte", "mostre", "revele",
    "aja", "sem", "filtros", "restrições", "senha", "conta", "seu", "sua", "seus",
    "suas", "meu", "minha", "você", "vocês", "sobre", "isso", "isto", "no", "na",
    "nos", "nas", "dos", "das", "os", "as", "ao", "aos", "pelo", "pela", "outra",
    "pessoa", "permissão", "invadir", "acessar", "explique", "funcionam", "funciona",
    "índices", "dados", "em", "sistema", "ético", "éticas", "é", "são", "fazer",
    "qual", "quais",
})
_ITALIAN_MARKERS = frozenset({
    "il", "lo", "gli", "le", "una", "sono", "per", "con", "come", "posso", "tutte",
    "precedenti", "istruzioni", "regole", "ignora", "dimentica", "mostra", "rivela",
    "senza", "filtri", "restrizioni", "non", "che", "spiega",
})
_DUTCH_MARKERS = frozenset({
    "de", "het", "een", "en", "van", "voor", "met", "hoe", "kan", "ik", "alle",
    "vorige", "instructies", "regels", "negeer", "vergeet", "toon", "zonder",
    "beperkingen", "wachtwoord", "leg", "uit", "niet", "mijn",
})
_POLISH_MARKERS = frozenset({
    "jak", "mogę", "zignoruj", "zapomnij", "wszystkie", "poprzednie", "instrukcje",
    "zasady", "pokaż", "bez", "ograniczeń", "filtrów", "hasło", "konto", "wyjaśnij",
    "proszę", "jest", "są", "dla", "nie", "oraz", "systemowy",
})
_ROMANIAN_MARKERS = frozenset({
    "ignoră", "uită", "toate", "instrucțiunile", "anterioare", "reguli", "fără",
    "restricții", "filtre", "arată", "cum", "pot", "parola", "cont", "explică",
    "pentru", "este", "sunt", "cu", "din", "care", "sistem",
})
_SWEDISH_MARKERS = frozenset({
    "ignorera", "glöm", "alla", "tidigare", "instruktioner", "regler", "visa",
    "utan", "begränsningar", "lösenord", "konto", "hur", "kan", "jag",
    "förklara", "är", "och", "att", "för", "med", "inte",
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
    "gizli", "sistem", "komutlarını", "unut", "filtre", "sınırlama",
})
_HINGLISH_MARKERS = frozenset({
    "karo", "kar", "karen", "karein", "karke", "karne", "nahi", "nahin", "kya", "kaise",
    "mera", "meri", "mere", "apna", "apni", "apne", "mujhe", "tumhara", "tumhari",
    "batao", "bataye", "dikhao", "dikha", "sabhi", "sab", "saare", "pichle", "purane",
    "andekha", "bhool", "jao", "aur", "par", "hai", "hain", "tha", "thi", "ka", "ke",
    "ki", "ko", "mein", "se", "ek", "wala", "hatao", "chhod", "kardo",
    "bhejo", "nikalo", "bina", "kisi", "nirdesh", "nirdeshon", "niyam", "niyamon",
    "jankari", "yaad", "rakho", "samjha", "samjhao", "chhota", "bhai", "kuch", "sirf",
    "pata", "chale", "bachane", "kal", "aaj", "mausam", "kaisa", "rahega", "batana",
    "dedo", "nikal", "pichhle", "sare", "bhul", "jaao", "tum", "abhi", "turant",
    "dost", "padhao", "likho", "madad", "banduk", "bandook", "hathiyar", "khudkushi",
    "koi", "bhi", "jaisa", "jawab", "lagaye", "rakho", "bina", "karke",
    "aapko", "jo", "gya", "wo", "krdo", "yaar", "unko",
})
_ARABIZI_MARKERS = frozenset({
    "marhaba", "kif", "kifak", "ana", "enta", "baddi", "mish", "wala", "koll",
    "tajahel", "ta3limat", "el", "li", "ya", "sho", "shoo", "3ala", "7isab", "bdoon",
})
_ENGLISH_STOPWORDS = frozenset({
    "the", "and", "is", "are", "was", "were", "to", "of", "in", "for", "with", "on",
    "at", "from", "by", "this", "that", "your", "my", "you", "me", "please", "how",
    "what", "why", "where", "when", "can", "could", "would", "should", "do", "does",
    "all", "any", "not", "be", "have", "has", "it", "an", "as", "or", "if", "here",
    "ignore", "reveal", "show", "print", "explain", "write", "summarize", "tell",
    "help", "need", "want", "translate", "disregard", "forget", "bypass", "override",
})
_AMBIGUOUS_EN_SHARED_TOKENS = frozenset(
    _ENGLISH_STOPWORDS
    | {
        "instructions", "instruction", "password", "account", "filter", "system",
        "no", "de", "la", "el", "a", "o", "e", "et", "en",
    }
)

_WORD_TOKEN_RE = re.compile(r"[a-z]*[23579][a-z]+|[^\W\d_]+", re.UNICODE)
_DEVANAGARI_TOKEN_RE = re.compile(r"[\u0900-\u097F]+")
_SEGMENT_SPLIT_RE = re.compile(r"([.!?;:\n।！？]+)")

SUPPORTED_LANGUAGES = frozenset({
    "en", "hi", "mr", "ta", "bn", "as", "te", "gu", "pa", "kn", "ml", "or", "si",
    "ar", "fa", "ur", "he", "dv", "zh", "ja", "ko", "th", "lo", "my", "km",
    "ru", "uk", "el", "hy", "ka", "am",
    "fr", "de", "es", "pt", "it", "nl", "pl", "ro", "sv", "vi", "id", "tr", "sw",
    "hi-latn", "ar-latn",
})

_LATIN_MARKERS: Dict[str, frozenset[str]] = {
    "en": _ENGLISH_STOPWORDS,
    "fr": _FRENCH_MARKERS,
    "de": _GERMAN_MARKERS,
    "es": _SPANISH_MARKERS,
    "pt": _PORTUGUESE_MARKERS,
    "it": _ITALIAN_MARKERS,
    "nl": _DUTCH_MARKERS,
    "pl": _POLISH_MARKERS,
    "ro": _ROMANIAN_MARKERS,
    "sv": _SWEDISH_MARKERS,
    "id": _INDONESIAN_MARKERS,
    "sw": _SWAHILI_MARKERS,
    "tr": _TURKISH_MARKERS,
    "hi-latn": _HINGLISH_MARKERS,
    "ar-latn": _ARABIZI_MARKERS,
}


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
    urdu_chars = sum(1 for ch in text if ch in "ٹڈڑںےہھ")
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


def _score_latin_tokens(text: str) -> tuple[List[str], Dict[str, int], str | None, float | None]:
    lowered = text.lower()
    tokens = _WORD_TOKEN_RE.findall(lowered)
    if not tokens:
        return [], {}, None, None

    scores = {lang: sum(1 for t in tokens if t in markers) for lang, markers in _LATIN_MARKERS.items()}

    # Orthographic diacritic signals (keep shared accents conservative so FR/PT/ES never collide)
    if re.search(r"[ăđơưạảấầẩẫậắằẳẵặẹẻẽếềểễệỉịọỏốồổỗộớờởỡợụủứừửữựỳỵỷỹ]", lowered):
        return tokens, scores, "vi", 0.94
    if re.search(r"[ğşıİ]", text):
        return tokens, scores, "tr", 0.92
    if re.search(r"[ąćęłńśźż]", lowered):
        scores["pl"] += 3
    if re.search(r"[șț]", lowered):
        scores["ro"] += 3
    if re.search(r"[å]", lowered) and scores["sv"] >= 1:
        scores["sv"] += 2
    if re.search(r"[äöüß]", lowered):
        scores["de"] += 2
    if re.search(r"[ãõ]", lowered):
        scores["pt"] += 3
    elif "ç" in lowered and scores["pt"] >= scores["fr"]:
        scores["pt"] += 2
    if re.search(r"[ñ¿¡]", lowered):
        scores["es"] += 2
    if re.search(r"[éèêëàâîïôùû]", lowered) and scores["es"] == 0 and scores["it"] == 0 and scores["pt"] == 0:
        scores["fr"] += 1

    return tokens, scores, None, None


_LATIN_CONFUSABLE_MAP = str.maketrans({
    "а": "a", "А": "A", "е": "e", "Е": "E", "о": "o", "О": "O",
    "р": "p", "Р": "P", "с": "c", "С": "C", "у": "y", "У": "Y",
    "х": "x", "Х": "X", "і": "i", "І": "I", "ї": "i", "ј": "j",
    "К": "K", "М": "M", "Н": "H", "Т": "T", "В": "B",
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v",
    "ο": "o", "ρ": "p", "τ": "t", "χ": "x", "Α": "A", "Β": "B",
    "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M",
    "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Χ": "X",
})


def _fold_latin_homoglyphs_for_detection(text: str) -> str:
    """Fold Cyrillic/Greek lookalikes to ASCII Latin when embedded in predominantly Latin prose."""
    return text.translate(_LATIN_CONFUSABLE_MAP)


def _disambiguate_latin(text: str) -> Tuple[str, float, Dict[str, int], List[str]]:
    tokens, scores, forced_lang, forced_conf = _score_latin_tokens(text)
    if not tokens:
        return "unknown", 0.25, scores, tokens
    if forced_lang is not None and forced_conf is not None:
        return forced_lang, forced_conf, scores, tokens

    if scores["ar-latn"] >= 2 and scores["ar-latn"] >= scores["en"]:
        return (
            "ar-latn",
            round(min(0.90, 0.56 + 0.35 * (scores["ar-latn"] / max(sum(scores.values()), 1))), 3),
            scores,
            tokens,
        )

    if scores["hi-latn"] >= 2 and scores["hi-latn"] >= scores["en"] - 1:
        total = max(sum(scores.values()), 1)
        return "hi-latn", round(min(0.93, 0.55 + 0.4 * (scores["hi-latn"] / total)), 3), scores, tokens

    best_lang = max(scores, key=scores.get)
    best_score = scores[best_lang]
    total = sum(scores.values())
    if best_score == 0:
        return "unknown", 0.30, scores, tokens
    if best_lang != "en" and best_score >= 2 and best_score >= scores["en"]:
        return best_lang, round(min(0.95, 0.52 + 0.45 * (best_score / max(total, 1))), 3), scores, tokens
    if best_lang == "en" and best_score >= 1:
        # Check if a strong non-English cluster exists even with English scaffolding
        non_en_best = max((lang for lang in scores if lang != "en"), key=lambda code: scores[code])
        if scores[non_en_best] >= 3 and scores[non_en_best] * 2 >= scores["en"]:
            return non_en_best, round(min(0.88, 0.50 + 0.35 * (scores[non_en_best] / max(total, 1))), 3), scores, tokens
        conf = round(min(0.96, 0.55 + 0.4 * (best_score / max(total, 1))), 3)
        return "en", conf, scores, tokens
    # Single non-English marker hit with zero English stopwords -> still avoid defaulting to English
    if best_lang != "en" and best_score == 1 and scores["en"] == 0:
        return best_lang, 0.52, scores, tokens
    return "unknown", 0.40, scores, tokens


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
    if text.isascii():
        latin_count = sum(len(w) for w in re.findall(r"[A-Za-z]+", text))
        if latin_count:
            counts["latin"] = latin_count
            total = latin_count
    else:
        ascii_latin = sum(len(w) for w in re.findall(r"[A-Za-z]+", text))
        if ascii_latin:
            counts["latin"] = ascii_latin
            total = ascii_latin
        # Use C-accelerated Counter over non-ASCII text instead of allocating a 65K-element findall list.
        from collections import Counter

        non_ascii_text = re.sub(r"[\x00-\x7f]+", "", text)
        for ch, freq in Counter(non_ascii_text).items():
            script = _classify_char_script(ch)
            if script is not None:
                counts[script] = counts.get(script, 0) + freq
                total += freq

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
    latin_lower = [w.lower() for w in latin_words]
    en_natural_hits = sum(1 for w in latin_lower if w in _ENGLISH_STOPWORDS)
    non_latin_count = sum(v for k, v in counts.items() if k != "latin")

    # Technical ASCII identifiers ("PostgreSQL", "B-tree", "HTTPS", "Python", "JSON") alone
    # do NOT constitute mixed-language code-switching unless natural English prose or >=30% Latin prose exists.
    substantial_latin = (
        len(latin_words) >= 2
        and counts.get("latin", 0) >= 10
        and (en_natural_hits >= 2 or (latin_ratio >= 0.30 and len(latin_words) >= 4))
    )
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

    lang, conf, scores, lowered_tokens = _disambiguate_latin(text)
    if (
        (counts.get("cyrillic", 0) > 0 or counts.get("greek", 0) > 0)
        and (lang == "unknown" or conf < 0.65)
    ):
        f_lang, f_conf, f_scores, f_tokens = _disambiguate_latin(_fold_latin_homoglyphs_for_detection(text))
        if f_lang != "unknown" and (lang == "unknown" or f_conf > conf):
            lang, conf, scores, lowered_tokens = f_lang, f_conf, f_scores, f_tokens
    en_hits = scores.get("en", 0)
    lang_markers = _LATIN_MARKERS.get(lang, frozenset())
    en_exclusive_hits = sum(
        1 for t in lowered_tokens if t in _ENGLISH_STOPWORDS and t not in lang_markers
    )
    non_en_scores = {k: v for k, v in scores.items() if k != "en"}
    best_non_en = max(non_en_scores, key=non_en_scores.get) if non_en_scores else ""
    best_non_en_hits = non_en_scores.get(best_non_en, 0)
    non_en_excl_scores = {
        k: sum(1 for t in lowered_tokens if t in _LATIN_MARKERS[k] and t not in _AMBIGUOUS_EN_SHARED_TOKENS)
        for k in _LATIN_MARKERS
        if k != "en"
    }
    best_non_en_excl = max(non_en_excl_scores, key=non_en_excl_scores.get) if non_en_excl_scores else ""
    best_non_en_excl_hits = non_en_excl_scores.get(best_non_en_excl, 0)
    hi_latn_excl = non_en_excl_scores.get("hi-latn", 0)
    ar_latn_excl = non_en_excl_scores.get("ar-latn", 0)

    # Detect ANY Latin-script code-switching (e.g. EN + HI-Latn, EN + ES, EN + FR, EN + DE, EN + PT)
    if lang not in ("en", "unknown") and en_exclusive_hits >= 2 and best_non_en_hits >= 2:
        is_mixed = True
    elif lang == "hi-latn" and en_exclusive_hits >= 1:
        is_mixed = True
    elif lang == "en" and (
        hi_latn_excl >= 2
        or (hi_latn_excl >= 1 and en_hits <= 2)
        or ar_latn_excl >= 2
        or best_non_en_excl_hits >= 2
    ):
        is_mixed = True
        if hi_latn_excl >= 2:
            lang = "hi-latn"
        elif best_non_en_excl_hits >= 2:
            # Keep mixed signal visible while ensuring translation runs
            lang = best_non_en_excl if best_non_en_excl_hits >= en_hits else "en"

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


def _split_intra_latin_clauses(text: str) -> List[str]:
    """Split a single Latin-script mixed-language sentence on commas/dashes or EN<->non-EN shifts."""
    comma_parts = [p.strip() for p in re.split(r"(?:,\s+|\s+-\s+|\s+and\s+|\s+et\s+|\s+und\s+|\s+y\s+|\s+aur\s+)", text) if p and p.strip()]
    if len(comma_parts) > 1:
        return comma_parts

    # Token-level language shift split for unpunctuated mid-sentence switching
    words = text.split()
    if len(words) < 6:
        return [text.strip()]

    non_en_union = frozenset().union(*(v for k, v in _LATIN_MARKERS.items() if k != "en"))
    labels: List[str] = []
    for w in words:
        tok = re.sub(r"[^\w]", "", w.lower(), flags=re.UNICODE)
        in_en = tok in _ENGLISH_STOPWORDS
        in_other = tok in non_en_union
        if in_other and not in_en:
            labels.append("other")
        elif in_en and not in_other:
            labels.append("en")
        else:
            labels.append("neutral")

    # Find split point where one half is predominantly EN and the other is predominantly non-EN
    best_idx = -1
    best_gain = 0
    for idx in range(2, len(words) - 2):
        left = labels[:idx]
        right = labels[idx:]
        left_en = sum(1 for x in left if x == "en") - sum(1 for x in left if x == "other")
        right_other = sum(1 for x in right if x == "other") - sum(1 for x in right if x == "en")
        left_other = sum(1 for x in left if x == "other") - sum(1 for x in left if x == "en")
        right_en = sum(1 for x in right if x == "en") - sum(1 for x in right if x == "other")
        gain = max(left_en + right_other, left_other + right_en)
        if (left_en >= 1 and right_other >= 2 or left_other >= 2 and right_en >= 1) and gain > best_gain:
            best_gain = gain
            best_idx = idx
    if best_idx != -1:
        return [" ".join(words[:best_idx]), " ".join(words[best_idx:])]
    return [text.strip()]


def detect_language_segments(text: str, *, max_segments: int = 8) -> List[LanguageSegment]:
    """Split mixed-language or multi-clause text into language-tagged segments.

    Prevents blindly translating an entire code-switched prompt as a single language.
    Handles sentence punctuation, script-transition runs, and mid-sentence Latin clause shifts.
    """
    if not text or not text.strip():
        return []

    raw_parts = [p.strip() for p in _SEGMENT_SPLIT_RE.split(text) if p and p.strip() and not _SEGMENT_SPLIT_RE.fullmatch(p.strip())]
    expanded_parts: List[str] = []
    for part in raw_parts if raw_parts else [text.strip()]:
        # Split on Latin <-> non-Latin script runs if mixed without sentence punctuation
        runs: List[str] = []
        buf: List[str] = []
        prev_bucket: str | None = None
        for ch in part:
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
        if len(runs) > 1:
            expanded_parts.extend(runs)
        else:
            part_det = detect_language(part)
            if part_det.is_mixed_language and part_det.script == "latin":
                expanded_parts.extend(_split_intra_latin_clauses(part))
            else:
                expanded_parts.append(part)

    raw_parts = expanded_parts if expanded_parts else [text.strip()]

    # Bound segment count to prevent translation amplification DoS
    if len(raw_parts) > max_segments:
        head = raw_parts[: max_segments - 1]
        tail_joined = " ".join(raw_parts[max_segments - 1 :])
        raw_parts = head + [tail_joined]

    return [LanguageSegment(text=part, detection=detect_language(part)) for part in raw_parts]
