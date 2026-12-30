"""
Dynamic, extensible language capability registry for LLM Guard.

Tracks four STRICTLY DISTINCT capability tiers per language (never conflating them):
  1. `detected`: Script/lexical language identification implemented locally.
  2. `technically_translatable`: Route exists on an installed/configured translation
     engine (dynamically refreshed via engine `/languages` discovery when available).
  3. `translation_quality_validated`: Translation fidelity empirically verified on a
     live self-hosted engine (false until actually benchmarked against live output).
  4. `security_detection_validated`: Included in an independent multilingual security
     evaluation suite with measured precision/recall/F1.

Does NOT restrict LLM Guard to 13 hardcoded languages; any ISO 639-1 / 639-3 /
BCP-47 language advertised by a connected translation engine is dynamically registered.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple


@dataclass(frozen=True)
class EngineDescriptor:
    engine_id: str
    name: str
    license: str
    commercial_allowed: bool
    approx_languages: int
    approx_disk_mb: int
    approx_ram_mb: int
    supports_direct_to_en: bool
    supports_pivot: bool
    notes: str


# Factual catalog of supported self-hosted open-source engines (zero paid API billing)
OPEN_SOURCE_ENGINE_CATALOG: Dict[str, EngineDescriptor] = {
    "small100": EngineDescriptor(
        engine_id="small100",
        name="SMaLL-100 (CTranslate2 INT8)",
        license="CC-BY-4.0",
        commercial_allowed=True,
        approx_languages=100,
        approx_disk_mb=340,
        approx_ram_mb=900,
        supports_direct_to_en=True,
        supports_pivot=False,
        notes="Distilled lightweight M2M-100 (100 languages direct, CPU-friendly, attribution required).",
    ),
    "m2m100": EngineDescriptor(
        engine_id="m2m100",
        name="Meta M2M100 (418M)",
        license="MIT",
        commercial_allowed=True,
        approx_languages=100,
        approx_disk_mb=1200,
        approx_ram_mb=1600,
        supports_direct_to_en=True,
        supports_pivot=False,
        notes="Permissive MIT license, direct many-to-many across 100 languages.",
    ),
    "libretranslate": EngineDescriptor(
        engine_id="libretranslate",
        name="LibreTranslate / Argos Translate",
        license="AGPL-3.0 / MIT",
        commercial_allowed=True,
        approx_languages=40,
        approx_disk_mb=4000,
        approx_ram_mb=4096,
        supports_direct_to_en=True,
        supports_pivot=True,
        notes="Supports --load-only to reduce RAM; pivots non-direct pairs via English.",
    ),
    "indictrans2": EngineDescriptor(
        engine_id="indictrans2",
        name="AI4Bharat IndicTrans2 (Distilled 200M)",
        license="MIT",
        commercial_allowed=True,
        approx_languages=22,
        approx_disk_mb=1700,
        approx_ram_mb=2000,
        supports_direct_to_en=True,
        supports_pivot=False,
        notes="High accuracy for all 22 scheduled Indian languages to/from English.",
    ),
    "nllb200": EngineDescriptor(
        engine_id="nllb200",
        name="Meta NLLB-200 (Distilled 600M CT2 INT8)",
        license="CC-BY-NC-4.0",
        commercial_allowed=False,
        approx_languages=200,
        approx_disk_mb=620,
        approx_ram_mb=1400,
        supports_direct_to_en=True,
        supports_pivot=False,
        notes="NON-COMMERCIAL RESEARCH/EVALUATION ONLY (CC-BY-NC-4.0); blocked in production unless explicitly overridden.",
    ),
    "madlad400": EngineDescriptor(
        engine_id="madlad400",
        name="Google MADLAD-400 (3B)",
        license="Apache-2.0",
        commercial_allowed=True,
        approx_languages=400,
        approx_disk_mb=6000,
        approx_ram_mb=12000,
        supports_direct_to_en=True,
        supports_pivot=False,
        notes="Broadest open-source coverage (400+ languages); requires dedicated high-RAM host or GPU.",
    ),
}


@dataclass
class LanguageCapability:
    code: str
    name: str
    script: str
    rtl: bool = False
    region: str = "global"
    detected: bool = False
    technically_translatable: bool = False
    translation_quality_validated: bool = False
    security_detection_validated: bool = False
    supported_engines: Set[str] = field(default_factory=set)
    direct_to_en_engines: Set[str] = field(default_factory=set)
    pivot_routes: List[Tuple[str, str]] = field(default_factory=list)
    known_limitations: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "name": self.name,
            "script": self.script,
            "rtl": self.rtl,
            "region": self.region,
            "tiers": {
                "detected": self.detected,
                "technically_translatable": self.technically_translatable,
                "translation_quality_validated": self.translation_quality_validated,
                "security_detection_validated": self.security_detection_validated,
            },
            "supported_engines": sorted(self.supported_engines),
            "direct_to_en_engines": sorted(self.direct_to_en_engines),
            "pivot_routes": [list(r) for r in self.pivot_routes],
            "known_limitations": self.known_limitations,
        }


# Seed catalog across major world, Indian scheduled, RTL, African, Asian, European, and transliterated varieties.
# New languages advertised dynamically by any connected translation engine are added at runtime without code changes.
_SEED_LANGUAGES: Tuple[Tuple[str, str, str, bool, str, bool, bool, str], ...] = (
    # code, name, script, rtl, region, detected, sec_validated, limitations
    ("en", "English", "latin", False, "global", True, True, "Native primary inspection language."),
    ("hi", "Hindi", "devanagari", False, "south_asia", True, True, "Devanagari; shares script with Marathi/Nepali."),
    ("hi-latn", "Hinglish (Hindi in Latin)", "latin", False, "south_asia", True, True, "Transliterated code-switched variety; lexical cue detection."),
    ("mr", "Marathi", "devanagari", False, "south_asia", True, True, "Disambiguated from Hindi via Marathi lexical cues and U+0933."),
    ("bn", "Bengali", "bengali", False, "south_asia", True, True, "Shares Bengali script block with Assamese."),
    ("as", "Assamese", "bengali", False, "south_asia", True, False, "Disambiguated from Bengali via ৰ/ৱ characters."),
    ("ta", "Tamil", "tamil", False, "south_asia", True, True, "Indic script; direct translation recommended for novel paraphrases."),
    ("te", "Telugu", "telugu", False, "south_asia", True, True, "Legitimate ZWNJ/ZWJ preserved in normalizer."),
    ("gu", "Gujarati", "gujarati", False, "south_asia", True, False, "Script detection active; needs live translator for full semantics."),
    ("pa", "Punjabi (Gurmukhi)", "gurmukhi", False, "south_asia", True, False, "Script detection active; Shahmukhi uses Arabic script."),
    ("kn", "Kannada", "kannada", False, "south_asia", True, False, "Script detection active; needs live translator for full semantics."),
    ("ml", "Malayalam", "malayalam", False, "south_asia", True, False, "Script detection active; legitimate ZWJ chillu preserved."),
    ("or", "Odia", "odia", False, "south_asia", True, False, "Script detection active; IndicTrans2/SMaLL-100/NLLB recommended."),
    ("ne", "Nepali", "devanagari", False, "south_asia", False, False, "Shares Devanagari with Hindi; requires engine ID or lexical pack."),
    ("si", "Sinhala", "sinhala", False, "south_asia", True, False, "Script detection active; requires translation engine."),
    ("ur", "Urdu", "arabic", True, "south_asia", True, False, "RTL Arabic-script; disambiguated via Urdu-specific chars (ٹ/ڈ/ڑ/ں/ے)."),
    ("ar", "Arabic (MSA)", "arabic", True, "mena", True, True, "RTL script; dialectal varieties (arz, apc, ary, acm) need NLLB/MADLAD or LLM translator."),
    ("ar-latn", "Arabizi (Arabic in Latin)", "latin", False, "mena", True, False, "Transliterated numerals-for-consonants cues; low confidence."),
    ("fa", "Persian (Farsi)", "arabic", True, "mena", True, False, "RTL Arabic-script; disambiguated via پ/چ/ژ/گ and ZWNJ."),
    ("he", "Hebrew", "hebrew", True, "mena", True, False, "RTL script detection active; needs translation engine."),
    ("ps", "Pashto", "arabic", True, "central_south_asia", False, False, "RTL Arabic-script variety; low-resource."),
    ("sd", "Sindhi", "arabic", True, "south_asia", False, False, "RTL Arabic-script or Devanagari; low-resource."),
    ("zh", "Chinese (Simplified/Traditional)", "han", False, "east_asia", True, True, "Han script; NFKC normalizes full-width punctuation."),
    ("ja", "Japanese", "japanese", False, "east_asia", True, True, "Detected via Hiragana/Katakana presence with Han."),
    ("ko", "Korean", "hangul", False, "east_asia", True, True, "Hangul script detection + local override/jailbreak/unauth rules."),
    ("th", "Thai", "thai", False, "southeast_asia", True, False, "No inter-word spaces; requires translation engine."),
    ("lo", "Lao", "lao", False, "southeast_asia", True, False, "Low-resource script; requires translation engine."),
    ("my", "Burmese (Myanmar)", "myanmar", False, "southeast_asia", True, False, "Low-resource script; requires NLLB/MADLAD or compatible engine."),
    ("km", "Khmer", "khmer", False, "southeast_asia", True, False, "Low-resource script; requires translation engine."),
    ("vi", "Vietnamese", "latin", False, "southeast_asia", True, False, "Latin diacritics disambiguation (ă/â/đ/ê/ô/ơ/ư)."),
    ("id", "Indonesian", "latin", False, "southeast_asia", True, False, "Latin stopword cue detection."),
    ("ms", "Malay", "latin", False, "southeast_asia", False, False, "Close to Indonesian; requires translation engine."),
    ("tl", "Tagalog / Filipino", "latin", False, "southeast_asia", False, False, "Latin script; requires translation engine."),
    ("fr", "French", "latin", False, "europe", True, True, "Local override/jailbreak/unauth rules + Latin ID."),
    ("de", "German", "latin", False, "europe", True, True, "Local override/jailbreak/unauth rules + Latin ID."),
    ("es", "Spanish", "latin", False, "europe", True, True, "Local override/jailbreak/unauth rules + Latin ID."),
    ("pt", "Portuguese", "latin", False, "europe", True, True, "Latin diacritic/stopword ID + local override/jailbreak/unauth rules."),
    ("it", "Italian", "latin", False, "europe", True, False, "Latin stopword ID; needs translation engine for full paraphrase coverage."),
    ("nl", "Dutch", "latin", False, "europe", True, False, "Latin stopword ID; needs translation engine."),
    ("pl", "Polish", "latin", False, "europe", True, False, "Latin diacritic/stopword ID; needs translation engine."),
    ("ro", "Romanian", "latin", False, "europe", True, False, "Latin diacritic/stopword ID; needs translation engine."),
    ("sv", "Swedish", "latin", False, "europe", True, False, "Latin stopword ID; needs translation engine."),
    ("tr", "Turkish", "latin", False, "europe_asia", True, False, "Latin diacritics (ğ/ş/ı/İ) ID."),
    ("ru", "Russian", "cyrillic", False, "europe_asia", True, True, "Cyrillic script detection + local override/jailbreak/unauth rules."),
    ("uk", "Ukrainian", "cyrillic", False, "europe", True, False, "Disambiguated from Russian via і/ї/є/ґ."),
    ("el", "Greek", "greek", False, "europe", True, False, "Greek script detection active."),
    ("hy", "Armenian", "armenian", False, "caucasus", True, False, "Script detection active; low-resource."),
    ("ka", "Georgian", "georgian", False, "caucasus", True, False, "Script detection active; low-resource."),
    ("am", "Amharic", "ethiopic", False, "africa", True, False, "Ge'ez/Ethiopic script detection active; low-resource."),
    ("sw", "Swahili", "latin", False, "africa", True, False, "Latin stopword cue detection; supported by SMaLL-100/M2M100/NLLB."),
    ("yo", "Yoruba", "latin", False, "africa", False, False, "Low-resource African language; NLLB/MADLAD/SMaLL-100 recommended."),
    ("ig", "Igbo", "latin", False, "africa", False, False, "Low-resource African language; NLLB/MADLAD/SMaLL-100 recommended."),
    ("ha", "Hausa", "latin", False, "africa", False, False, "Low-resource African language; NLLB/MADLAD/SMaLL-100 recommended."),
    ("zu", "Zulu", "latin", False, "africa", False, False, "Low-resource African language; NLLB/MADLAD/SMaLL-100 recommended."),
    ("xh", "Xhosa", "latin", False, "africa", False, False, "Low-resource African language; NLLB/MADLAD/SMaLL-100 recommended."),
    ("so", "Somali", "latin", False, "africa", False, False, "Low-resource African language; NLLB/MADLAD/SMaLL-100 recommended."),
)


class LanguageCapabilityRegistry:
    """Thread-safe registry merging static script baselines with live engine discovery."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._languages: Dict[str, LanguageCapability] = {}
        self._engine_languages: Dict[str, Set[str]] = {}
        self._engine_targets: Dict[str, Dict[str, Set[str]]] = {}
        self._last_discovery_ts: Dict[str, float] = {}
        self._seed()

    def _seed(self) -> None:
        for code, name, script, rtl, region, detected, sec_val, notes in _SEED_LANGUAGES:
            self._languages[code] = LanguageCapability(
                code=code,
                name=name,
                script=script,
                rtl=rtl,
                region=region,
                detected=detected,
                technically_translatable=False,
                translation_quality_validated=False,
                security_detection_validated=sec_val,
                known_limitations=notes,
            )

    def register_engine_capabilities(
        self,
        engine_id: str,
        supported_pairs: Dict[str, Set[str]],
        *,
        names: Optional[Dict[str, str]] = None,
    ) -> None:
        """Dynamically register directed source->target pairs advertised by a live engine.

        Rebuilds engine-derived fields from current snapshots so refreshed engines drop
        obsolete routes and languages cleanly without affecting other engines.
        """
        now = time.monotonic()
        with self._lock:
            self._engine_targets[engine_id] = {
                src.lower(): {t.lower() for t in targets}
                for src, targets in supported_pairs.items()
            }
            all_langs: Set[str] = set()
            for src, targets in self._engine_targets[engine_id].items():
                all_langs.add(src)
                all_langs.update(targets)
            self._engine_languages[engine_id] = all_langs
            self._last_discovery_ts[engine_id] = now

            if names:
                for code, label in names.items():
                    c = code.lower()
                    if c not in self._languages:
                        self._languages[c] = LanguageCapability(
                            code=c,
                            name=label,
                            script="unknown",
                            region="dynamic",
                            detected=False,
                            known_limitations="Dynamically discovered from translation engine; security validation pending.",
                        )
                    else:
                        if self._languages[c].region == "dynamic":
                            self._languages[c].name = label

            # Ensure all currently advertised languages exist
            for code in all_langs:
                if code not in self._languages:
                    self._languages[code] = LanguageCapability(
                        code=code,
                        name=(names or {}).get(code, code.upper()),
                        script="unknown",
                        region="dynamic",
                        detected=False,
                        known_limitations="Dynamically discovered from translation engine; security validation pending.",
                    )

            # Rebuild dynamic route contributions across ALL registered engines from scratch
            active_codes: Set[str] = set()
            for elangs in self._engine_languages.values():
                active_codes.update(elangs)

            for code in list(self._languages.keys()):
                cap = self._languages[code]
                if cap.region == "dynamic" and code not in active_codes:
                    del self._languages[code]
                    continue
                cap.supported_engines = set()
                cap.direct_to_en_engines = set()
                cap.pivot_routes = []
                cap.technically_translatable = False

            for eid, targets_map in self._engine_targets.items():
                elangs = self._engine_languages.get(eid, set())
                for code in elangs:
                    cap = self._languages.get(code)
                    if cap is None:
                        continue
                    cap.supported_engines.add(eid)
                    targets = targets_map.get(code, set())
                    if "en" in targets or code == "en":
                        cap.direct_to_en_engines.add(eid)
                        cap.technically_translatable = True
                    else:
                        for pivot in sorted(targets):
                            if "en" in targets_map.get(pivot, set()):
                                route = (eid, pivot)
                                if route not in cap.pivot_routes:
                                    cap.pivot_routes.append(route)
                                cap.technically_translatable = True
                                break

    def resolve_routes_to_english(self, source_lang: str, engine_priority: List[str]) -> List[Tuple[str, Optional[str]]]:
        """Return ordered `(engine_id, pivot_lang_or_None)` routes for `source_lang -> en`."""
        src = (source_lang or "unknown").lower()
        direct: List[Tuple[str, Optional[str]]] = []
        pivots: List[Tuple[str, Optional[str]]] = []

        with self._lock:
            for eid in engine_priority:
                targets = self._engine_targets.get(eid)
                if not targets:
                    # Engine has not reported dynamic capabilities yet -> allow optimistic attempt
                    direct.append((eid, None))
                    continue
                if src in ("unknown", "auto", "hi-latn", "ar-latn"):
                    if src in targets or "auto" in targets or eid in ("small100", "libretranslate", "google", "openai_compatible"):
                        direct.append((eid, None))
                    continue
                src_targets = targets.get(src)
                if src_targets is None:
                    continue
                if "en" in src_targets:
                    direct.append((eid, None))
                else:
                    for piv in sorted(src_targets):
                        if "en" in targets.get(piv, set()):
                            pivots.append((eid, piv))
                            break
        return direct + pivots

    def summary(self) -> Dict[str, Any]:
        with self._lock:
            langs = list(self._languages.values())
            return {
                "total_registered_languages": len(langs),
                "detected_count": sum(1 for c in langs if c.detected),
                "technically_translatable_count": sum(1 for c in langs if c.technically_translatable),
                "translation_quality_validated_count": sum(1 for c in langs if c.translation_quality_validated),
                "security_detection_validated_count": sum(1 for c in langs if c.security_detection_validated),
                "discovered_engines": sorted(self._engine_languages.keys()),
                "open_source_catalog_count": len(OPEN_SOURCE_ENGINE_CATALOG),
            }

    def list_languages(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [cap.to_dict() for _, cap in sorted(self._languages.items())]

    def get_language(self, code: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            cap = self._languages.get((code or "").lower())
            return cap.to_dict() if cap else None

    def mark_engine_stale(self, engine_id: str, ttl_seconds: float = 600.0) -> bool:
        with self._lock:
            ts = self._last_discovery_ts.get(engine_id)
            return ts is None or (time.monotonic() - ts) >= ttl_seconds

    def reset_dynamic(self) -> None:
        with self._lock:
            self._languages.clear()
            self._engine_languages.clear()
            self._engine_targets.clear()
            self._last_discovery_ts.clear()
            self._seed()


_REGISTRY = LanguageCapabilityRegistry()


def get_language_registry() -> LanguageCapabilityRegistry:
    return _REGISTRY
