from dataclasses import dataclass, field
from typing import Any, Dict, List, Literal, Optional

Decision = Literal["ALLOW", "SANITIZE", "REVIEW", "BLOCK"]
Severity = Literal["low", "medium", "high", "critical"]

DECISION_PRECEDENCE: Dict[str, int] = {
    "ALLOW": 0,
    "SANITIZE": 1,
    "REVIEW": 2,
    "BLOCK": 3,
}

SEVERITY_ORDER: Dict[str, int] = {
    "low": 0,
    "medium": 1,
    "high": 2,
    "critical": 3,
}


@dataclass
class Finding:
    detector: str
    category: str
    severity: Severity
    confidence: float
    risk_score: int
    rule_id: str
    matched_label: str
    explanation: str
    span_start: Optional[int] = None
    span_end: Optional[int] = None


@dataclass
class PolicyRuleConfig:
    rule_key: str
    name: str
    category: str
    is_enabled: bool = True
    priority: int = 100
    severity: Severity = "high"
    action: Decision = "BLOCK"
    threshold: int = 50
    config: Dict[str, Any] = field(default_factory=dict)


@dataclass
class PolicyConfig:
    policy_version_id: Optional[str] = None
    enforcement_mode: str = "enforce"  # enforce | audit_only
    fail_mode: str = "closed"  # closed | open
    block_threshold: int = 75
    review_threshold: int = 50
    sanitize_threshold: int = 25
    rules: List[PolicyRuleConfig] = field(default_factory=list)


@dataclass
class NormalizationResult:
    original_text: str
    normalized_text: str
    decoded_segments: List[Dict[str, str]]
    anomalies: List[str]
    was_truncated: bool = False


@dataclass
class InspectionResult:
    decision: Decision
    severity: Severity
    overall_risk_score: int
    primary_category: str
    category_scores: Dict[str, int]
    findings: List[Finding]
    reason: str
    recommended_action: str
    normalized_text: str
    sanitized_text: Optional[str]
    payload_hash: str
    redacted_excerpt: str
    latency_ms: float
    engine_version: str
    decoded_segments_count: int = 0
    ml_threat_probability: Optional[float] = None
    ml_predicted_class: Optional[str] = None
    ml_model_version: Optional[str] = None
    # Multilingual inspection metadata (original prompt/response is always preserved)
    detected_language: str = "en"
    language_confidence: float = 1.0
    is_mixed_language: bool = False
    translation_status: str = "not_needed"
    translation_provider: Optional[str] = None
    translation_degraded: bool = False
    translation_latency_ms: float = 0.0
    original_text_preserved: bool = True
