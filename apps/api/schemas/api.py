from typing import Any, Dict, List, Literal, Optional, Union
from pydantic import BaseModel, EmailStr, Field


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=6, max_length=128)


class RegisterRequest(BaseModel):
    email: EmailStr
    name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=8, max_length=128)
    workspace_name: Optional[str] = Field(default=None, min_length=2, max_length=120)


class RefreshRequest(BaseModel):
    refresh_token: Optional[str] = Field(default=None, min_length=16, max_length=512)


class VerifyEmailRequest(BaseModel):
    email: EmailStr
    otp: str = Field(min_length=6, max_length=6, pattern=r"^\d{6}$")


class ResendOtpRequest(BaseModel):
    email: EmailStr
    purpose: Literal["email_verify", "password_reset"] = "email_verify"


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    email: EmailStr
    otp: str = Field(min_length=6, max_length=6, pattern=r"^\d{6}$")
    new_password: str = Field(min_length=8, max_length=128)


class CreateProviderCredentialRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    provider_type: Literal["openai", "anthropic", "gemini", "openai_compatible"]
    base_url: Optional[str] = Field(default=None, max_length=512)
    default_model: str = Field(min_length=2, max_length=120)
    api_key: str = Field(min_length=8, max_length=512)
    is_default: bool = True


class UpdateProviderCredentialRequest(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    default_model: Optional[str] = Field(default=None, min_length=2, max_length=120)
    is_default: Optional[bool] = None
    is_enabled: Optional[bool] = None
    api_key: Optional[str] = Field(default=None, min_length=8, max_length=512)


class InspectRequest(BaseModel):
    text: str = Field(min_length=1, max_length=65536)
    policy_id: Optional[str] = None
    fail_mode: Optional[Literal["closed", "open"]] = None


class PlaygroundAnalyzeRequest(BaseModel):
    text: str = Field(min_length=1, max_length=65536)
    policy_id: Optional[str] = None
    policy_version_id: Optional[str] = None
    fail_mode: Optional[Literal["closed", "open"]] = None
    direction: Literal["input", "output"] = "input"


class GuardChatRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=65536)
    system_prompt: Optional[str] = Field(default=None, max_length=16384)
    policy_id: Optional[str] = None
    provider_credential_id: Optional[str] = None
    provider: Optional[Literal["openai", "anthropic", "gemini", "openai_compatible", "mock"]] = None
    model: Optional[str] = None


class ChatMessage(BaseModel):
    role: Literal["system", "developer", "user", "assistant", "tool"]
    content: Optional[Union[str, List[Dict[str, Any]]]] = None
    name: Optional[str] = Field(default=None, max_length=120)
    tool_calls: Optional[List[Dict[str, Any]]] = None
    tool_call_id: Optional[str] = Field(default=None, max_length=120)


class OpenAIChatCompletionsRequest(BaseModel):
    model: Optional[str] = Field(default=None, max_length=120)
    messages: List[ChatMessage] = Field(min_length=1, max_length=100)
    temperature: Optional[float] = Field(default=None, ge=0.0, le=2.0)
    max_tokens: Optional[int] = Field(default=None, ge=1, le=32768)
    stream: bool = False
    tools: Optional[List[Dict[str, Any]]] = None
    tool_choice: Optional[Union[str, Dict[str, Any]]] = None
    stop: Optional[Union[str, List[str]]] = None
    user: Optional[str] = Field(default=None, max_length=120)
    policy_id: Optional[str] = None
    provider_credential_id: Optional[str] = None
    provider: Optional[Literal["openai", "anthropic", "gemini", "openai_compatible", "mock"]] = None
    block_status_mode: Literal["http_403", "refusal_message"] = "refusal_message"


class PolicyRuleInput(BaseModel):
    rule_key: str = Field(min_length=2, max_length=64)
    name: str = Field(min_length=2, max_length=120)
    category: str = Field(min_length=2, max_length=64)
    is_enabled: bool = True
    priority: int = Field(default=100, ge=1, le=1000)
    severity: Literal["low", "medium", "high", "critical"] = "high"
    action: Literal["ALLOW", "SANITIZE", "REVIEW", "BLOCK"] = "BLOCK"
    threshold: int = Field(default=50, ge=0, le=100)
    config: Dict[str, Any] = Field(default_factory=dict)


class CreatePolicyRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    description: str = Field(default="", max_length=1000)
    is_default: bool = False
    enforcement_mode: Literal["enforce", "audit_only"] = "enforce"
    fail_mode: Literal["closed", "open"] = "closed"
    block_threshold: int = Field(default=75, ge=0, le=100)
    review_threshold: int = Field(default=50, ge=0, le=100)
    sanitize_threshold: int = Field(default=25, ge=0, le=100)
    rules: Optional[List[PolicyRuleInput]] = None


class UpdatePolicyRequest(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    description: Optional[str] = Field(default=None, max_length=1000)
    is_enabled: Optional[bool] = None
    is_default: Optional[bool] = None


class CreatePolicyVersionRequest(BaseModel):
    enforcement_mode: Literal["enforce", "audit_only"] = "enforce"
    fail_mode: Literal["closed", "open"] = "closed"
    block_threshold: int = Field(default=75, ge=0, le=100)
    review_threshold: int = Field(default=50, ge=0, le=100)
    sanitize_threshold: int = Field(default=25, ge=0, le=100)
    change_summary: str = Field(default="Updated policy configuration", max_length=255)
    rules: List[PolicyRuleInput]


class RollbackPolicyRequest(BaseModel):
    target_version_id: str


class ResolveReviewRequest(BaseModel):
    status: Literal["approved", "rejected"]
    notes: str = Field(default="", max_length=1000)


class CreateBenchmarkRunRequest(BaseModel):
    dataset_id: str
    policy_version_id: Optional[str] = None


class CreateApiKeyRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    scopes: List[str] = Field(default_factory=lambda: ["inspect:run", "playground:run"])
    expires_in_days: Optional[int] = Field(default=None, ge=1, le=365)


class UpdateWorkspaceRequest(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    fail_mode: Optional[Literal["closed", "open"]] = None
    raw_capture_enabled: Optional[bool] = None
    retention_days: Optional[int] = Field(default=None, ge=1, le=365)
    notification_email: Optional[str] = None
    alert_on_block: Optional[bool] = None


class InviteMemberRequest(BaseModel):
    email: EmailStr
    name: str = Field(min_length=2, max_length=120)
    role: Literal["admin", "analyst", "developer", "viewer"] = "viewer"
    password: str = Field(min_length=8, max_length=128)


class UpdateMemberRoleRequest(BaseModel):
    role: Literal["owner", "admin", "analyst", "developer", "viewer"]
