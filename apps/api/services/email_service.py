from abc import ABC, abstractmethod
from email.message import EmailMessage
import html as html_lib
import smtplib
import ssl
from typing import Callable, Optional
import httpx

from core.config import get_settings
from core.errors import AppError
from core.logging import get_logger

logger = get_logger("llm_guard.email")

# Optional test hook (only honored when APP_ENV == "test") for capturing outbound OTPs in automated tests
_TEST_OUTBOX_HOOK: Optional[Callable[[str, str, str], None]] = None


def set_test_outbox_hook(hook: Optional[Callable[[str, str, str], None]]) -> None:
    global _TEST_OUTBOX_HOOK
    _TEST_OUTBOX_HOOK = hook


def _format_otp_expiry() -> str:
    seconds = get_settings().OTP_EXPIRY_SECONDS
    if seconds % 60 == 0:
        mins = max(1, seconds // 60)
        return f"{mins} minute" if mins == 1 else f"{mins} minutes"
    return f"{seconds} seconds"


def _build_otp_content(otp: str, purpose: str) -> tuple[str, str, str]:
    is_verify = purpose == "email_verify"
    expiry_label = _format_otp_expiry()
    subject = (
        "LLM GUARD — Verify Your Email Address"
        if is_verify
        else "LLM GUARD — Password Recovery Verification Code"
    )
    action_title = "Verify Your Email Address" if is_verify else "Password Recovery Request"
    instructions = (
        "Enter this 6-digit verification code in the LLM GUARD signup screen to activate your workspace account."
        if is_verify
        else "Enter this 6-digit recovery code in the LLM GUARD password reset screen to set a new password."
    )
    safe_otp = html_lib.escape(otp)

    html = f"""<!DOCTYPE html>
<html lang="en">
<body style="margin:0;padding:24px;background-color:#090B0E;color:#F1F5F9;font-family:Arial,sans-serif;">
  <div style="max-width:520px;margin:0 auto;background-color:#10141A;border:1px solid #1F2630;border-radius:8px;padding:28px;">
    <div style="font-size:12px;font-weight:700;letter-spacing:1.2px;color:#10B981;text-transform:uppercase;">
      LLM GUARD · Security Firewall
    </div>
    <h1 style="margin:12px 0 8px;font-size:20px;color:#F1F5F9;">{action_title}</h1>
    <p style="margin:0 0 20px;font-size:14px;line-height:1.5;color:#94A3B8;">
      {instructions}
    </p>
    <div style="background-color:#090B0E;border:1px solid #2D3748;border-radius:6px;padding:16px;text-align:center;margin-bottom:20px;">
      <span style="font-family:'Courier New',monospace;font-size:28px;font-weight:700;letter-spacing:6px;color:#10B981;">
        {safe_otp}
      </span>
    </div>
    <p style="margin:0 0 8px;font-size:13px;color:#CBD5E1;">
      <strong>Expires in {expiry_label}.</strong> This code can only be used once.
    </p>
    <p style="margin:0;font-size:12px;color:#F59E0B;">
      Security Warning: Never share this OTP with anyone. LLM GUARD will never ask you for this code via phone or chat.
    </p>
  </div>
</body>
</html>"""

    text = (
        f"LLM GUARD — {action_title}\n\n"
        f"{instructions}\n\n"
        f"Your 6-digit OTP code: {otp}\n\n"
        f"This code expires in {expiry_label} and can only be used once.\n"
        "Security Warning: Never share this OTP with anyone.\n"
    )
    return subject, html, text


class EmailProvider(ABC):
    @abstractmethod
    def send_otp(self, to_email: str, otp: str, purpose: str) -> str | None:
        raise NotImplementedError


class BrevoEmailProvider(EmailProvider):
    """Official Brevo Transactional Email API v3 provider."""

    def __init__(self, api_key: str, sender_email: str, sender_name: str = "LLM GUARD") -> None:
        self.api_key = api_key
        self.sender_email = sender_email
        self.sender_name = sender_name

    def send_otp(self, to_email: str, otp: str, purpose: str) -> str | None:
        subject, html, text = _build_otp_content(otp, purpose)
        try:
            resp = httpx.post(
                "https://api.brevo.com/v3/smtp/email",
                headers={
                    "api-key": self.api_key,
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
                json={
                    "sender": {"name": self.sender_name, "email": self.sender_email},
                    "to": [{"email": to_email}],
                    "subject": subject,
                    "htmlContent": html,
                    "textContent": text,
                },
                timeout=15.0,
                follow_redirects=False,
            )
        except httpx.TimeoutException as exc:
            logger.error("Brevo email delivery timed out")
            raise AppError(504, "email_delivery_timeout", "Email provider request timed out.") from exc
        except httpx.HTTPError as exc:
            logger.error("Brevo email delivery network error: %s", type(exc).__name__)
            raise AppError(502, "email_delivery_failed", "Unable to reach Brevo email provider.") from exc

        if not resp.is_success:
            logger.error("Brevo email delivery failed with status=%s", resp.status_code)
            raise AppError(502, "email_delivery_failed", "Unable to deliver verification email via Brevo.")

        message_id = resp.json().get("messageId")
        logger.info("Brevo email accepted (status=%s, message_id=%s)", resp.status_code, message_id)
        return message_id


class ResendEmailProvider(EmailProvider):
    """Official Resend REST API email provider."""

    def __init__(self, api_key: str, from_email: str) -> None:
        self.api_key = api_key
        self.from_email = from_email

    def send_otp(self, to_email: str, otp: str, purpose: str) -> str | None:
        subject, html, text = _build_otp_content(otp, purpose)
        try:
            resp = httpx.post(
                "https://api.resend.com/emails",
                headers={
                    "Authorization": f"Bearer {self.api_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "from": self.from_email,
                    "to": [to_email],
                    "subject": subject,
                    "html": html,
                    "text": text,
                },
                timeout=10.0,
                follow_redirects=False,
            )
        except httpx.TimeoutException as exc:
            logger.error("Resend email delivery timed out")
            raise AppError(504, "email_delivery_timeout", "Email provider request timed out.") from exc
        except httpx.HTTPError as exc:
            logger.error("Resend email delivery network error: %s", type(exc).__name__)
            raise AppError(502, "email_delivery_failed", "Unable to deliver verification email.") from exc

        if not resp.is_success:
            logger.error("Resend email delivery failed with status=%s", resp.status_code)
            raise AppError(502, "email_delivery_failed", "Unable to deliver verification email.")
        return resp.json().get("id")


class SMTPEmailProvider(EmailProvider):
    """Standard SMTP TLS email provider."""

    def __init__(self, host: str, port: int, user: str, password: str, from_email: str) -> None:
        self.host = host
        self.port = port
        self.user = user
        self.password = password
        self.from_email = from_email

    def send_otp(self, to_email: str, otp: str, purpose: str) -> str | None:
        subject, html, text = _build_otp_content(otp, purpose)
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = self.from_email
        msg["To"] = to_email
        msg.set_content(text)
        msg.add_alternative(html, subtype="html")
        try:
            tls_context = ssl.create_default_context()
            with smtplib.SMTP(self.host, self.port, timeout=10.0) as server:
                server.ehlo()
                server.starttls(context=tls_context)
                server.ehlo()
                if self.user and self.password:
                    server.login(self.user, self.password)
                server.send_message(msg)
            return None
        except Exception as exc:
            logger.error("SMTP email delivery failed: %s", type(exc).__name__)
            raise AppError(502, "email_delivery_failed", "Unable to deliver verification email.") from exc


def get_email_provider() -> EmailProvider | None:
    settings = get_settings()
    if settings.EMAIL_PROVIDER == "brevo":
        if not settings.BREVO_API_KEY or not settings.BREVO_SENDER_EMAIL:
            raise AppError(
                500,
                "email_provider_not_configured",
                "Brevo email provider is missing BREVO_API_KEY or BREVO_SENDER_EMAIL.",
            )
        return BrevoEmailProvider(
            api_key=settings.BREVO_API_KEY,
            sender_email=settings.BREVO_SENDER_EMAIL,
            sender_name=settings.BREVO_SENDER_NAME or "LLM GUARD",
        )
    if settings.EMAIL_PROVIDER == "resend":
        if not settings.EMAIL_API_KEY or not settings.EMAIL_FROM:
            raise AppError(500, "email_provider_not_configured", "Resend email provider is missing API key or sender.")
        return ResendEmailProvider(settings.EMAIL_API_KEY, settings.EMAIL_FROM)
    if settings.EMAIL_PROVIDER == "smtp":
        if not settings.SMTP_HOST or not settings.EMAIL_FROM:
            raise AppError(500, "email_provider_not_configured", "SMTP email provider is missing host or sender.")
        return SMTPEmailProvider(
            settings.SMTP_HOST,
            settings.SMTP_PORT,
            settings.SMTP_USER,
            settings.SMTP_PASSWORD,
            settings.EMAIL_FROM,
        )
    return None


def deliver_otp(to_email: str, otp: str, purpose: str) -> str | None:
    settings = get_settings()
    provider = get_email_provider()
    if provider is not None:
        return provider.send_otp(to_email, otp, purpose)

    if settings.APP_ENV == "test" and _TEST_OUTBOX_HOOK is not None:
        _TEST_OUTBOX_HOOK(to_email, otp, purpose)
        return None

    raise AppError(
        500,
        "email_provider_not_configured",
        "Email provider is not configured. Set EMAIL_PROVIDER (brevo, resend, or smtp) and credentials.",
    )
