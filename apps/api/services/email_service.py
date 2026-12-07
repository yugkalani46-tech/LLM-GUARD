from abc import ABC, abstractmethod
from email.message import EmailMessage
import smtplib
import httpx

from core.config import get_settings
from core.errors import AppError
from core.logging import get_logger

logger = get_logger("llm_guard.email")


class EmailProvider(ABC):
    @abstractmethod
    def send_otp(self, to_email: str, otp: str, purpose: str) -> None:
        raise NotImplementedError


class ResendEmailProvider(EmailProvider):
    """Official Resend REST API email provider."""

    def __init__(self, api_key: str, from_email: str) -> None:
        self.api_key = api_key
        self.from_email = from_email

    def send_otp(self, to_email: str, otp: str, purpose: str) -> None:
        subject = (
            "LLM Guard — Verify your email address"
            if purpose == "email_verify"
            else "LLM Guard — Password recovery code"
        )
        html = (
            f"<p>Your LLM Guard verification code is <strong>{otp}</strong>.</p>"
            f"<p>This code expires in 5 minutes and can only be used once.</p>"
        )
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
            },
            timeout=10.0,
            follow_redirects=False,
        )
        if not resp.is_success:
            logger.error("Resend email delivery failed with status=%s", resp.status_code)
            raise AppError(502, "email_delivery_failed", "Unable to deliver verification email.")


class SMTPEmailProvider(EmailProvider):
    """Standard SMTP TLS email provider."""

    def __init__(self, host: str, port: int, user: str, password: str, from_email: str) -> None:
        self.host = host
        self.port = port
        self.user = user
        self.password = password
        self.from_email = from_email

    def send_otp(self, to_email: str, otp: str, purpose: str) -> None:
        msg = EmailMessage()
        msg["Subject"] = (
            "LLM Guard — Verify your email address"
            if purpose == "email_verify"
            else "LLM Guard — Password recovery code"
        )
        msg["From"] = self.from_email
        msg["To"] = to_email
        msg.set_content(
            f"Your LLM Guard verification code is: {otp}\n"
            "This code expires in 5 minutes and can only be used once."
        )
        try:
            with smtplib.SMTP(self.host, self.port, timeout=10.0) as server:
                server.starttls()
                if self.user and self.password:
                    server.login(self.user, self.password)
                server.send_message(msg)
        except Exception as exc:
            logger.error("SMTP email delivery failed: %s", type(exc).__name__)
            raise AppError(502, "email_delivery_failed", "Unable to deliver verification email.") from exc


def get_email_provider() -> EmailProvider | None:
    settings = get_settings()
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


def deliver_otp(to_email: str, otp: str, purpose: str) -> None:
    settings = get_settings()
    provider = get_email_provider()
    if provider is not None:
        provider.send_otp(to_email, otp, purpose)
        return

    # No real email provider configured: allowed ONLY when explicitly in dev OTP mode
    if settings.APP_ENV == "development" and settings.ENABLE_DEV_OTP:
        logger.warning(
            "DEV OTP MODE ACTIVE (APP_ENV=development): Use development OTP '%s' for %s (%s). Never enable in production.",
            otp,
            to_email,
            purpose,
        )
        return

    if settings.APP_ENV == "test":
        # Automated test runs without external SMTP/Resend
        return

    raise AppError(
        500,
        "email_provider_not_configured",
        "Email provider is not configured. Set EMAIL_PROVIDER and EMAIL_API_KEY.",
    )
