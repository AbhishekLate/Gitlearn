import logging

import httpx

from app.config import Settings

logger = logging.getLogger(__name__)


class EmailService:
    def __init__(self, settings: Settings):
        self.settings = settings

    async def send_otp(self, to_email: str, otp: str, purpose: str) -> None:
        subject = "Your verification code"
        body = (
            f"Your {purpose} code is {otp}. "
            f"It expires in {self.settings.otp_ttl_seconds // 60} minutes. "
            "If you did not request this, ignore this email."
        )
        if self.settings.email_backend == "resend":
            await self._send_resend(to_email, subject, body)
            return
        logger.info("OTP email to %s [%s]: %s", to_email, purpose, otp)

    async def _send_resend(self, to_email: str, subject: str, body: str) -> None:
        if not self.settings.resend_api_key:
            raise RuntimeError("RESEND_API_KEY is required when EMAIL_BACKEND=resend")
        async with httpx.AsyncClient(timeout=10) as client:
            response = await client.post(
                "https://api.resend.com/emails",
                headers={"Authorization": f"Bearer {self.settings.resend_api_key}"},
                json={
                    "from": self.settings.email_from,
                    "to": [to_email],
                    "subject": subject,
                    "text": body,
                },
            )
            response.raise_for_status()