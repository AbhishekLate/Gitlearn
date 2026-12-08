from datetime import timedelta

from app.config import Settings
from app.core.security import create_jwt, generate_refresh_token, hash_token


class TokenService:
    def __init__(self, settings: Settings):
        self.settings = settings

    def create_access_token(self, user_id: str, email: str) -> str:
        return create_jwt(
            self.settings,
            subject=user_id,
            token_type="access",
            expires_delta=timedelta(minutes=self.settings.access_token_expire_minutes),
            extra={"email": email},
        )

    def create_password_setup_token(self, user_id: str, session_id: str) -> str:
        return create_jwt(
            self.settings,
            subject=user_id,
            token_type="password_setup",
            expires_delta=timedelta(minutes=self.settings.password_setup_token_expire_minutes),
            extra={"sid": session_id},
        )

    def issue_refresh_token(self) -> tuple[str, str]:
        raw = generate_refresh_token()
        return raw, hash_token(raw)