import uuid
from datetime import timedelta

from fastapi import HTTPException, status
from redis.asyncio import Redis
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
from app.core.security import (
    as_utc,
    decode_jwt,
    hash_otp,
    hash_password,
    hash_token,
    needs_rehash,
    utcnow,
    validate_password_strength,
    verify_password,
)
from app.models.audit_log import AuthAuditLog
from app.models.password_reset import PasswordResetSession
from app.models.refresh_token import RefreshToken
from app.models.signup_session import SignupSession
from app.models.user import User, UserStatus
from app.services.email_service import EmailService
from app.services.otp_service import OtpService
from app.services.token_service import TokenService


class AuthService:
    def __init__(
        self,
        db: AsyncSession,
        redis: Redis,
        settings: Settings,
        otp_service: OtpService | None = None,
        email_service: EmailService | None = None,
        token_service: TokenService | None = None,
    ):
        self.db = db
        self.redis = redis
        self.settings = settings
        self.otp = otp_service or OtpService(redis, settings)
        self.email = email_service or EmailService(settings)
        self.tokens = token_service or TokenService(settings)

    async def signup(self, email: str, ip: str | None, user_agent: str | None) -> uuid.UUID:
        email = email.lower()
        user = await self._get_user_by_email(email)

        if user and user.status == UserStatus.ACTIVE and user.password_hash:
            return uuid.uuid4()

        if user is None:
            user = User(email=email, status=UserStatus.PENDING)
            self.db.add(user)
            await self.db.flush()

        if not await self.otp.can_send(email):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many OTP requests. Try again later.",
            )

        session = SignupSession(
            user_id=user.id,
            otp_hash="pending",
            otp_expires_at=utcnow() + timedelta(seconds=self.settings.otp_ttl_seconds),
            max_attempts=self.settings.otp_max_attempts,
            ip_address=ip,
            user_agent=user_agent,
            created_at=utcnow(),
        )
        self.db.add(session)
        await self.db.flush()

        otp = await self.otp.store_otp("signup", str(session.id), str(user.id))
        session.otp_hash = hash_otp(otp, self.settings.otp_pepper)
        await self.otp.mark_sent(email)
        await self.email.send_otp(email, otp, "email verification")
        await self._audit(user.id, "signup_started", ip, user_agent)
        await self.db.commit()
        return session.id

    async def verify_signup_otp(self, session_id: uuid.UUID, otp: str) -> tuple[str, int]:
        session = await self.db.get(SignupSession, session_id)
        if session is None:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid session")

        result = await self.otp.verify("signup", str(session_id), otp)
        session.otp_attempts += 1
        if not result["ok"]:
            await self.db.commit()
            if result["reason"] == "locked":
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many invalid OTP attempts",
                )
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired OTP")

        user = await self.db.get(User, session.user_id)
        if user is None:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid session")

        now = utcnow()
        session.verified_at = now
        user.email_verified_at = now
        token = self.tokens.create_password_setup_token(str(user.id), str(session.id))
        await self._audit(user.id, "otp_verified", None, None)
        await self.db.commit()
        return token, self.settings.password_setup_token_expire_minutes * 60

    async def resend_otp(self, session_id: uuid.UUID) -> None:
        session = await self.db.get(SignupSession, session_id)
        if session is None:
            return
        user = await self.db.get(User, session.user_id)
        if user is None:
            return
        if not await self.otp.can_send(user.email):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many OTP requests. Try again later.",
            )
        otp = await self.otp.store_otp("signup", str(session.id), str(user.id))
        session.otp_hash = hash_otp(otp, self.settings.otp_pepper)
        session.otp_attempts = 0
        session.otp_expires_at = utcnow() + timedelta(seconds=self.settings.otp_ttl_seconds)
        await self.otp.mark_sent(user.email)
        await self.email.send_otp(user.email, otp, "email verification")
        await self._audit(user.id, "otp_sent", None, None)
        await self.db.commit()

    async def set_password(self, password_setup_token: str, password: str) -> dict:
        payload = decode_jwt(self.settings, password_setup_token, expected_type="password_setup")
        validate_password_strength(password, self.settings.password_min_length)
        user = await self.db.get(User, uuid.UUID(payload["sub"]))
        if user is None or user.deleted_at is not None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")

        user.password_hash = hash_password(password)
        user.status = UserStatus.ACTIVE
        if user.email_verified_at is None:
            user.email_verified_at = utcnow()
        await self._audit(user.id, "password_set", None, None)
        tokens = await self._issue_session(user)
        await self.db.commit()
        return tokens

    async def login(self, email: str, password: str, ip: str | None, user_agent: str | None) -> dict:
        user = await self._get_user_by_email(email.lower())
        if user is None or not user.password_hash:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

        if user.locked_until and as_utc(user.locked_until) > utcnow():
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail="Account temporarily locked. Try again later.",
            )

        if user.status != UserStatus.ACTIVE:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

        if not verify_password(password, user.password_hash):
            user.failed_login_count += 1
            if user.failed_login_count >= self.settings.login_max_failures:
                user.locked_until = utcnow() + timedelta(minutes=self.settings.login_lock_minutes)
                user.failed_login_count = 0
            await self._audit(user.id, "login_failed", ip, user_agent)
            await self.db.commit()
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

        if needs_rehash(user.password_hash):
            user.password_hash = hash_password(password)

        user.failed_login_count = 0
        user.locked_until = None
        await self._audit(user.id, "login_success", ip, user_agent)
        tokens = await self._issue_session(user, ip=ip, user_agent=user_agent)
        await self.db.commit()
        return tokens

    async def refresh(self, refresh_token: str) -> dict:
        token_hash = hash_token(refresh_token)
        result = await self.db.execute(
            select(RefreshToken).where(RefreshToken.token_hash == token_hash)
        )
        stored = result.scalar_one_or_none()
        if stored is None or stored.revoked_at is not None or as_utc(stored.expires_at) < utcnow():
            if stored and stored.revoked_at is not None:
                await self.db.execute(
                    update(RefreshToken)
                    .where(RefreshToken.user_id == stored.user_id)
                    .values(revoked_at=utcnow())
                )
                await self.db.commit()
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token")

        stored.revoked_at = utcnow()
        user = await self.db.get(User, stored.user_id)
        if user is None or user.status != UserStatus.ACTIVE:
            await self.db.commit()
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token")

        tokens = await self._issue_session(user, ip=stored.ip_address)
        await self.db.commit()
        return tokens

    async def logout(self, refresh_token: str) -> None:
        token_hash = hash_token(refresh_token)
        result = await self.db.execute(
            select(RefreshToken).where(RefreshToken.token_hash == token_hash)
        )
        stored = result.scalar_one_or_none()
        if stored and stored.revoked_at is None:
            stored.revoked_at = utcnow()
            await self._audit(stored.user_id, "logout", None, None)
            await self.db.commit()

    async def forgot_password(self, email: str) -> uuid.UUID:
        user = await self._get_user_by_email(email.lower())
        dummy = uuid.uuid4()
        if user is None or user.status != UserStatus.ACTIVE:
            return dummy
        if not await self.otp.can_send(user.email):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many OTP requests. Try again later.",
            )
        session = PasswordResetSession(
            user_id=user.id,
            otp_hash="pending",
            otp_expires_at=utcnow() + timedelta(seconds=self.settings.otp_ttl_seconds),
            created_at=utcnow(),
        )
        self.db.add(session)
        await self.db.flush()
        otp = await self.otp.store_otp("reset", str(session.id), str(user.id))
        session.otp_hash = hash_otp(otp, self.settings.otp_pepper)
        await self.otp.mark_sent(user.email)
        await self.email.send_otp(user.email, otp, "password reset")
        await self._audit(user.id, "password_reset_requested", None, None)
        await self.db.commit()
        return session.id

    async def reset_password(self, reset_session_id: uuid.UUID, otp: str, password: str) -> None:
        validate_password_strength(password, self.settings.password_min_length)
        session = await self.db.get(PasswordResetSession, reset_session_id)
        if session is None or session.used_at is not None:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid session")

        result = await self.otp.verify("reset", str(reset_session_id), otp)
        session.otp_attempts += 1
        if not result["ok"]:
            await self.db.commit()
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired OTP")

        user = await self.db.get(User, session.user_id)
        if user is None:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid session")

        user.password_hash = hash_password(password)
        user.failed_login_count = 0
        user.locked_until = None
        session.used_at = utcnow()
        await self.db.execute(
            update(RefreshToken)
            .where(RefreshToken.user_id == user.id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=utcnow())
        )
        await self._audit(user.id, "password_reset", None, None)
        await self.db.commit()

    async def change_password(self, user: User, current_password: str, new_password: str) -> None:
        if not user.password_hash or not verify_password(current_password, user.password_hash):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect")
        validate_password_strength(new_password, self.settings.password_min_length)
        user.password_hash = hash_password(new_password)
        await self.db.execute(
            update(RefreshToken)
            .where(RefreshToken.user_id == user.id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=utcnow())
        )
        await self._audit(user.id, "password_changed", None, None)
        await self.db.commit()

    async def _issue_session(
        self, user: User, ip: str | None = None, user_agent: str | None = None
    ) -> dict:
        access = self.tokens.create_access_token(str(user.id), user.email)
        raw_refresh, refresh_hash = self.tokens.issue_refresh_token()
        self.db.add(
            RefreshToken(
                user_id=user.id,
                token_hash=refresh_hash,
                expires_at=utcnow() + timedelta(days=self.settings.refresh_token_expire_days),
                device_info={"user_agent": user_agent} if user_agent else None,
                ip_address=ip,
                created_at=utcnow(),
            )
        )
        return {
            "access_token": access,
            "refresh_token": raw_refresh,
            "token_type": "bearer",
            "expires_in": self.settings.access_token_expire_minutes * 60,
        }

    async def _get_user_by_email(self, email: str) -> User | None:
        result = await self.db.execute(
            select(User).where(User.email == email, User.deleted_at.is_(None))
        )
        return result.scalar_one_or_none()

    async def _audit(
        self,
        user_id: uuid.UUID | None,
        event_type: str,
        ip: str | None,
        user_agent: str | None,
    ) -> None:
        self.db.add(
            AuthAuditLog(
                user_id=user_id,
                event_type=event_type,
                ip_address=ip,
                user_agent=user_agent,
                created_at=utcnow(),
            )
        )