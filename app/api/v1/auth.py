from fastapi import APIRouter, Depends, Request
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings, get_settings
from app.core.deps import get_current_user
from app.db.redis import get_redis
from app.db.session import get_db
from app.models.user import User
from app.schemas.auth import (
    ChangePasswordRequest,
    ForgotPasswordRequest,
    ForgotPasswordResponse,
    LoginRequest,
    LogoutRequest,
    MessageResponse,
    RefreshRequest,
    ResendOtpRequest,
    ResetPasswordRequest,
    SetPasswordRequest,
    SignupRequest,
    SignupResponse,
    TokenResponse,
    UserResponse,
    VerifyOtpRequest,
    VerifyOtpResponse,
)
from app.services.auth_service import AuthService

router = APIRouter(prefix="/auth", tags=["auth"])


def get_auth_service(
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
    settings: Settings = Depends(get_settings),
) -> AuthService:
    return AuthService(db=db, redis=redis, settings=settings)


def _client_meta(request: Request) -> tuple[str | None, str | None]:
    ip = request.client.host if request.client else None
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        ip = forwarded.split(",")[0].strip()
    return ip, request.headers.get("user-agent")


@router.post("/signup", response_model=SignupResponse, status_code=201)
async def signup(
    body: SignupRequest,
    request: Request,
    settings: Settings = Depends(get_settings),
    service: AuthService = Depends(get_auth_service),
):
    session_id = await service.signup(body.email, *_client_meta(request))
    return SignupResponse(signup_session_id=session_id, expires_in=settings.otp_ttl_seconds)


@router.post("/verify-otp", response_model=VerifyOtpResponse)
async def verify_otp(body: VerifyOtpRequest, service: AuthService = Depends(get_auth_service)):
    token, expires_in = await service.verify_signup_otp(body.signup_session_id, body.otp)
    return VerifyOtpResponse(password_setup_token=token, expires_in=expires_in)


@router.post("/resend-otp", response_model=MessageResponse)
async def resend_otp(body: ResendOtpRequest, service: AuthService = Depends(get_auth_service)):
    await service.resend_otp(body.signup_session_id)
    return MessageResponse(message="If the session is valid, a new OTP has been sent")


@router.post("/set-password", response_model=TokenResponse, status_code=201)
async def set_password(body: SetPasswordRequest, service: AuthService = Depends(get_auth_service)):
    return await service.set_password(body.password_setup_token, body.password)


@router.post("/login", response_model=TokenResponse)
async def login(
    body: LoginRequest,
    request: Request,
    service: AuthService = Depends(get_auth_service),
):
    ip, user_agent = _client_meta(request)
    return await service.login(body.email, body.password, ip, user_agent)


@router.post("/refresh", response_model=TokenResponse)
async def refresh(body: RefreshRequest, service: AuthService = Depends(get_auth_service)):
    return await service.refresh(body.refresh_token)


@router.post("/logout", response_model=MessageResponse)
async def logout(body: LogoutRequest, service: AuthService = Depends(get_auth_service)):
    await service.logout(body.refresh_token)
    return MessageResponse(message="Logged out")


@router.post("/forgot-password", response_model=ForgotPasswordResponse)
async def forgot_password(
    body: ForgotPasswordRequest,
    settings: Settings = Depends(get_settings),
    service: AuthService = Depends(get_auth_service),
):
    session_id = await service.forgot_password(body.email)
    return ForgotPasswordResponse(
        reset_session_id=session_id,
        expires_in=settings.otp_ttl_seconds,
    )


@router.post("/reset-password", response_model=MessageResponse)
async def reset_password(body: ResetPasswordRequest, service: AuthService = Depends(get_auth_service)):
    await service.reset_password(body.reset_session_id, body.otp, body.password)
    return MessageResponse(message="Password updated")


@router.get("/me", response_model=UserResponse)
async def me(user: User = Depends(get_current_user)):
    return UserResponse(
        id=user.id,
        email=user.email,
        status=user.status,
        email_verified_at=user.email_verified_at.isoformat() if user.email_verified_at else None,
    )


@router.patch("/me/password", response_model=MessageResponse)
async def change_password(
    body: ChangePasswordRequest,
    user: User = Depends(get_current_user),
    service: AuthService = Depends(get_auth_service),
):
    await service.change_password(user, body.current_password, body.new_password)
    return MessageResponse(message="Password updated")