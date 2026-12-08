from uuid import UUID

from pydantic import BaseModel, EmailStr, Field


class SignupRequest(BaseModel):
    email: EmailStr


class SignupResponse(BaseModel):
    signup_session_id: UUID
    expires_in: int
    message: str = "If this email can be used, an OTP has been sent"


class VerifyOtpRequest(BaseModel):
    signup_session_id: UUID
    otp: str = Field(min_length=6, max_length=6, pattern=r"^\d{6}$")


class VerifyOtpResponse(BaseModel):
    password_setup_token: str
    expires_in: int


class ResendOtpRequest(BaseModel):
    signup_session_id: UUID


class SetPasswordRequest(BaseModel):
    password_setup_token: str
    password: str = Field(min_length=8)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class RefreshRequest(BaseModel):
    refresh_token: str


class LogoutRequest(BaseModel):
    refresh_token: str


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ForgotPasswordResponse(BaseModel):
    reset_session_id: UUID
    expires_in: int
    message: str = "If an account exists for this email, an OTP has been sent"


class ResetPasswordRequest(BaseModel):
    reset_session_id: UUID
    otp: str = Field(min_length=6, max_length=6, pattern=r"^\d{6}$")
    password: str = Field(min_length=8)


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str = Field(min_length=8)


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class UserResponse(BaseModel):
    id: UUID
    email: EmailStr
    status: str
    email_verified_at: str | None = None

    model_config = {"from_attributes": True}


class MessageResponse(BaseModel):
    message: str