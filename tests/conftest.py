import os

os.environ["APP_ENV"] = "test"
os.environ["DEBUG"] = "false"
os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///:memory:"
os.environ["REDIS_URL"] = "memory://localhost"
os.environ["JWT_SECRET"] = "test-jwt-secret-that-is-long-enough"
os.environ["OTP_PEPPER"] = "test-otp-pepper"

from collections.abc import AsyncGenerator

import pytest
from fastapi import Depends
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.api.v1.auth import get_auth_service
from app.config import Settings, get_settings
from app.db.base import Base
from app.db.memory_redis import InMemoryRedis
from app.db.redis import get_redis
from app.db.session import get_db
from app.main import app
from app.models import AuthAuditLog, PasswordResetSession, RefreshToken, SignupSession, User  # noqa: F401
from app.services.auth_service import AuthService
from app.services.email_service import EmailService

get_settings.cache_clear()
settings = get_settings()


class CaptureEmailService(EmailService):
    def __init__(self, settings: Settings):
        super().__init__(settings)
        self.last_otp: str | None = None
        self.last_email: str | None = None
        self.last_purpose: str | None = None

    async def send_otp(self, to_email: str, otp: str, purpose: str) -> None:
        self.last_email = to_email
        self.last_otp = otp
        self.last_purpose = purpose


@pytest.fixture
async def db_engine():
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    await engine.dispose()


@pytest.fixture
def session_factory(db_engine):
    return async_sessionmaker(db_engine, class_=AsyncSession, expire_on_commit=False)


@pytest.fixture
def capture_email():
    return CaptureEmailService(settings)


@pytest.fixture
async def client(session_factory, capture_email) -> AsyncGenerator[AsyncClient, None]:
    async def override_db() -> AsyncGenerator[AsyncSession, None]:
        async with session_factory() as session:
            yield session

    async def override_auth(
        db: AsyncSession = Depends(override_db),
        redis=Depends(get_redis),
    ) -> AuthService:
        return AuthService(
            db=db,
            redis=redis,
            settings=settings,
            email_service=capture_email,
        )

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_auth_service] = override_auth
    app.state.redis = InMemoryRedis()

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac

    app.dependency_overrides.clear()