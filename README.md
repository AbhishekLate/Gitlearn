# Gitlearn

FastAPI authentication service with email OTP verification and password-based login.

## Flow

1. `POST /api/v1/auth/signup` with `{ "email": "user@example.com" }`
2. User receives a 6-digit OTP (console log in development)
3. `POST /api/v1/auth/verify-otp` with the session id and OTP
4. `POST /api/v1/auth/set-password` with the setup token and a strong password
5. Subsequent logins use `POST /api/v1/auth/login`

## Stack

| Layer | Choice |
|-------|--------|
| API | FastAPI + Pydantic v2 |
| DB | PostgreSQL via SQLAlchemy 2 async + Alembic |
| OTP / rate limits | Redis (in-memory stand-in for tests) |
| Passwords | Argon2id (`argon2-cffi`) |
| Tokens | JWT access token (15m) + hashed rotating refresh token |

## Local run

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env

docker compose up -d postgres redis
alembic upgrade head
uvicorn app.main:app --reload --port 8000
```

Interactive docs: `http://localhost:8000/docs`

## Tests

```bash
pip install -e ".[dev]"
pytest -q
```

## Production notes

- Put `JWT_SECRET` and `OTP_PEPPER` in a secret manager.
- Send mail from a worker (Celery/ARQ) at high volume.
- Run behind TLS; lock CORS to your frontend.