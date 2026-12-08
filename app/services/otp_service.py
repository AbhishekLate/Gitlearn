import json

from redis.asyncio import Redis

from app.config import Settings
from app.core.security import generate_otp, hash_otp, utcnow, verify_otp


class OtpService:
    def __init__(self, redis: Redis, settings: Settings):
        self.redis = redis
        self.settings = settings

    def _otp_key(self, kind: str, session_id: str) -> str:
        return f"otp:{kind}:{session_id}"

    def _rate_key(self, email: str) -> str:
        return f"rate:otp:{email.lower()}"

    async def can_send(self, email: str) -> bool:
        count = await self.redis.get(self._rate_key(email))
        if count is None:
            return True
        return int(count) < self.settings.otp_max_sends_per_hour

    async def mark_sent(self, email: str) -> None:
        key = self._rate_key(email)
        created = await self.redis.set(key, 1, ex=3600, nx=True)
        if not created:
            await self.redis.incr(key)

    async def store_otp(self, kind: str, session_id: str, user_id: str) -> str:
        otp = generate_otp()
        payload = {
            "otp_hash": hash_otp(otp, self.settings.otp_pepper),
            "attempts": 0,
            "user_id": user_id,
            "created_at": utcnow().isoformat(),
        }
        await self.redis.setex(
            self._otp_key(kind, session_id),
            self.settings.otp_ttl_seconds,
            json.dumps(payload),
        )
        return otp

    async def verify(self, kind: str, session_id: str, otp: str) -> dict:
        key = self._otp_key(kind, session_id)
        raw = await self.redis.get(key)
        if raw is None:
            return {"ok": False, "reason": "expired"}

        payload = json.loads(raw)
        if payload["attempts"] >= self.settings.otp_max_attempts:
            await self.redis.delete(key)
            return {"ok": False, "reason": "locked"}

        payload["attempts"] += 1
        if not verify_otp(otp, payload["otp_hash"], self.settings.otp_pepper):
            ttl = await self.redis.ttl(key)
            await self.redis.setex(key, max(ttl, 1), json.dumps(payload))
            return {"ok": False, "reason": "invalid", "attempts": payload["attempts"]}

        await self.redis.delete(key)
        return {"ok": True, "user_id": payload["user_id"]}