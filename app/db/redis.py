from collections.abc import AsyncGenerator

from fastapi import Request
from redis.asyncio import Redis


async def get_redis(request: Request) -> AsyncGenerator[Redis, None]:
    yield request.app.state.redis