"""Opt-in exposure of a temporary DSN to the Python process."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress

from . import _core
from .config import resolve


@asynccontextmanager
async def postgres_dsn(
    role: str = "app_ro", ttl: int = 300, *, profile: str | None = None
) -> AsyncIterator[str]:
    """Renew while in scope. The caller must not persist or log the DSN."""
    if type(ttl) is not int or not 3 <= ttl <= 86400:
        raise ValueError("ttl must be 3 to 86400 seconds")
    root = resolve(profile)

    async def rpc(op, arg):
        return await asyncio.to_thread(_core.daemon, root, op, arg, ttl)

    pending = asyncio.create_task(rpc("dsn", f"pg:{role}"))
    try:
        lease, dsn = await asyncio.shield(pending)
    except asyncio.CancelledError:
        lease, _ = await pending
        await rpc("revoke", lease)
        raise

    async def refresh():
        while True:
            await asyncio.sleep(ttl / 3)
            await rpc("renew", lease)

    task = asyncio.create_task(refresh())
    try:
        yield dsn
    finally:
        task.cancel()
        try:
            with suppress(asyncio.CancelledError):
                await task
        finally:
            await rpc("revoke", lease)
