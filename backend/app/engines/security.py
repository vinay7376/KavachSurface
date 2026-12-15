"""API-Key Authentication & Pluggable Sliding-Window Rate Limiter for Protected Endpoints.

Current deployment default uses an in-process memory store (`InMemorySlidingWindowRateLimiter`).
LIMITATION: In-memory rate limits are NOT shared across multiple Uvicorn worker processes or
AWS Lambda containers and reset on process restart. For multi-worker or serverless production,
supply a Redis/DynamoDB implementation of `RateLimiterBackend` via `set_rate_limiter()`.
"""

from collections import defaultdict, deque
import os
import secrets
import threading
import time
from typing import Deque, Dict, Optional, Protocol, Tuple, runtime_checkable

from fastapi import Header, HTTPException, Request

from ..config import get_configured_api_keys


def require_api_key(
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    authorization: Optional[str] = Header(default=None),
) -> str:
    """Validate API key from X-API-Key or Bearer Authorization header using constant-time comparison."""
    configured = get_configured_api_keys()
    if not configured:
        raise HTTPException(
            status_code=401,
            detail="Server API key is not configured (set KAVACH_API_KEY or KAVACH_API_KEYS).",
        )

    provided = (x_api_key or "").strip()
    if not provided and authorization and authorization.lower().startswith("bearer "):
        provided = authorization[7:].strip()

    if not provided:
        raise HTTPException(status_code=401, detail="Authentication required: missing X-API-Key header.")

    if not any(secrets.compare_digest(provided, valid) for valid in configured):
        raise HTTPException(status_code=403, detail="Invalid API key.")

    return provided


@runtime_checkable
class RateLimiterBackend(Protocol):
    """Shared abstraction for sliding-window rate limiters (in-memory, Redis, DynamoDB)."""

    def check(self, bucket: str, client_id: str, max_requests: int, window_seconds: int) -> None: ...

    def reset(self) -> None: ...


class InMemorySlidingWindowRateLimiter:
    """Thread-safe single-process sliding-window rate limiter (local dev & single-worker only)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: Dict[Tuple[str, str], Deque[float]] = defaultdict(deque)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()

    def check(self, bucket: str, client_id: str, max_requests: int, window_seconds: int) -> None:
        now = time.monotonic()
        cutoff = now - max(1, window_seconds)
        key = (bucket, client_id)

        with self._lock:
            q = self._hits[key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= max_requests:
                retry_after = max(1, int(window_seconds - (now - q[0])) + 1)
                raise HTTPException(
                    status_code=429,
                    detail=f"Rate limit exceeded for '{bucket}' ({max_requests} req/{window_seconds}s).",
                    headers={"Retry-After": str(retry_after)},
                )
            q.append(now)


# Preserve name alias for compatibility
SlidingWindowRateLimiter = InMemorySlidingWindowRateLimiter

limiter: InMemorySlidingWindowRateLimiter = InMemorySlidingWindowRateLimiter()
_active_rate_limiter: RateLimiterBackend = limiter


def get_rate_limiter() -> RateLimiterBackend:
    """Return the active rate-limiter backend (defaults to single-process in-memory)."""
    return _active_rate_limiter


def set_rate_limiter(backend: RateLimiterBackend) -> None:
    """Swap the active rate-limiter backend (e.g., shared Redis/DynamoDB implementation)."""
    global _active_rate_limiter
    _active_rate_limiter = backend


def rate_limit(bucket: str):
    """Return a FastAPI dependency enforcing configurable sliding-window limits per client & bucket."""

    def _dependency(request: Request) -> None:
        window = max(1, int(os.getenv("KAVACH_RATE_LIMIT_WINDOW", "60")))
        default_limit = "20" if bucket in ("scan", "sbom_upload") else "30"
        env_key = f"KAVACH_RATE_LIMIT_{bucket.upper()}"
        max_req = max(1, int(os.getenv(env_key, os.getenv("KAVACH_RATE_LIMIT_DEFAULT", default_limit))))
        client_host = request.client.host if request.client and request.client.host else "local-client"
        get_rate_limiter().check(bucket=bucket, client_id=client_host, max_requests=max_req, window_seconds=window)

    return _dependency
