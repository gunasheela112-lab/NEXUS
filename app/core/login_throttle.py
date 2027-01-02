"""Process-local throttling for failed operator login attempts."""

from collections import deque
from threading import Lock
from time import monotonic

from fastapi import HTTPException, Request, status

_WINDOW_SECONDS = 15 * 60
_MAX_FAILURES = 5
_MAX_TRACKED_CLIENTS = 2048
_attempts: dict[str, deque[float]] = {}
_lock = Lock()


def _client_key(request: Request) -> str:
    """Use the direct ASGI peer only; do not trust forwarded headers."""
    return request.client.host if request.client is not None else "unknown"


def check_login_allowed(request: Request) -> str:
    """Reject a source after five failed attempts in the rolling time window."""
    key = _client_key(request)
    now = monotonic()
    with _lock:
        expired_before = now - _WINDOW_SECONDS
        for tracked_key in list(_attempts):
            values = _attempts[tracked_key]
            while values and values[0] <= expired_before:
                values.popleft()
            if not values:
                del _attempts[tracked_key]

        values = _attempts.get(key)
        if values is not None and len(values) >= _MAX_FAILURES:
            retry_after = max(1, int(_WINDOW_SECONDS - (now - values[0])))
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed sign-in attempts. Try again later.",
                headers={"Retry-After": str(retry_after)},
            )

        if key not in _attempts and len(_attempts) >= _MAX_TRACKED_CLIENTS:
            oldest_key = min(_attempts, key=lambda item: _attempts[item][0])
            del _attempts[oldest_key]
    return key


def record_login_failure(key: str) -> None:
    """Record a failed attempt without persisting client network information."""
    now = monotonic()
    with _lock:
        _attempts.setdefault(key, deque()).append(now)


def clear_login_failures(key: str) -> None:
    """Clear the source's failed-attempt window after successful authentication."""
    with _lock:
        _attempts.pop(key, None)


def reset_login_throttle() -> None:
    """Clear process-local state for deterministic tests."""
    with _lock:
        _attempts.clear()
