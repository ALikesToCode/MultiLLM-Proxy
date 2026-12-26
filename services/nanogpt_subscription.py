"""Ask NanoGPT whether a key's subscription is active before sending it a request.

NanoGPT's model catalog, which the key check reads, answers 200 for an unpaid
subscription too. Its usage endpoint says whether the subscription can serve requests.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any

import requests

from services.generation_deadline import bounded_timeout
from services.provider_dispatch import provider_http

logger = logging.getLogger(__name__)
CHECK_TTL_SECONDS = 60
# While one request asks, the others go by the last answer instead of asking too.
CHECK_IN_FLIGHT_SECONDS = 15
_lock = threading.Lock()
_verdicts: dict[str, tuple[bool, float]] = {}


def fetch_usage(base_url: str, api_key: str, timeout_seconds: int) -> tuple[int, Any]:
    """Read the key's subscription state from NanoGPT's usage endpoint."""
    with requests.Session() as session:
        response = provider_http(
            "nanogpt", "GET", f"{base_url.rstrip('/')}/v1/usage", transport=session.request,
            headers={"Accept": "application/json", "Authorization": f"Bearer {api_key}", "X-Api-Key": api_key},
            timeout=bounded_timeout((5, max(1, timeout_seconds))),
        )
        try:
            return response.status_code, response.json() if response.status_code == 200 else None
        finally:
            response.close()


def subscription_serves(status: int, payload: Any) -> bool:
    """False only when NanoGPT rejects the key or reports a subscription that cannot serve."""
    if status == 401:
        return False
    if status != 200 or not isinstance(payload, Mapping) or payload.get("active") is not False:
        return True
    routing = payload.get("routing")
    return isinstance(routing, Mapping) and routing.get("paidSpendPolicyAllowsBalance") is True


def usable_keys(
    keys: Sequence[str],
    fetch: Callable[[str], tuple[int, Any]],
    *,
    now: float | None = None,
) -> list[str]:
    """Keep the keys NanoGPT can serve; a check that fails to complete keeps its key."""
    now = time.monotonic() if now is None else now
    usable = []
    for key in keys:
        with _lock:
            verdict, until = _verdicts.get(key, (True, 0.0))
            expired = until <= now
            if expired:
                _verdicts[key] = (verdict, now + CHECK_IN_FLIGHT_SECONDS)
        if expired:
            try:
                verdict = subscription_serves(*fetch(key))
            except (OSError, RuntimeError, TypeError, ValueError) as error:
                logger.warning("NanoGPT subscription check failed (%s)", type(error).__name__)
                verdict = True
            with _lock:
                for stale in [item for item in _verdicts if item not in keys]:
                    del _verdicts[stale]
                _verdicts[key] = (verdict, now + CHECK_TTL_SECONDS)
        if verdict:
            usable.append(key)
    return usable


def reset() -> None:
    with _lock:
        _verdicts.clear()
