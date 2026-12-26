import logging
import json
import os
import random
import re
import sqlite3
import threading
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple, Optional
from flask import request
from config import Config
from services import rate_limit_d1
from middleware.rate_limit_headers import capture_admission
from services.sqlite_store import connect, storage_path

logger = logging.getLogger(__name__)
DEFAULT_RESERVED_OUTPUT_TOKENS = 1024

PROVIDER_LIMIT_DEFAULTS = {
    # Claude models take 1M-token contexts and long outputs; coding agents send both.
    # RATE_LIMIT_TPM matches the Anthropic account's own input-token limit.
    "anthropic": {
        "MAX_REQUEST_BYTES": 16 * 1024 * 1024,
        "MAX_PROMPT_TOKENS": 1_048_576,
        "MAX_OUTPUT_TOKENS": 131_072,
        "RATE_LIMIT_TPM": 2_000_000,
    },
    # ClinePass models take 1M-token agent contexts.
    "cline-pass": {
        "MAX_REQUEST_BYTES": 16 * 1024 * 1024,
        "MAX_PROMPT_TOKENS": 1_048_576,
        "MAX_OUTPUT_TOKENS": 131_072,
        "RATE_LIMIT_TPM": 1_200_000,
    },
    # SPUR's GLM-5.3 takes 1M-token contexts.
    "spur": {
        "MAX_REQUEST_BYTES": 16 * 1024 * 1024,
        "MAX_PROMPT_TOKENS": 1_048_576,
        "MAX_OUTPUT_TOKENS": 131_072,
        "RATE_LIMIT_TPM": 1_200_000,
    },
    # CoralBricks models take ~1M-token contexts; thinking counts against the output limit.
    "coralbricks": {
        "MAX_REQUEST_BYTES": 16 * 1024 * 1024,
        "MAX_PROMPT_TOKENS": 1_048_576,
        "MAX_OUTPUT_TOKENS": 131_072,
        "RATE_LIMIT_TPM": 1_200_000,
    },
    # Automatic routes are checked before a candidate is chosen, so the shared 8,192-token
    # output default would refuse answers that the providers behind the chat routes accept.
    "auto": {
        "MAX_REQUEST_BYTES": 16 * 1024 * 1024,
        "MAX_PROMPT_TOKENS": 1_048_576,
        "MAX_OUTPUT_TOKENS": 131_072,
        "RATE_LIMIT_TPM": 1_200_000,
    },
    "mimo": {
        "MAX_REQUEST_BYTES": 16 * 1024 * 1024,
        "MAX_PROMPT_TOKENS": 1_048_576,
        "MAX_OUTPUT_TOKENS": 131_072,
        "RATE_LIMIT_TPM": 1_200_000,
    },
    "opencode": {
        # Keep the Container guard aligned with the Worker-native roleplay
        # capacities so an accepted GLM/Kimi request is not rejected at egress.
        "MAX_REQUEST_BYTES": 8 * 1024 * 1024,
        "MAX_PROMPT_TOKENS": 262_144,
        "MAX_OUTPUT_TOKENS": 262_144,
        "RATE_LIMIT_TPM": 1_200_000,
    },
    # NanoGPT's subscription models (GLM 5.3/5.4, Ergo 1.0, MiMo v2.6) take ~1M-token
    # contexts and 131,072 output tokens. Thinking counts against the output limit,
    # so the shared 8,192 default cut long reasoning replies short.
    "nanogpt": {
        "MAX_REQUEST_BYTES": 16 * 1024 * 1024,
        "MAX_PROMPT_TOKENS": 1_048_576,
        "MAX_OUTPUT_TOKENS": 131_072,
        "RATE_LIMIT_TPM": 1_200_000,
    },
    "navyai": {
        "MAX_REQUEST_BYTES": 32 * 1024 * 1024,
    },
}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class LimitDecision:
    allowed: bool
    status_code: int = 200
    error: str = ""
    message: str = ""
    retry_after: Optional[int] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


class RateLimitService:
    """
    Manages rate limits for multiple providers and Groq API key token usage.
    Uses in-memory data structures protected by a lock for concurrency safety.
    Ensures no infinite loops by carefully limiting iterations and checks.
    """

    # Tracks requests per (provider, client IP) for request-based rate limiting
    # Format: { "provider:client_ip": [datetime_of_request, ...] }
    _requests: Dict[str, List[datetime]] = {}

    # Lock to protect shared data structures (thread-safe operations)
    _lock = threading.RLock()  # Using RLock instead of Lock to prevent deadlocks

    # Track token usage per Groq API key, storing tuples of (timestamp, tokens_used)
    # Format: { "api_key": [(datetime, tokens_used), ...] }
    _groq_token_usage: Dict[str, List[Tuple[datetime, int]]] = {}

    # Index to track which Groq API key is currently in use
    _current_groq_key_index: int = -1

    # Request limits per provider (requests per time window)
    RATE_LIMITS = {
        'default': {'requests': 1000, 'window': timedelta(minutes=1)},
        'openai': {'requests': 500, 'window': timedelta(minutes=1)},
        'cerebras': {'requests': 500, 'window': timedelta(minutes=1)},
        'xai': {'requests': 500, 'window': timedelta(minutes=1)},
        'googleai': {'requests': 500, 'window': timedelta(minutes=1)},
        'groq': {'requests': 500, 'window': timedelta(minutes=1)},  # Increased since we handle token limits separately
        'nanogpt': {'requests': 60, 'window': timedelta(minutes=1)},
        'together': {'requests': 500, 'window': timedelta(minutes=1)}  # Together AI has a generous rate limit
    }

    _storage_lock = threading.RLock()
    _storage_path: Optional[Path] = None

    @classmethod
    def _default_storage_path(cls) -> Path:
        return storage_path("RATE_LIMIT_DB_PATH", "rate_limits.sqlite3")

    @classmethod
    def _get_storage_path(cls) -> Path:
        configured_path = os.environ.get("RATE_LIMIT_DB_PATH")
        if configured_path:
            return Path(configured_path)
        if cls._storage_path is None:
            cls._storage_path = cls._default_storage_path()
        return cls._storage_path

    @classmethod
    def _connect(cls) -> sqlite3.Connection:
        return connect(cls._get_storage_path())

    @classmethod
    def _ensure_storage(cls, connection: sqlite3.Connection) -> None:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS request_usage (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                identity TEXT NOT NULL,
                key_prefix TEXT,
                provider TEXT NOT NULL,
                remote_addr TEXT,
                input_tokens INTEGER NOT NULL DEFAULT 0,
                output_tokens INTEGER NOT NULL DEFAULT 0,
                estimated_tokens INTEGER NOT NULL DEFAULT 0,
                stream INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_request_usage_window
            ON request_usage(identity, provider, created_at)
            """
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_request_usage_created_at
            ON request_usage(created_at)
            """
        )

    @staticmethod
    def _env_int(name: str, default: int) -> int:
        try:
            return int(os.environ.get(name, default))
        except (TypeError, ValueError):
            logger.warning("Invalid integer for %s; using default %s", name, default)
            return default

    @classmethod
    def _provider_limit(cls, provider: str, name: str, default: int) -> int:
        provider_prefix = re.sub(r"[^A-Z0-9]+", "_", provider.upper()).strip("_")
        provider_env = f"{provider_prefix}_{name}"
        shared_env = name
        provider_default = PROVIDER_LIMIT_DEFAULTS.get(provider, {}).get(name, default)
        return cls._env_int(provider_env, cls._env_int(shared_env, provider_default))

    @staticmethod
    def _iter_content_text(value: Any):
        if isinstance(value, str):
            yield value
        elif isinstance(value, dict):
            if isinstance(value.get("text"), str):
                yield value["text"]
            if isinstance(value.get("content"), (str, list, dict)):
                yield from RateLimitService._iter_content_text(value["content"])
            if isinstance(value.get("parts"), list):
                yield from RateLimitService._iter_content_text(value["parts"])
        elif isinstance(value, list):
            for item in value:
                yield from RateLimitService._iter_content_text(item)

    @classmethod
    def _message_text_values(cls, messages: Any):
        if not isinstance(messages, list):
            return
        for message in messages:
            if isinstance(message, str):
                yield message
                continue
            if not isinstance(message, dict):
                continue
            if "content" in message:
                yield from cls._iter_content_text(message["content"])
            elif "text" in message:
                yield from cls._iter_content_text(message["text"])
            if "parts" in message:
                yield from cls._iter_content_text(message["parts"])
            if "contents" in message:
                yield from cls._message_text_values(message["contents"])

    @classmethod
    def _payload_text_values(cls, payload: Dict[str, Any]):
        if "instructions" in payload:
            yield from cls._iter_content_text(payload["instructions"])
        if isinstance(payload.get("messages"), list):
            yield from cls._message_text_values(payload["messages"])
            return
        if isinstance(payload.get("contents"), list):
            yield from cls._message_text_values(payload["contents"])
            return
        if "input" in payload:
            yield from cls._iter_content_text(payload["input"])
            return
        if "prompt" in payload:
            yield from cls._iter_content_text(payload["prompt"])
            return

    @classmethod
    def estimate_input_tokens(cls, payload: Optional[Dict[str, Any]]) -> int:
        if not isinstance(payload, dict):
            return 0

        text = " ".join(cls._payload_text_values(payload))
        text_tokens = max(1, len(text) // 4) if text else 0

        billable_structures: list[Any] = []
        for key in (
            "functions",
            "json_schema",
            "response_format",
            "response_schema",
            "tool_choice",
            "tools",
        ):
            if key in payload:
                billable_structures.append({key: payload[key]})
        for message in payload.get("messages", []):
            if not isinstance(message, dict):
                continue
            for key in ("function_call", "tool_calls"):
                if key in message:
                    billable_structures.append({key: message[key]})

        structured_tokens = 0
        if billable_structures:
            serialized = json.dumps(
                billable_structures,
                ensure_ascii=False,
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")
            structured_tokens = max(1, (len(serialized) + 3) // 4)
        return text_tokens + structured_tokens

    @staticmethod
    def requested_output_tokens(payload: Optional[Dict[str, Any]]) -> Optional[int]:
        if not isinstance(payload, dict):
            return None

        requested_values: list[int] = []
        for key in ("max_tokens", "max_completion_tokens", "max_output_tokens"):
            if key not in payload or payload[key] is None:
                continue
            value = payload[key]
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{key} must be a non-negative integer")
            requested_values.append(value)

        generation_config = payload.get("generationConfig")
        if isinstance(generation_config, dict) and "maxOutputTokens" in generation_config:
            value = generation_config["maxOutputTokens"]
            if value is not None and (
                isinstance(value, bool) or not isinstance(value, int) or value < 0
            ):
                raise ValueError(
                    "generationConfig.maxOutputTokens must be a non-negative integer"
                )
            if value is not None:
                requested_values.append(value)

        return max(requested_values) if requested_values else None

    @classmethod
    def _validated_output_tokens(
        cls,
        payload: Optional[Dict[str, Any]],
    ) -> tuple[int, Optional[LimitDecision]]:
        try:
            requested = cls.requested_output_tokens(payload)
            if requested is not None:
                return requested, None
            if isinstance(payload, dict) and any(
                key in payload for key in ("contents", "input", "messages", "prompt")
            ):
                return DEFAULT_RESERVED_OUTPUT_TOKENS, None
            return 0, None
        except ValueError as error:
            return 0, LimitDecision(
                False,
                status_code=400,
                error="invalid_max_output_tokens",
                message=str(error),
            )

    @staticmethod
    def _identity_for_user(user: Optional[Dict[str, Any]], remote_addr: Optional[str]) -> tuple[str, Optional[str]]:
        if user:
            username = user.get("username") or user.get("id")
            key_prefix = user.get("api_key_prefix")
            identity = username or key_prefix or remote_addr or "unknown"
            return str(identity), key_prefix
        return remote_addr or "unknown", None

    @staticmethod
    def _iso_cutoff(seconds: int) -> str:
        return (_utcnow() - timedelta(seconds=seconds)).isoformat()

    @staticmethod
    def _denial(
        minute_count: int,
        token_limited: bool,
        daily_count: int,
        rpm_limit: int,
        daily_limit: int,
        metadata: Dict[str, Any],
        *, minute_tokens=0, connection=None,
    ) -> Optional[LimitDecision]:
        """The first exceeded limit, checked in the same order by every ledger."""
        retry_after = capture_admission(
            metadata, minute_count, minute_tokens, daily_count,
            token_limited, _utcnow(), connection=connection,
        )
        if minute_count >= rpm_limit:
            return LimitDecision(
                False,
                status_code=429,
                error="rate_limit_exceeded",
                message="Request-per-minute limit exceeded.",
                retry_after=retry_after or 60,
                metadata=metadata,
            )
        if token_limited:
            return LimitDecision(
                False,
                status_code=429,
                error="token_rate_limit_exceeded",
                message="Token-per-minute limit exceeded.",
                retry_after=retry_after or 60,
                metadata=metadata,
            )
        if daily_count >= daily_limit:
            return LimitDecision(
                False,
                status_code=429,
                error="daily_budget_exceeded",
                message="Daily request budget exceeded.",
                retry_after=retry_after or 60 * 60,
                metadata=metadata,
            )
        return None

    @classmethod
    def check_request_size(cls, provider: str, payload_bytes: bytes,
                           max_request_bytes: Optional[int] = None) -> LimitDecision:
        """Apply the body-size safety limit without reserving usage. Media uploads pass
        their route's larger limit; everything else uses the provider's."""
        if max_request_bytes is None:
            max_request_bytes = cls._provider_limit(
                provider,
                "MAX_REQUEST_BYTES",
                1024 * 1024,
            )
        if len(payload_bytes or b"") > max_request_bytes:
            return LimitDecision(
                False,
                status_code=413,
                error="request_too_large",
                message="Request body exceeds the configured maximum size.",
                metadata={"max_request_bytes": max_request_bytes},
            )
        return LimitDecision(
            True,
            metadata={"max_request_bytes": max_request_bytes},
        )

    @classmethod
    def reserve_request_slot(
        cls,
        provider: str,
        user: Optional[Dict[str, Any]],
        remote_addr: Optional[str],
        payload_json: Optional[Dict[str, Any]] = None,
    ) -> LimitDecision:
        """Atomically reserve RPM and daily capacity before expensive preprocessing."""
        output_tokens, invalid_output = cls._validated_output_tokens(payload_json)
        if invalid_output is not None:
            return invalid_output
        max_output_tokens = cls._provider_limit(
            provider,
            "MAX_OUTPUT_TOKENS",
            8192,
        )
        if output_tokens and output_tokens > max_output_tokens:
            return LimitDecision(
                False,
                status_code=400,
                error="max_output_too_large",
                message="Requested output token count exceeds the configured maximum.",
                metadata={
                    "output_tokens": output_tokens,
                    "max_output_tokens": max_output_tokens,
                },
            )
        if os.environ.get("RATE_LIMIT_ENABLED", "true").lower() in {
            "0",
            "false",
            "no",
        }:
            return LimitDecision(
                True,
                metadata={"provider": provider, "reservation_id": None},
            )

        identity, key_prefix = cls._identity_for_user(user, remote_addr)
        rpm_limit = cls._provider_limit(
            provider,
            "RATE_LIMIT_RPM",
            cls.RATE_LIMITS.get(provider, cls.RATE_LIMITS["default"])["requests"],
        )
        tpm_limit = cls._provider_limit(provider, "RATE_LIMIT_TPM", 200000)
        daily_limit = cls._provider_limit(provider, "DAILY_REQUEST_LIMIT", 10000)
        metadata = {
            "identity": identity,
            "provider": provider,
            "key_prefix": key_prefix,
            "rpm_limit": rpm_limit,
            "tpm_limit": tpm_limit,
            "daily_request_limit": daily_limit,
        }

        if rate_limit_d1.active():
            # D1 mode: in-memory ledger plus the other instances' cached usage; no D1 call here.
            with rate_limit_d1.transaction() as usage:
                minute_count, minute_tokens, daily_count = usage.window(identity, provider)
                denial = cls._denial(
                    minute_count,
                    minute_tokens >= tpm_limit or minute_tokens + output_tokens > tpm_limit,
                    daily_count,
                    rpm_limit,
                    daily_limit,
                    metadata,
                    minute_tokens=minute_tokens,
                )
                if denial is not None:
                    return denial
                metadata["reservation_id"] = usage.admit(identity, provider, 0)
            return LimitDecision(True, metadata=metadata)

        with closing(cls._connect()) as connection:
            cls._ensure_storage(connection)
            connection.commit()
            connection.execute("BEGIN IMMEDIATE")
            if random.random() < 0.01:  # nosec B311
                cls._prune_old_usage(connection)
            minute_stats = connection.execute(
                    """
                    SELECT COUNT(*) AS request_count,
                           COALESCE(SUM(estimated_tokens), 0) AS token_count
                    FROM request_usage
                    WHERE identity = ? AND provider = ? AND created_at >= ?
                    """,
                    (identity, provider, cls._iso_cutoff(60)),
                ).fetchone()
            minute_count = int(minute_stats["request_count"])
            minute_tokens = int(minute_stats["token_count"])
            daily_count = int(
                connection.execute(
                    """
                    SELECT COUNT(*) AS request_count
                    FROM request_usage
                    WHERE identity = ? AND provider = ? AND created_at >= ?
                    """,
                    (identity, provider, cls._iso_cutoff(24 * 60 * 60)),
                ).fetchone()["request_count"]
            )
            denial = cls._denial(
                minute_count,
                minute_tokens >= tpm_limit or minute_tokens + output_tokens > tpm_limit,
                daily_count,
                rpm_limit,
                daily_limit,
                metadata,
                minute_tokens=minute_tokens,
                connection=connection,
            )
            if denial is not None:
                connection.rollback()
                return denial

            cursor = connection.execute(
                """
                INSERT INTO request_usage (
                    created_at, identity, key_prefix, provider, remote_addr,
                    input_tokens, output_tokens, estimated_tokens, stream
                )
                VALUES (?, ?, ?, ?, ?, 0, 0, 0, 0)
                """,
                (
                    _utcnow().isoformat(),
                    identity,
                    key_prefix,
                    provider,
                    remote_addr,
                ),
            )
            connection.commit()
            metadata["reservation_id"] = int(cursor.lastrowid)
            return LimitDecision(True, metadata=metadata)

    @classmethod
    def finalize_request_slot(
        cls,
        reservation_id: Optional[int],
        provider: str,
        user: Optional[Dict[str, Any]],
        payload_bytes: bytes,
        payload_json: Optional[Dict[str, Any]],
        remote_addr: Optional[str],
    ) -> LimitDecision:
        """Validate and attach exact transformed-token estimates to a reserved slot."""
        size_decision = cls.check_request_size(provider, payload_bytes)
        if not size_decision.allowed:
            return size_decision

        input_tokens = cls.estimate_input_tokens(payload_json)
        output_tokens, invalid_output = cls._validated_output_tokens(payload_json)
        if invalid_output is not None:
            return invalid_output
        estimated_tokens = input_tokens + output_tokens
        max_prompt_tokens = cls._provider_limit(
            provider,
            "MAX_PROMPT_TOKENS",
            128000,
        )
        max_output_tokens = cls._provider_limit(
            provider,
            "MAX_OUTPUT_TOKENS",
            8192,
        )
        if input_tokens > max_prompt_tokens:
            return LimitDecision(
                False,
                status_code=400,
                error="prompt_too_large",
                message="Prompt token estimate exceeds the configured maximum.",
                metadata={
                    "input_tokens": input_tokens,
                    "max_prompt_tokens": max_prompt_tokens,
                },
            )
        if output_tokens and output_tokens > max_output_tokens:
            return LimitDecision(
                False,
                status_code=400,
                error="max_output_too_large",
                message="Requested output token count exceeds the configured maximum.",
                metadata={
                    "output_tokens": output_tokens,
                    "max_output_tokens": max_output_tokens,
                },
            )

        if os.environ.get("RATE_LIMIT_ENABLED", "true").lower() in {
            "0",
            "false",
            "no",
        }:
            return LimitDecision(
                True,
                metadata={
                    "provider": provider,
                    "input_tokens": input_tokens,
                    "output_tokens": output_tokens,
                    "estimated_tokens": estimated_tokens,
                    "reservation_id": None,
                },
            )

        if isinstance(reservation_id, bool) or not isinstance(reservation_id, int):
            return LimitDecision(
                False,
                status_code=500,
                error="invalid_rate_reservation",
                message="The request rate-limit reservation is invalid.",
            )

        identity, key_prefix = cls._identity_for_user(user, remote_addr)
        rpm_limit = cls._provider_limit(
            provider,
            "RATE_LIMIT_RPM",
            cls.RATE_LIMITS.get(provider, cls.RATE_LIMITS["default"])["requests"],
        )
        tpm_limit = cls._provider_limit(provider, "RATE_LIMIT_TPM", 200000)
        daily_limit = cls._provider_limit(provider, "DAILY_REQUEST_LIMIT", 10000)
        metadata = {
            "identity": identity,
            "provider": provider,
            "key_prefix": key_prefix,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "estimated_tokens": estimated_tokens,
            "rpm_limit": rpm_limit,
            "tpm_limit": tpm_limit,
            "daily_request_limit": daily_limit,
            "reservation_id": reservation_id,
        }

        if rate_limit_d1.active():
            with rate_limit_d1.transaction() as usage:
                if not usage.owns(reservation_id, identity, provider):
                    return LimitDecision(
                        False,
                        status_code=500,
                        error="invalid_rate_reservation",
                        message="The request rate-limit reservation was not found.",
                        metadata=metadata,
                    )
                minute_count, minute_tokens, daily_count = usage.window(
                    identity, provider, exclude=reservation_id
                )
                denial = cls._denial(
                    minute_count,
                    bool(estimated_tokens)
                    and minute_tokens + estimated_tokens > tpm_limit,
                    daily_count,
                    rpm_limit,
                    daily_limit,
                    metadata,
                    minute_tokens=minute_tokens,
                )
                if denial is not None:
                    return denial
                usage.settle(reservation_id, estimated_tokens)
            return LimitDecision(True, metadata=metadata)

        with closing(cls._connect()) as connection:
            cls._ensure_storage(connection)
            connection.commit()
            connection.execute("BEGIN IMMEDIATE")
            reservation = connection.execute(
                """
                SELECT id FROM request_usage
                WHERE id = ? AND identity = ? AND provider = ?
                """,
                (reservation_id, identity, provider),
            ).fetchone()
            if reservation is None:
                connection.rollback()
                return LimitDecision(
                    False,
                    status_code=500,
                    error="invalid_rate_reservation",
                    message="The request rate-limit reservation was not found.",
                    metadata=metadata,
                )

            minute_stats = connection.execute(
                """
                SELECT COUNT(*) AS request_count,
                       COALESCE(SUM(estimated_tokens), 0) AS token_count
                FROM request_usage
                WHERE identity = ? AND provider = ? AND created_at >= ? AND id != ?
                """,
                (identity, provider, cls._iso_cutoff(60), reservation_id),
            ).fetchone()
            minute_count = int(minute_stats["request_count"])
            minute_tokens = int(minute_stats["token_count"])
            daily_count = int(
                connection.execute(
                    """
                    SELECT COUNT(*) AS request_count
                    FROM request_usage
                    WHERE identity = ? AND provider = ? AND created_at >= ? AND id != ?
                    """,
                    (
                        identity,
                        provider,
                        cls._iso_cutoff(24 * 60 * 60),
                        reservation_id,
                    ),
                ).fetchone()["request_count"]
            )
            denial = cls._denial(
                minute_count,
                bool(estimated_tokens) and minute_tokens + estimated_tokens > tpm_limit,
                daily_count,
                rpm_limit,
                daily_limit,
                metadata,
                minute_tokens=minute_tokens,
                connection=connection,
            )
            if denial is not None:
                connection.rollback()
                return denial

            connection.execute(
                """
                UPDATE request_usage
                SET created_at = ?, input_tokens = ?, output_tokens = ?,
                    estimated_tokens = ?, stream = ?
                WHERE id = ?
                """,
                (
                    _utcnow().isoformat(),
                    input_tokens,
                    output_tokens,
                    estimated_tokens,
                    int(bool(payload_json.get("stream")))
                    if isinstance(payload_json, dict)
                    else 0,
                    reservation_id,
                ),
            )
            connection.commit()
            return LimitDecision(True, metadata=metadata)

    @classmethod
    def _prune_old_usage(cls, connection: sqlite3.Connection) -> None:
        retention_seconds = cls._env_int("RATE_LIMIT_USAGE_RETENTION_SECONDS", 48 * 60 * 60)
        connection.execute(
            "DELETE FROM request_usage WHERE created_at < ?",
            (cls._iso_cutoff(retention_seconds),),
        )

    @classmethod
    def enforce_request(
        cls,
        provider: str,
        user: Optional[Dict[str, Any]],
        payload_bytes: bytes,
        payload_json: Optional[Dict[str, Any]],
        remote_addr: Optional[str],
        max_request_bytes: Optional[int] = None,
    ) -> LimitDecision:
        """
        Reserve a request budget slot before dispatch.

        The proxy enforces limits before upstream calls so bursts and failed-cost
        probes cannot bypass RPM/TPM gates. Failed upstream requests currently
        remain counted until request usage reconciliation is added.
        """
        size_decision = cls.check_request_size(provider, payload_bytes, max_request_bytes)
        if not size_decision.allowed:
            return size_decision

        input_tokens = cls.estimate_input_tokens(payload_json)
        output_tokens, invalid_output = cls._validated_output_tokens(payload_json)
        if invalid_output is not None:
            return invalid_output
        max_prompt_tokens = cls._provider_limit(provider, "MAX_PROMPT_TOKENS", 128000)
        max_output_tokens = cls._provider_limit(provider, "MAX_OUTPUT_TOKENS", 8192)
        if input_tokens > max_prompt_tokens:
            return LimitDecision(
                False,
                status_code=400,
                error="prompt_too_large",
                message="Prompt token estimate exceeds the configured maximum.",
                metadata={"input_tokens": input_tokens, "max_prompt_tokens": max_prompt_tokens},
            )
        if output_tokens and output_tokens > max_output_tokens:
            return LimitDecision(
                False,
                status_code=400,
                error="max_output_too_large",
                message="Requested output token count exceeds the configured maximum.",
                metadata={"output_tokens": output_tokens, "max_output_tokens": max_output_tokens},
            )

        if os.environ.get("RATE_LIMIT_ENABLED", "true").lower() in {
            "0",
            "false",
            "no",
        }:
            return LimitDecision(
                True,
                metadata={
                    **size_decision.metadata,
                    "provider": provider,
                    "input_tokens": input_tokens,
                    "output_tokens": output_tokens,
                    "estimated_tokens": input_tokens + output_tokens,
                },
            )

        identity, key_prefix = cls._identity_for_user(user, remote_addr)
        estimated_tokens = input_tokens + output_tokens
        rpm_limit = cls._provider_limit(provider, "RATE_LIMIT_RPM", cls.RATE_LIMITS.get(provider, cls.RATE_LIMITS["default"])["requests"])
        tpm_limit = cls._provider_limit(provider, "RATE_LIMIT_TPM", 200000)
        daily_limit = cls._provider_limit(provider, "DAILY_REQUEST_LIMIT", 10000)
        metadata = {
            "identity": identity,
            "provider": provider,
            "key_prefix": key_prefix,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "estimated_tokens": estimated_tokens,
            "rpm_limit": rpm_limit,
            "tpm_limit": tpm_limit,
            "daily_request_limit": daily_limit,
        }

        if rate_limit_d1.active():
            with rate_limit_d1.transaction() as usage:
                minute_count, minute_tokens, daily_count = usage.window(identity, provider)
                denial = cls._denial(
                    minute_count,
                    bool(estimated_tokens)
                    and minute_tokens + estimated_tokens > tpm_limit,
                    daily_count,
                    rpm_limit,
                    daily_limit,
                    metadata,
                    minute_tokens=minute_tokens,
                )
                if denial is not None:
                    return denial
                usage.admit(identity, provider, estimated_tokens)
            return LimitDecision(True, metadata=metadata)

        with closing(cls._connect()) as connection:
            cls._ensure_storage(connection)
            connection.commit()
            connection.execute("BEGIN IMMEDIATE")
            minute_cutoff = cls._iso_cutoff(60)
            day_cutoff = cls._iso_cutoff(24 * 60 * 60)
            minute_stats = connection.execute(
                """
                SELECT COUNT(*) AS request_count,
                       COALESCE(SUM(estimated_tokens), 0) AS token_count
                FROM request_usage
                WHERE identity = ? AND provider = ? AND created_at >= ?
                """,
                (identity, provider, minute_cutoff),
            ).fetchone()
            daily_stats = connection.execute(
                """
                SELECT COUNT(*) AS request_count
                FROM request_usage
                WHERE identity = ? AND provider = ? AND created_at >= ?
                """,
                (identity, provider, day_cutoff),
            ).fetchone()

            minute_count = int(minute_stats["request_count"])
            minute_tokens = int(minute_stats["token_count"])
            daily_count = int(daily_stats["request_count"])

            denial = cls._denial(
                minute_count,
                bool(estimated_tokens) and minute_tokens + estimated_tokens > tpm_limit,
                daily_count,
                rpm_limit,
                daily_limit,
                metadata,
                minute_tokens=minute_tokens,
                connection=connection,
            )
            if denial is not None:
                connection.rollback()
                return denial

            connection.execute(
                """
                INSERT INTO request_usage (
                    created_at, identity, key_prefix, provider, remote_addr,
                    input_tokens, output_tokens, estimated_tokens, stream
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _utcnow().isoformat(),
                    identity,
                    key_prefix,
                    provider,
                    remote_addr,
                    input_tokens,
                    output_tokens,
                    estimated_tokens,
                    int(bool(payload_json.get("stream"))) if isinstance(payload_json, dict) else 0,
                ),
            )
            # Non-security sampling for opportunistic cleanup.
            if random.random() < 0.01:  # nosec B311
                cls._prune_old_usage(connection)
            connection.commit()
            return LimitDecision(True, metadata=metadata)

    @classmethod
    def get_next_groq_key(cls) -> Optional[str]:
        """
        Rotate through the configured Groq API keys and return the next key 
        that still has available tokens within the last minute.
        
        The loop is explicitly capped by the number of keys to avoid any infinite 
        looping scenario. If no suitable key is found after trying each one once, 
        we return None immediately.
        
        Returns:
            Optional[str]: The next available Groq API key, or None if all are exhausted or none are configured.
        """
        with cls._lock:
            # If no keys configured, return None immediately
            if not Config.GROQ_API_KEYS:
                logger.warning("No Groq API keys configured.")
                return None

            keys_count = len(Config.GROQ_API_KEYS)
            
            # Ensure keys_count is positive (it should be if GROQ_API_KEYS is not empty)
            if keys_count == 0:
                logger.warning("No Groq API keys available (empty configuration).")
                return None

            # Try each key at most once
            for _ in range(keys_count):
                cls._current_groq_key_index = (cls._current_groq_key_index + 1) % keys_count
                current_key = Config.GROQ_API_KEYS[cls._current_groq_key_index]

                if cls.check_groq_token_limit(current_key):
                    logger.info(
                        f"Using Groq API key {cls._current_groq_key_index + 1}/{keys_count}"
                    )
                    return current_key
                else:
                    logger.info(
                        f"Groq API key {cls._current_groq_key_index + 1} is token-limited, trying next key."
                    )
            
            logger.warning("All Groq API keys are token-limited.")
            return None

    @classmethod
    def update_groq_token_usage(cls, api_key: str, token_count: int) -> None:
        """
        Update the token usage record for a given Groq API key.

        Args:
            api_key (str): The Groq API key used.
            token_count (int): Number of tokens consumed by this request.
        """
        if not api_key:
            return
            
        with cls._lock:
            now = datetime.now()
            # Clean up usage older than 1 minute
            cls._groq_token_usage.setdefault(api_key, [])
            cls._groq_token_usage[api_key] = [
                (timestamp, tokens)
                for timestamp, tokens in cls._groq_token_usage[api_key]
                if now - timestamp < timedelta(minutes=1)
            ]
            
            # Append the new usage
            cls._groq_token_usage[api_key].append((now, token_count))
            
            total_tokens = sum(t for _, t in cls._groq_token_usage[api_key])
            logger.info(
                f"Groq API key usage updated: {total_tokens}/{Config.GROQ_TOKEN_LIMIT} tokens in the last minute."
            )

    @classmethod
    def check_groq_token_limit(cls, api_key: str) -> bool:
        """
        Check if the specified Groq API key still has available tokens within the last minute.

        Args:
            api_key (str): The Groq API key to check.

        Returns:
            bool: True if the key can still be used, False if it has reached its token limit.
        """
        if not api_key:
            return False

        with cls._lock:
            now = datetime.now()
            minute_ago = now - timedelta(minutes=1)

            usage = cls._groq_token_usage.get(api_key, [])
            total_tokens = sum(tokens for timestamp, tokens in usage if timestamp > minute_ago)
            
            available = total_tokens < Config.GROQ_TOKEN_LIMIT
            if not available:
                logger.warning(
                    f"Groq API key token limit reached: {total_tokens}/{Config.GROQ_TOKEN_LIMIT} tokens in last minute. "
                    "Will attempt to use next available key."
                )
            return available

    @classmethod
    def is_rate_limited(cls, provider: str) -> bool:
        """
        Determine if the request is rate-limited for the given provider.
        Rate limits are enforced per IP address.

        Args:
            provider (str): The provider name.

        Returns:
            bool: True if rate limit has been exceeded, False otherwise.
        """
        with cls._lock:
            now = datetime.now()
            client_ip = request.remote_addr or "unknown_ip"
            key = f"{provider}:{client_ip}"

            limit_settings = cls.RATE_LIMITS.get(provider, cls.RATE_LIMITS['default'])

            # Remove requests older than the current time window
            cls._requests.setdefault(key, [])
            windowed_requests = [
                t for t in cls._requests[key]
                if now - t < limit_settings['window']
            ]
            cls._requests[key] = windowed_requests

            # Check if limit is exceeded
            if len(cls._requests[key]) >= limit_settings['requests']:
                logger.warning(
                    f"Request rate limit exceeded for {provider} from {client_ip}: "
                    f"{len(cls._requests[key])} requests in the last minute. "
                    f"Limit is {limit_settings['requests']} requests per minute."
                )
                return True

            # Record this request time
            cls._requests[key].append(now)
            return False
