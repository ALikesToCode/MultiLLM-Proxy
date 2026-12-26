import logging
import re
import sqlite3
import threading
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from providers.anthropic import anthropic_catalog_metadata
from providers.cline_pass import (
    CLINE_RECOMMENDED_MODELS_PATH,
    cline_pass_catalog_entries,
)
from providers.codex_everywhere import CODEX_EVERYWHERE_POOLS
from providers.image_relays import image_relay_specs
from providers.local_inference import (
    LOCAL_INFERENCE_PROVIDERS,
    local_catalog_metadata,
    local_inference_base_urls,
    normalize_local_base_url,
)
from providers.opencode_go import is_opencode_zen_free_model
from services import provider_catalog_d1
from services.anthropic_catalog import fetch_anthropic_catalog
from services.provider_capability_discovery import enrich_model_capabilities
from services.provider_catalog_metadata import (
    decode_provider_metadata,
    encode_provider_metadata,
    sanitize_provider_metadata,
)
from services.sqlite_store import connect, storage_path

logger = logging.getLogger(__name__)
MAX_MODELS_PER_PROVIDER = 5000
_MODEL_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/+@-]{0,255}$")
PUBLIC_CATALOG_PROVIDERS = frozenset({"cline-pass", "navyai", "openrouter"})


@dataclass(frozen=True)
class ProviderCatalogSpec:
    upstream_path: str
    proxy_path: str


@dataclass(frozen=True)
class ProviderCatalogModel:
    provider: str
    model_id: str
    discovered_at: str
    context_window: int | None = None
    max_output_tokens: int | None = None
    metadata: dict[str, Any] | None = None


PROVIDER_CATALOG_SPECS = {
    **{provider: ProviderCatalogSpec("models", f"/{provider}/models")
       for provider in sorted(LOCAL_INFERENCE_PROVIDERS)},
    "anthropic": ProviderCatalogSpec("v1/models", "/anthropic/v1/models"),
    "aihubmix": ProviderCatalogSpec("v1/models", "/aihubmix/v1/models"),
    "openai": ProviderCatalogSpec("v1/models", "/openai/v1/models"),
    "openrouter": ProviderCatalogSpec("models", "/openrouter/models"),
    "linkapi": ProviderCatalogSpec("v1/models", "/linkapi/v1/models"),
    "codex-easy": ProviderCatalogSpec("v1/models", "/codex-easy/v1/models"),
    **{
        pool.provider: ProviderCatalogSpec("v1/models", f"/{pool.provider}/v1/models")
        for pool in CODEX_EVERYWHERE_POOLS
    },
    "kimi-code": ProviderCatalogSpec("models", "/kimi-code/v1/models"),
    "cline-pass": ProviderCatalogSpec(
        CLINE_RECOMMENDED_MODELS_PATH, f"/cline-pass/{CLINE_RECOMMENDED_MODELS_PATH}"
    ),
    "spur": ProviderCatalogSpec("models", "/spur/models"),
    "coralbricks": ProviderCatalogSpec("models", "/coralbricks/models"),
    "openai-grant": ProviderCatalogSpec("v1/models", "/openai-grant/v1/models"),
    "groq": ProviderCatalogSpec("openai/v1/models", "/groq/openai/v1/models"),
    "opencode": ProviderCatalogSpec("models", "/opencode/v1/models"),
    "nanogpt": ProviderCatalogSpec("v1/models", "/nanogpt/v1/models"),
    "navyai": ProviderCatalogSpec("v1/models", "/navyai/v1/models"),
    "together": ProviderCatalogSpec("v1/models", "/together/v1/models"),
    "xai": ProviderCatalogSpec("v1/models", "/xai/v1/models"),
    "cerebras": ProviderCatalogSpec("v1/models", "/cerebras/v1/models"),
    **{
        spec.provider: ProviderCatalogSpec(
            "v1/models",
            f"/{spec.provider}/v1/models",
        )
        for spec in image_relay_specs()
    },
}


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class ProviderCatalogService:
    """Discover and cache provider model IDs without persisting credentials.

    With the Worker's D1 store the last good catalog of each provider is kept there
    (services.provider_catalog_d1), so a new Container starts with it.
    """

    _catalog_cache: dict[str, tuple[ProviderCatalogModel, ...]] = {}
    _catalog_cache_lock = threading.RLock()
    _durable_catalog: tuple[int, tuple[ProviderCatalogModel, ...]] = (-1, ())

    @classmethod
    def _durable_models(cls) -> tuple[ProviderCatalogModel, ...]:
        snapshots, version = provider_catalog_d1.snapshots()
        with cls._catalog_cache_lock:
            if cls._durable_catalog[0] == version:
                return cls._durable_catalog[1]
        models = tuple(
            sorted(
                (
                    ProviderCatalogModel(
                        provider=provider,
                        model_id=model_id,
                        discovered_at=discovered_at,
                        context_window=context_window,
                        max_output_tokens=max_output_tokens,
                        metadata=decode_provider_metadata(metadata_json),
                    )
                    for provider, (discovered_at, rows) in snapshots.items()
                    for model_id, context_window, max_output_tokens, metadata_json in rows
                ),
                key=lambda model: (model.provider, model.model_id),
            )
        )
        with cls._catalog_cache_lock:
            cls._durable_catalog = (version, models)
        return models

    @staticmethod
    def _cache_key() -> str:
        return str(
            storage_path(
                "MODEL_REGISTRY_DB_PATH",
                "model_registry.sqlite3",
            ).absolute()
        )

    @staticmethod
    def _connect() -> sqlite3.Connection:
        return connect(storage_path("MODEL_REGISTRY_DB_PATH", "model_registry.sqlite3"))

    @classmethod
    def _ensure_storage(cls, connection: sqlite3.Connection) -> None:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS provider_model_catalog (
                provider TEXT NOT NULL,
                model_id TEXT NOT NULL,
                discovered_at TEXT NOT NULL,
                context_window INTEGER,
                max_output_tokens INTEGER,
                metadata_json TEXT,
                PRIMARY KEY (provider, model_id)
            )
            """
        )
        columns = {
            str(row["name"])
            for row in connection.execute(
                "PRAGMA table_info(provider_model_catalog)"
            ).fetchall()
        }
        if "context_window" not in columns:
            connection.execute(
                "ALTER TABLE provider_model_catalog ADD COLUMN context_window INTEGER"
            )
        if "max_output_tokens" not in columns:
            connection.execute(
                "ALTER TABLE provider_model_catalog ADD COLUMN max_output_tokens INTEGER"
            )
        if "metadata_json" not in columns:
            connection.execute(
                "ALTER TABLE provider_model_catalog ADD COLUMN metadata_json TEXT"
            )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_provider_model_catalog_provider
            ON provider_model_catalog(provider, model_id)
            """
        )

    @classmethod
    def list_models(cls) -> list[ProviderCatalogModel]:
        models = cls._stored_models()
        enabled = local_inference_base_urls()
        return [model for model in models
                if model.provider not in LOCAL_INFERENCE_PROVIDERS or model.provider in enabled]

    @classmethod
    def _stored_models(cls) -> list[ProviderCatalogModel]:
        if provider_catalog_d1.using_d1():
            return list(cls._durable_models())
        cache_key = cls._cache_key()
        with cls._catalog_cache_lock:
            cached = cls._catalog_cache.get(cache_key)
            if cached is not None:
                return list(cached)

            with closing(cls._connect()) as connection:
                cls._ensure_storage(connection)
                connection.commit()
                rows = connection.execute(
                    """
                    SELECT provider, model_id, discovered_at,
                           context_window, max_output_tokens, metadata_json
                    FROM provider_model_catalog
                    ORDER BY provider, model_id
                    """
                ).fetchall()
            models = tuple(
                ProviderCatalogModel(
                    provider=str(row["provider"]),
                    model_id=str(row["model_id"]),
                    discovered_at=str(row["discovered_at"]),
                    context_window=(
                        int(row["context_window"])
                        if row["context_window"] is not None
                        else None
                    ),
                    max_output_tokens=(
                        int(row["max_output_tokens"])
                        if row["max_output_tokens"] is not None
                        else None
                    ),
                    metadata=decode_provider_metadata(row["metadata_json"]),
                )
                for row in rows
            )
            cls._catalog_cache[cache_key] = models
            return list(models)

    @classmethod
    def has_model(cls, provider: str, model_id: str) -> bool:
        """Return whether a model appears in the last successful live catalog."""
        if provider in LOCAL_INFERENCE_PROVIDERS and provider not in local_inference_base_urls():
            return False
        if provider_catalog_d1.using_d1():
            return any(
                model.provider == provider and model.model_id == model_id
                for model in cls._durable_models()
            )
        with closing(cls._connect()) as connection:
            cls._ensure_storage(connection)
            connection.commit()
            row = connection.execute(
                """
                SELECT 1
                FROM provider_model_catalog
                WHERE provider = ? AND model_id = ?
                LIMIT 1
                """,
                (provider, model_id),
            ).fetchone()
        return row is not None

    @classmethod
    def replace_provider_models(
        cls,
        provider: str,
        models: tuple[str | ProviderCatalogModel, ...],
        *,
        discovered_at: str | None = None,
    ) -> bool:
        """Replace one provider's catalog; False when D1 is in use and did not store it."""
        timestamp = discovered_at or _utcnow_iso()
        records = [
            (
                provider,
                model.model_id if isinstance(model, ProviderCatalogModel) else model,
                timestamp,
                model.context_window
                if isinstance(model, ProviderCatalogModel)
                else None,
                model.max_output_tokens
                if isinstance(model, ProviderCatalogModel)
                else None,
                encode_provider_metadata(model.metadata)
                if isinstance(model, ProviderCatalogModel)
                else None,
            )
            for model in models
        ]
        if provider_catalog_d1.using_d1():
            return provider_catalog_d1.save(
                provider, timestamp, [(record[1], *record[3:]) for record in records]
            )
        cache_key = cls._cache_key()
        with cls._catalog_cache_lock:
            with closing(cls._connect()) as connection:
                cls._ensure_storage(connection)
                connection.commit()
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(
                    "DELETE FROM provider_model_catalog WHERE provider = ?",
                    (provider,),
                )
                connection.executemany(
                    """
                    INSERT INTO provider_model_catalog (
                        provider,
                        model_id,
                        discovered_at,
                        context_window,
                        max_output_tokens,
                        metadata_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    records,
                )
                connection.commit()
            cls._catalog_cache.pop(cache_key, None)
        return True

    @staticmethod
    def _model_collection(payload: Any, provider: str = "") -> list[Any]:
        if provider == "cline-pass":
            return cline_pass_catalog_entries(payload)
        if isinstance(payload, list):
            return payload
        if not isinstance(payload, dict):
            return []
        for key in ("data", "models", "items"):
            collection = payload.get(key)
            if isinstance(collection, list):
                return collection
            if isinstance(collection, dict):
                return list(collection.values())
        return []

    @staticmethod
    def _normalize_model_id(provider: str, item: Any) -> str | None:
        candidate: str | None
        if isinstance(item, str):
            candidate = item
        elif isinstance(item, dict):
            candidate = next(
                (
                    item[key]
                    for key in ("id", "model", "model_id", "name")
                    if isinstance(item.get(key), str)
                ),
                None,
            )
        else:
            candidate = None
        if not candidate:
            return None
        candidate = candidate.strip()
        provider_prefix = f"{provider}:"
        if candidate.lower().startswith(provider_prefix.lower()):
            candidate = candidate[len(provider_prefix) :]
        return candidate if _MODEL_ID_PATTERN.fullmatch(candidate) else None

    @staticmethod
    def _positive_integer(value: Any) -> int | None:
        if isinstance(value, bool):
            return None
        try:
            parsed = int(value)
        except (TypeError, ValueError, OverflowError):
            return None
        return parsed if parsed > 0 else None

    @staticmethod
    def _minimum_limit(*values: int | None) -> int | None:
        present = [value for value in values if value is not None]
        return min(present) if present else None

    @classmethod
    def _extract_limit(
        cls,
        item: Any,
        keys: tuple[str, ...],
    ) -> int | None:
        if not isinstance(item, dict):
            return None
        containers = [item]
        containers.extend(
            item[key]
            for key in ("top_provider", "limits", "metadata", "capabilities")
            if isinstance(item.get(key), dict)
        )
        values = [
            parsed
            for container in containers
            for key in keys
            if (parsed := cls._positive_integer(container.get(key))) is not None
        ]
        return min(values) if values else None

    @classmethod
    def extract_models(
        cls,
        provider: str,
        payload: Any,
        *,
        discovered_at: str | None = None,
    ) -> tuple[ProviderCatalogModel, ...]:
        timestamp = discovered_at or _utcnow_iso()
        normalized: dict[str, ProviderCatalogModel] = {}
        for item in cls._model_collection(payload, provider):
            model_id = cls._normalize_model_id(provider, item)
            if not model_id:
                continue
            context_window = cls._extract_limit(
                item,
                (
                    "context_window",
                    "context_length",
                    "max_context_length",
                    "max_input_tokens",
                    "input_token_limit",
                ),
            )
            max_output_tokens = cls._extract_limit(
                item,
                (
                    "max_output_tokens",
                    "max_completion_tokens",
                    "output_token_limit",
                ) + (("max_tokens",) if provider == "anthropic" else ()),
            )
            existing = normalized.get(model_id)
            metadata = sanitize_provider_metadata(
                anthropic_catalog_metadata(item) if provider == "anthropic" else item
            )
            if provider in LOCAL_INFERENCE_PROVIDERS:
                metadata = local_catalog_metadata(provider, metadata)
            if existing:
                context_window = cls._minimum_limit(
                    existing.context_window,
                    context_window,
                )
                max_output_tokens = cls._minimum_limit(
                    existing.max_output_tokens,
                    max_output_tokens,
                )
                metadata = {
                    **(existing.metadata or {}),
                    **(metadata or {}),
                }
            normalized[model_id] = ProviderCatalogModel(
                provider=provider,
                model_id=model_id,
                discovered_at=timestamp,
                context_window=context_window,
                max_output_tokens=max_output_tokens,
                metadata=metadata or None,
            )
        return tuple(normalized[model_id] for model_id in sorted(normalized))

    @classmethod
    def extract_model_ids(cls, provider: str, payload: Any) -> tuple[str, ...]:
        return tuple(model.model_id for model in cls.extract_models(provider, payload))

    @staticmethod
    def _credential_candidates(
        auth_service_cls,
        provider: str,
    ) -> tuple[str | None, ...]:
        if provider in LOCAL_INFERENCE_PROVIDERS:
            return (auth_service_cls.get_api_key(provider),)
        if provider in PUBLIC_CATALOG_PROVIDERS:
            return (None,)
        if provider == "nanogpt":
            return tuple(auth_service_cls.get_api_keys(provider))
        api_key = auth_service_cls.get_api_key(provider)
        return (api_key,) if api_key else ()

    @classmethod
    def _fetch_provider(
        cls,
        provider: str,
        spec: ProviderCatalogSpec,
        base_url: str,
        credentials: tuple[str | None, ...],
        proxy_service_cls,
    ) -> dict[str, Any]:
        last_status: int | None = None
        for credential in credentials:
            response = None
            try:
                headers = proxy_service_cls.prepare_headers(
                    {"Accept": "application/json"},
                    provider,
                    credential,
                    upstream_path=spec.upstream_path,
                )
                url = f"{base_url.rstrip('/')}/{spec.upstream_path}"
                if provider == "anthropic":
                    last_status, payload = fetch_anthropic_catalog(
                        proxy_service_cls, url=url, headers=headers,
                        max_models=MAX_MODELS_PER_PROVIDER,
                    )
                else:
                    response = proxy_service_cls.make_request(
                        method="GET",
                        url=url,
                        headers=headers,
                        params=[],
                        data=None,
                        api_provider=provider,
                        use_cache=False,
                        timeout_override=(3, 10),
                        force_raw_passthrough=True,
                    )
                    last_status = int(response.status_code)
                    payload = response.json() if 200 <= last_status < 300 else None
                if 200 <= last_status < 300:
                    models = cls.extract_models(provider, payload)
                    if models:
                        truncated = len(models) > MAX_MODELS_PER_PROVIDER
                        return {
                            "provider": provider,
                            "status": "updated",
                            "models": models[:MAX_MODELS_PER_PROVIDER],
                            "truncated": truncated,
                        }
                    return {
                        "provider": provider,
                        "status": "failed",
                        "message": "Catalog returned no usable model IDs",
                    }
            except Exception as error:  # noqa: BLE001 - provider transports vary.
                logger.warning(
                    "Provider model catalog refresh failed provider=%s error_type=%s",
                    provider,
                    type(error).__name__,
                )
            finally:
                if response is not None and hasattr(response, "close"):
                    response.close()

        return {
            "provider": provider,
            "status": "failed",
            "message": f"Catalog request returned HTTP {last_status}"
            if last_status is not None
            else "Catalog request failed",
        }

    @classmethod
    def _fetch_configured_provider(
        cls,
        provider: str,
        spec: ProviderCatalogSpec,
        base_url: str,
        credentials: tuple[str | None, ...],
        proxy_service_cls,
        supplemental_base_url: str | None,
    ) -> dict[str, Any]:
        result = cls._fetch_provider_catalog(
            provider, spec, base_url, credentials, proxy_service_cls,
            supplemental_base_url,
        )
        if result["status"] == "updated":
            result["models"] = enrich_model_capabilities(
                provider, base_url, tuple(result["models"])
            )
        return result

    @classmethod
    def _fetch_provider_catalog(
        cls,
        provider: str,
        spec: ProviderCatalogSpec,
        base_url: str,
        credentials: tuple[str | None, ...],
        proxy_service_cls,
        supplemental_base_url: str | None,
    ) -> dict[str, Any]:
        primary = cls._fetch_provider(
            provider,
            spec,
            base_url,
            credentials,
            proxy_service_cls,
        )
        if (
            primary["status"] != "updated"
            or provider != "opencode"
            or not supplemental_base_url
        ):
            return primary

        supplemental = cls._fetch_provider(
            provider,
            spec,
            supplemental_base_url,
            credentials,
            proxy_service_cls,
        )
        if supplemental["status"] != "updated":
            logger.warning("OpenCode free Zen catalog refresh failed")
            return primary

        free_models = (
            model
            for model in supplemental["models"]
            if is_opencode_zen_free_model(model.model_id)
        )
        merged = {
            model.model_id: model
            for model in (*primary["models"], *free_models)
        }
        all_models = tuple(merged[model_id] for model_id in sorted(merged))
        primary["models"] = all_models[:MAX_MODELS_PER_PROVIDER]
        primary["truncated"] = bool(
            primary.get("truncated")
            or supplemental.get("truncated")
            or len(all_models) > MAX_MODELS_PER_PROVIDER
        )
        return primary

    @classmethod
    def refresh_configured(
        cls,
        base_urls: Mapping[str, str],
        auth_service_cls,
        proxy_service_cls,
        *,
        supplemental_base_urls: Mapping[str, str] | None = None,
    ) -> list[dict[str, Any]]:
        refresh_targets = []
        results: list[dict[str, Any]] = []
        for provider, spec in PROVIDER_CATALOG_SPECS.items():
            base_url = base_urls.get(provider)
            if not base_url:
                continue
            if provider in LOCAL_INFERENCE_PROVIDERS:
                try:
                    base_url = normalize_local_base_url(base_url)
                except ValueError:
                    continue
            credentials = cls._credential_candidates(auth_service_cls, provider)
            if not credentials:
                results.append(
                    {
                        "provider": provider,
                        "status": "skipped",
                        "message": "Provider credential is not configured",
                    }
                )
                continue
            supplemental_base_url = (
                supplemental_base_urls.get(provider)
                if supplemental_base_urls
                else None
            )
            refresh_targets.append(
                (
                    provider,
                    spec,
                    str(base_url),
                    credentials,
                    str(supplemental_base_url) if supplemental_base_url else None,
                )
            )

        if refresh_targets:
            from services.provider_dispatch import capture_dispatch

            # Worker threads do not inherit the caller's dispatch principal, and
            # provider_http refuses a catalog request that has none.
            fetch = capture_dispatch(cls._fetch_configured_provider)
            max_workers = min(4, len(refresh_targets))
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                futures = {
                    executor.submit(
                        fetch,
                        provider,
                        spec,
                        base_url,
                        credentials,
                        proxy_service_cls,
                        supplemental_base_url,
                    ): provider
                    for (
                        provider,
                        spec,
                        base_url,
                        credentials,
                        supplemental_base_url,
                    ) in refresh_targets
                }
                for future in as_completed(futures):
                    provider = futures[future]
                    try:
                        result = future.result()
                    except Exception as error:  # noqa: BLE001 - isolate adapters.
                        logger.warning(
                            "Provider model catalog worker failed provider=%s error_type=%s",
                            provider,
                            type(error).__name__,
                        )
                        result = {
                            "provider": provider,
                            "status": "failed",
                            "message": "Catalog request failed",
                        }
                    if result["status"] == "updated":
                        models = tuple(result.pop("models"))
                        if not cls.replace_provider_models(result["provider"], models):
                            result["message"] = (
                                "Updated in this Container only; the durable copy "
                                "could not be saved"
                            )
                        result["model_count"] = len(models)
                    results.append(result)

        return sorted(results, key=lambda result: result["provider"])
