import os
import sqlite3
import threading
from contextlib import closing
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, Iterable, Optional

from config import Config
from providers.aihubmix import AIHUBMIX_BUILTIN_MODEL_IDS
from providers.anthropic import ANTHROPIC_MODEL_IDS
from providers.base import ModelInfo
from providers.cline_pass import CLINE_PASS_MODEL_IDS
from providers.openai_grant import OPENAI_GRANT_MODEL_IDS
from providers.spur import SPUR_MODEL_IDS
from providers.coralbricks import CORALBRICKS_MODEL_IDS
from providers.codex_everywhere import CODEX_EVERYWHERE_PROVIDERS
from providers.image_relays import image_relay_model_ids
from providers.local_inference import LOCAL_INFERENCE_PROVIDERS
from providers.opencode_go import (
    OPENCODE_GO_LEGACY_MODEL_IDS,
    OPENCODE_GO_MODEL_IDS,
    OPENCODE_ZEN_FREE_MODEL_IDS,
)
from providers.registry import get_registry
from services import model_override_d1
from services.provider_catalog_service import ProviderCatalogService
from services.sqlite_store import connect, storage_path

STATIC_PROVIDER_MODELS = {
    "groq": "GROQ_MODELS",
    "together": "TOGETHER_MODELS",
    "chutes": "CHUTES_MODELS",
    "gemini": "GEMINI_MODELS",
    "gemma": "GEMMA_MODELS",
}

DYNAMIC_PROVIDER_MODELS = {
    *LOCAL_INFERENCE_PROVIDERS,
    "codex-easy",
    *CODEX_EVERYWHERE_PROVIDERS,
    "linkapi",
    "nanogpt",
    "navyai",
}

DEFAULT_MODEL_IDS = {
    "anthropic": list(ANTHROPIC_MODEL_IDS),
    "aihubmix": list(AIHUBMIX_BUILTIN_MODEL_IDS),
    "openai": ["gpt-4.1", "gpt-4.1-mini"],
    "openai-grant": list(OPENAI_GRANT_MODEL_IDS),
    "openrouter": ["openai/gpt-4.1", "anthropic/claude-sonnet-4.5"],
    "opencode": [
        *OPENCODE_GO_MODEL_IDS,
        *OPENCODE_ZEN_FREE_MODEL_IDS,
        *OPENCODE_GO_LEGACY_MODEL_IDS,
    ],
    "nanogpt": [
        "z-ai/glm-5.3-flash",
        "z-ai/glm-5.3-flash-uncensored",
        "zai-org/glm-5.3",
        "zai-org/glm-5.3:thinking",
        "zai-org/glm-5.2",
        "zai-org/glm-5.2:thinking",
    ],
    "mimo": ["mimo-v2.5-pro"],
    "together": ["openai/gpt-image-2"],
    "kimi-code": ["k3"],
    "cline-pass": list(CLINE_PASS_MODEL_IDS),
    "spur": list(SPUR_MODEL_IDS),
    "coralbricks": list(CORALBRICKS_MODEL_IDS),
    "xai": ["grok-4"],
    "cerebras": ["llama3.1-8b"],
    "azure": ["gpt-4o-mini"],
    "scaleway": ["llama-3.1-8b-instruct"],
    "hyperbolic": ["meta-llama/Meta-Llama-3.1-8B-Instruct"],
    "sambanova": ["Meta-Llama-3.1-8B-Instruct"],
}


class ModelRegistry:
    _storage_path: Optional[Path] = None
    _status_cache: Dict[tuple[str, str], str] = {}
    _status_cache_lock = threading.RLock()

    @classmethod
    def _default_storage_path(cls) -> Path:
        return storage_path("MODEL_REGISTRY_DB_PATH", "model_registry.sqlite3")

    @classmethod
    def _get_storage_path(cls) -> Path:
        configured_path = os.environ.get("MODEL_REGISTRY_DB_PATH")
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
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS model_overrides (
                model_id TEXT PRIMARY KEY,
                status TEXT NOT NULL
            )
            """
        )

    @staticmethod
    def parse_model_id(model_id: Optional[str]) -> tuple[str, str]:
        if not model_id or ":" not in model_id:
            raise ValueError("Model must use provider:model format")
        provider, model = model_id.split(":", 1)
        provider = provider.strip().lower()
        model = model.strip()
        if not provider or not model:
            raise ValueError("Model must use provider:model format")
        return provider, model

    @classmethod
    def _provider_models(cls, provider: str) -> Iterable[str]:
        config_attr = STATIC_PROVIDER_MODELS.get(provider)
        if config_attr:
            yield from getattr(Config, config_attr, [])
        yield from DEFAULT_MODEL_IDS.get(provider, [])
        yield from image_relay_model_ids(provider)

    @classmethod
    def _status_overrides(cls) -> Dict[str, str]:
        if model_override_d1.using_d1():
            return dict(model_override_d1.overrides())
        with closing(cls._connect()) as connection:
            cls._ensure_storage(connection)
            rows = connection.execute("SELECT model_id, status FROM model_overrides").fetchall()
            return {row["model_id"]: row["status"] for row in rows}

    @classmethod
    def list_models(cls, base_urls: Dict[str, str]) -> list[ModelInfo]:
        overrides = cls._status_overrides()
        adapters = get_registry(base_urls)
        models: list[ModelInfo] = []

        for provider, adapter in adapters.items():
            capabilities = adapter.capabilities()
            seen: set[str] = set()
            for provider_model_id in cls._provider_models(provider):
                if provider_model_id in seen:
                    continue
                seen.add(provider_model_id)
                model_id = f"{provider}:{provider_model_id}"
                models.append(
                    ModelInfo(
                        id=model_id,
                        provider=provider,
                        display_name=provider_model_id,
                        supports_streaming=capabilities.supports_streaming,
                        supports_tools=capabilities.supports_tools,
                        supports_vision=capabilities.supports_vision,
                        supports_audio=capabilities.supports_audio,
                        supports_json_schema=capabilities.supports_json_schema,
                        status=overrides.get(model_id, "available"),
                    )
                )

        return sorted(models, key=lambda model: model.id)

    @classmethod
    def get_model(cls, model_id: str, base_urls: Dict[str, str]) -> Optional[ModelInfo]:
        try:
            provider, provider_model_id = cls.parse_model_id(model_id)
        except ValueError:
            return None

        adapter = get_registry(base_urls).get(provider)
        if not adapter:
            return None

        is_known_model = (
            provider in DYNAMIC_PROVIDER_MODELS
            or provider_model_id in set(cls._provider_models(provider))
            or ProviderCatalogService.has_model(provider, provider_model_id)
        )
        if not is_known_model:
            return None

        capabilities = adapter.capabilities()
        return ModelInfo(
            id=model_id,
            provider=provider,
            display_name=provider_model_id,
            supports_streaming=capabilities.supports_streaming,
            supports_tools=capabilities.supports_tools,
            supports_vision=capabilities.supports_vision,
            supports_audio=capabilities.supports_audio,
            supports_json_schema=capabilities.supports_json_schema,
            status=cls.get_model_status(model_id),
        )

    @classmethod
    def get_model_status(cls, model_id: str) -> str:
        if model_override_d1.using_d1():
            # D1 overrides are shared by every instance; the module caches them for 30 seconds.
            return model_override_d1.overrides().get(model_id, "available")
        cache_key = (str(cls._get_storage_path().absolute()), model_id)
        shared = bool(os.environ.get("CONTROL_PLANE_DATABASE_URL", "").strip())
        with cls._status_cache_lock:
            cached = cls._status_cache.get(cache_key)
            if cached is not None and not shared:
                return cached

        with closing(cls._connect()) as connection:
            cls._ensure_storage(connection)
            row = connection.execute(
                "SELECT status FROM model_overrides WHERE model_id = ?",
                (model_id,),
            ).fetchone()
        status = row["status"] if row else "available"
        if not shared:
            with cls._status_cache_lock:
                cls._status_cache[cache_key] = status
        return status

    @classmethod
    def get_model_statuses(cls, model_ids: Iterable[str]) -> Dict[str, str]:
        """Resolve a model collection without opening one database connection per ID."""
        overrides = cls._status_overrides()
        return {
            model_id: overrides.get(model_id, "available") for model_id in model_ids
        }

    @classmethod
    def disable_model(cls, model_id: str) -> None:
        if model_override_d1.using_d1():
            model_override_d1.save(model_id, "disabled")
            return
        with closing(cls._connect()) as connection:
            cls._ensure_storage(connection)
            connection.execute(
                """
                INSERT INTO model_overrides (model_id, status)
                VALUES (?, 'disabled')
                ON CONFLICT(model_id) DO UPDATE SET status = excluded.status
                """,
                (model_id,),
            )
            connection.commit()
        cache_key = (str(cls._get_storage_path().absolute()), model_id)
        with cls._status_cache_lock:
            cls._status_cache[cache_key] = "disabled"

    @staticmethod
    def to_admin_dict(model: ModelInfo) -> Dict[str, Any]:
        payload = asdict(model)
        for key in ("input_cost_per_million", "output_cost_per_million"):
            if payload[key] is not None:
                payload[key] = str(payload[key])
        return payload

    @staticmethod
    def to_openai_model_dict(model: ModelInfo) -> Dict[str, Any]:
        return {
            "id": model.id,
            "object": "model",
            "created": 0,
            "owned_by": model.provider,
            "status": model.status,
        }
