from __future__ import annotations

from collections.abc import Mapping
from functools import lru_cache

from providers.base import ProviderCapabilities
from providers.codex_everywhere import CODEX_EVERYWHERE_POOLS, OPENAI_PROTOCOL
from providers.image_relays import image_relay_specs
from providers.local_inference import local_inference_adapters
from providers.openai_compatible import OpenAICompatibleAdapter


PROVIDER_SPECS = (
    (
        "anthropic",
        "v1/messages",
        ProviderCapabilities(
            supports_tools=True,
            supports_vision=True,
            supports_json_schema=True,
            supports_token_count=True,
        ),
    ),
    (
        "openai",
        "v1/chat/completions",
        ProviderCapabilities(
            supports_tools=True,
            supports_vision=True,
            supports_embeddings=True,
            supports_audio=True,
            supports_images=True,
            supports_json_schema=True,
        ),
    ),
    (
        "openai-grant",
        "v1/chat/completions",
        ProviderCapabilities(
            supports_tools=True,
            supports_embeddings=True,
            supports_json_schema=True,
        ),
    ),
    (
        "openrouter",
        "chat/completions",
        ProviderCapabilities(
            supports_tools=True,
            supports_vision=True,
            supports_json_schema=True,
        ),
    ),
    (
        "linkapi",
        "v1/chat/completions",
        ProviderCapabilities(
            supports_vision=True,
            supports_images=True,
        ),
    ),
    (
        "aihubmix",
        "v1/chat/completions",
        ProviderCapabilities(
            supports_images=True,
        ),
    ),
    (
        "codex-easy",
        "v1/chat/completions",
        ProviderCapabilities(),
    ),
    (
        "kimi-code",
        "chat/completions",
        ProviderCapabilities(supports_tools=True),
    ),
    (
        "cline-pass",
        "chat/completions",
        ProviderCapabilities(
            supports_tools=True,
            supports_vision=True,
            supports_json_schema=True,
        ),
    ),
    (
        "spur",
        "chat/completions",
        ProviderCapabilities(supports_tools=True),
    ),
    (
        "coralbricks",
        "chat/completions",
        ProviderCapabilities(supports_tools=True, supports_vision=True, supports_audio=True),
    ),
    (
        "gemini",
        "chat/completions",
        ProviderCapabilities(
            supports_tools=True,
            supports_vision=True,
            supports_json_schema=True,
            supports_token_count=True,
        ),
    ),
    (
        "gemma",
        "chat/completions",
        ProviderCapabilities(supports_token_count=True),
    ),
    ("groq", "openai/v1/chat/completions", ProviderCapabilities()),
    (
        "opencode",
        "chat/completions",
        ProviderCapabilities(
            supports_tools=True,
            supports_json_schema=True,
        ),
    ),
    (
        "mimo",
        "chat/completions",
        ProviderCapabilities(
            supports_tools=True,
            supports_vision=True,
            supports_json_schema=True,
        ),
    ),
    (
        "nanogpt",
        "v1/chat/completions",
        ProviderCapabilities(
            supports_tools=True,
            supports_vision=True,
            supports_embeddings=True,
            supports_audio=True,
            supports_images=True,
            supports_json_schema=True,
        ),
    ),
    (
        "navyai",
        "v1/chat/completions",
        ProviderCapabilities(
            supports_tools=True,
            supports_vision=True,
            supports_embeddings=True,
            supports_audio=True,
            supports_images=True,
            supports_json_schema=True,
        ),
    ),
    (
        "together",
        "v1/chat/completions",
        ProviderCapabilities(supports_images=True),
    ),
    ("chutes", "v1/chat/completions", ProviderCapabilities()),
    ("xai", "v1/chat/completions", ProviderCapabilities(supports_images=True)),
    ("cerebras", "v1/chat/completions", ProviderCapabilities()),
    ("azure", "v1/chat/completions", ProviderCapabilities()),
    ("scaleway", "chat/completions", ProviderCapabilities()),
    ("hyperbolic", "chat/completions", ProviderCapabilities()),
    ("sambanova", "chat/completions", ProviderCapabilities()),
)


def build_default_registry(base_urls: Mapping[str, str]) -> dict[str, OpenAICompatibleAdapter]:
    registry: dict[str, OpenAICompatibleAdapter] = {}
    for provider, chat_path, capabilities in PROVIDER_SPECS:
        base_url = base_urls.get(provider)
        if not base_url:
            continue
        registry[provider] = OpenAICompatibleAdapter(
            name=provider,
            base_url=base_url,
            chat_path=chat_path,
            provider_capabilities=capabilities,
        )
    for pool in CODEX_EVERYWHERE_POOLS:
        base_url = base_urls.get(pool.provider)
        if not base_url:
            continue
        # Unified Chat reaches Claude pools through Messages (providers/protocols.py).
        registry[pool.provider] = OpenAICompatibleAdapter(
            name=pool.provider,
            base_url=base_url,
            chat_path="v1/chat/completions",
            provider_capabilities=ProviderCapabilities(
                supports_tools=True,
                supports_vision=True,
                supports_json_schema=pool.protocol == OPENAI_PROTOCOL,
            ),
        )
    for spec in image_relay_specs():
        base_url = base_urls.get(spec.provider)
        if not base_url:
            continue
        registry[spec.provider] = OpenAICompatibleAdapter(
            name=spec.provider,
            base_url=base_url,
            chat_path="v1/chat/completions",
            provider_capabilities=spec.capabilities(),
        )
    registry.update(local_inference_adapters(base_urls))
    return registry


def get_adapter(provider: str, base_urls: Mapping[str, str]) -> OpenAICompatibleAdapter | None:
    return get_registry(base_urls).get(provider)


def _registry_cache_key(base_urls: Mapping[str, str]) -> tuple[tuple[str, str], ...]:
    return tuple(sorted((provider, str(base_url)) for provider, base_url in base_urls.items()))


@lru_cache(maxsize=8)
def _cached_registry(base_url_items: tuple[tuple[str, str], ...]) -> dict[str, OpenAICompatibleAdapter]:
    return build_default_registry(dict(base_url_items))


def get_registry(base_urls: Mapping[str, str]) -> dict[str, OpenAICompatibleAdapter]:
    return _cached_registry(_registry_cache_key(base_urls))
