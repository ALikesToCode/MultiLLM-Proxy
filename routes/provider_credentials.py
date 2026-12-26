"""Credential selection and conservative rotation for unified provider routes."""

import requests
from flask import Response, g

from error_handlers import APIError
from services import nanogpt_subscription
from services.credential_context import observation_context, selection_context
from services.credential_pool import is_key_rejection
from services.key_data_guards import has_data_controls
from services.model_cooldown import ModelCooldownCapacity, ModelCooldownExhausted
from providers.nanogpt import is_nanogpt_paygo_rejection, nanogpt_subscription_only
from routes.auto_routes import AutoRouteCandidateUnavailable
from services.nanogpt_key_pool import (
    NanoGPTKeyPoolExhausted,
    is_nanogpt_credential_rejection,
)
from services.nanogpt_key_pool import NanoGPTUnifiedKeyPool as NanoGPTKeyPool


def _provider_token(app, auth_service_cls, proxy_service_cls, provider: str, *, model=None, quota_bucket=None) -> str | None:
    context = selection_context(provider, model, config=app.config, quota_bucket=quota_bucket)
    if provider == "googleai":
        token = auth_service_cls.get_google_token()
    elif provider == "nanogpt":
        keys = auth_service_cls.get_api_keys("nanogpt")
        # Dispatch replaces the key of a caller with data controls, so its check would
        # describe another key.
        controlled = has_data_controls(getattr(g, "authenticated_user", None) or {})
        if keys and not controlled and nanogpt_subscription_only(app.config):
            keys = nanogpt_subscription.usable_keys(keys, lambda api_key: nanogpt_subscription.fetch_usage(
                app.config["NANOGPT_SUBSCRIPTION_BASE_URL"],
                api_key,
                app.config["NANOGPT_KEY_CHECK_TIMEOUT_SECONDS"],
            ))
            if not keys:
                raise AutoRouteCandidateUnavailable(
                    "NanoGPT reports that its subscription is not active",
                    {"error": "provider_subscription_inactive"},
                )
        try:
            token = NanoGPTKeyPool.select_key(
                keys,
                lambda api_key: proxy_service_cls.probe_nanogpt_key(
                    app.config["API_BASE_URLS"]["nanogpt"],
                    api_key,
                    app.config["NANOGPT_KEY_CHECK_TIMEOUT_SECONDS"],
                ),
                **context,
                check_ttl_seconds=app.config["NANOGPT_KEY_CHECK_TTL_SECONDS"],
                check_every_requests=app.config[
                    "NANOGPT_KEY_CHECK_EVERY_REQUESTS"
                ],
                rejected_cooldown_seconds=app.config[
                    "NANOGPT_KEY_REJECTED_COOLDOWN_SECONDS"
                ],
            )
        except NanoGPTKeyPoolExhausted as error:
            raise AutoRouteCandidateUnavailable(str(error)) from error
    else:
        token = auth_service_cls.get_api_key(provider, **context)
    if not token:
        # Only an explicitly configured local inference server may be called without a key.
        requires_key = getattr(auth_service_cls, "provider_requires_api_key", None)
        if requires_key is not None and not requires_key(provider, app.config.get("API_BASE_URLS", {})):
            return None
        raise AutoRouteCandidateUnavailable(
            f"API key not configured for {provider}",
        )
    return token


def _is_nanogpt_routing_refusal(response) -> bool:
    """True when NanoGPT refused this request over our own speed suffix."""
    return is_nanogpt_paygo_rejection(
        getattr(response, "status_code", None),
        getattr(response, "content", None),
    )


# Providers whose unified requests move to the next configured key after a key refusal.
ROTATING_PROVIDERS = frozenset({"nanogpt", "anthropic"})


def is_anthropic_key_refusal(response) -> bool:
    """The Claude API refused the key (auth, billing, credit, spend limit or rate limit),
    so the request generated nothing and may run on the next key. Dispatch already rested
    the refused key, and the next selection skips it."""
    return bool(getattr(response, "multillm_credential_refusal", None)) or is_key_rejection(
        getattr(response, "status_code", None)
    )


def _record_nanogpt_token_result(
    app,
    provider: str,
    token: str,
    status_code: int,
    routing_refusal: bool = False,
    *, model=None, quota_bucket=None, response=None,
) -> None:
    if provider != "nanogpt":
        return
    if routing_refusal:
        # The refusal came from our own provider-selection suffix, not from a
        # bad credential. Cooling the key down would strand subscription
        # traffic behind a pool with no usable keys.
        return
    NanoGPTKeyPool.record_result(
        token,
        status_code,
        **selection_context(provider, model, config=app.config, quota_bucket=quota_bucket),
        **(observation_context(response) if response is not None else {}),
        check_ttl_seconds=app.config["NANOGPT_KEY_CHECK_TTL_SECONDS"],
        rejected_cooldown_seconds=app.config[
            "NANOGPT_KEY_REJECTED_COOLDOWN_SECONDS"
        ],
    )


def _request_with_provider_token_rotation(
    app,
    auth_service_cls,
    proxy_service_cls,
    provider: str,
    send_request,
    billing_refusal_is_routing: bool = False,
    *, model=None, quota_bucket=None,
):
    """Send once per usable NanoGPT or Claude API key after definite pre-generation failures."""
    attempt_limit = 1
    if provider in ROTATING_PROVIDERS:
        attempt_limit = max(1, len(auth_service_cls.get_api_keys(provider)))

    attempted_tokens: set[str] = set()
    response = None
    attempts = 0
    for _ in range(attempt_limit):
        try:
            token = _provider_token(
                app,
                auth_service_cls,
                proxy_service_cls,
                provider,
                model=model, quota_bucket=quota_bucket,
            )
        except (ModelCooldownExhausted, ModelCooldownCapacity):
            if response is not None:
                response.close()
            raise
        except APIError:
            if response is not None:
                break
            raise

        if token in attempted_tokens:
            break
        attempted_tokens.add(token)
        if response is not None and (
            not isinstance(response, requests.Response) or response.raw is not None
        ):
            response.close()

        response = send_request(token)
        attempts += 1
        routing_refusal = billing_refusal_is_routing and _is_nanogpt_routing_refusal(
            response
        )
        _record_nanogpt_token_result(
            app,
            provider,
            token,
            response.status_code,
            routing_refusal,
            model=model, quota_bucket=quota_bucket, response=response,
        )
        if routing_refusal:
            # Every key would refuse this suffix identically, so rotating on
            # would only surface an unrelated key's error to the caller.
            break
        if provider == "anthropic":
            if not is_anthropic_key_refusal(response):
                break
        elif provider != "nanogpt" or not is_nanogpt_credential_rejection(
            response.status_code
        ):
            break

    if response is None:
        raise APIError(f"API key not configured for {provider}", status_code=503)
    return response, attempts


def _add_credential_attempt_headers(
    response: Response,
    provider: str,
    attempts: int,
) -> Response:
    if provider in ROTATING_PROVIDERS:
        response.headers["X-MultiLLM-Credential-Attempts"] = str(attempts)
    return response
