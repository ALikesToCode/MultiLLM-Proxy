import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pytest

from config import Config
from providers.registry import get_adapter
from services.auth_primitives import provider_api_key_env_names
from services.auth_service import AuthService
from services.key_data_guards import provider_data_class
from services.model_registry import ModelRegistry
from services.provider_catalog_service import (
    PROVIDER_CATALOG_SPECS,
    ProviderCatalogService,
)
from services.rate_limit_service import RateLimitService
from tests.dispatch_fixture import verified_transport_principal  # noqa: F401
from tests.unified_api_test_case import UnifiedApiTestCase

SPUR_KEY = "spur-provider-key"


@pytest.mark.usefixtures("verified_transport_principal")
class SpurProviderTest(unittest.TestCase):
    def test_chat_goes_to_the_spur_api_with_a_long_timeout(self):
        adapter = get_adapter("spur", Config.API_BASE_URLS)

        self.assertIsNotNone(adapter)
        self.assertEqual(adapter.chat_completions_url(), "https://ai.spuric.com/v1/chat/completions")
        self.assertTrue(adapter.capabilities().supports_tools)
        self.assertEqual(Config.API_TIMEOUTS["spur"], (5, 600))

    def test_spur_api_key_is_the_provider_credential(self):
        self.assertEqual(provider_api_key_env_names("spur"), ("SPUR_API_KEY",))
        with patch.object(AuthService, "_api_keys", {}):
            with patch.dict(os.environ, {"SPUR_API_KEY": SPUR_KEY}):
                AuthService._load_provider_api_keys()
                self.assertEqual(AuthService.get_api_key("spur"), SPUR_KEY)

    def test_glm_5_3_is_listed_before_the_first_refresh(self):
        model = ModelRegistry.get_model("spur:spur-glm-5-3", Config.API_BASE_URLS)

        self.assertIsNotNone(model)
        self.assertEqual(model.provider, "spur")

    def test_catalog_reads_the_openai_model_list(self):
        spec = PROVIDER_CATALOG_SPECS["spur"]
        payload = {"object": "list", "data": [{"id": "spur-glm-5-3", "object": "model"},
                                               {"id": "spur-deepseek-v4", "object": "model"}]}

        self.assertEqual((spec.upstream_path, spec.proxy_path), ("models", "/spur/models"))
        self.assertEqual(set(ProviderCatalogService.extract_model_ids("spur", payload)),
                         {"spur-deepseek-v4", "spur-glm-5-3"})

    def test_one_million_token_contexts_fit_the_default_limits(self):
        # A 250k-token prompt must be admitted under SPUR's default TPM limit with no env override.
        stripped = {
            k: v
            for k, v in os.environ.items()
            if k != "RATE_LIMIT_TPM"
            and not k.startswith("SPUR_")
            and not k.startswith("MAX_")
        }
        payload = {"messages": [{"role": "user", "content": "a" * (250_000 * 4)}]}
        with tempfile.TemporaryDirectory() as tmpdir:
            env = {
                **stripped,
                "RATE_LIMIT_ENABLED": "true",
                "RATE_LIMIT_DB_PATH": str(Path(tmpdir) / "rate_limits.sqlite3"),
            }
            with patch.dict(os.environ, env, clear=True):
                self.assertEqual(RateLimitService._provider_limit("spur", "MAX_PROMPT_TOKENS", 1), 1_048_576)
                self.assertEqual(RateLimitService._provider_limit("spur", "MAX_OUTPUT_TOKENS", 1), 131_072)
                self.assertEqual(RateLimitService._provider_limit("spur", "MAX_REQUEST_BYTES", 1), 16 * 1024 * 1024)
                self.assertEqual(RateLimitService._provider_limit("spur", "RATE_LIMIT_TPM", 200_000), 1_200_000)

                decision = RateLimitService.enforce_request(
                    provider="spur",
                    user={"username": "alice", "api_key_prefix": "mllm_live_spur"},
                    payload_bytes=json.dumps(payload).encode("utf-8"),
                    payload_json=payload,
                    remote_addr="127.0.0.1",
                )
                self.assertTrue(decision.allowed, decision)
                self.assertEqual(decision.metadata["tpm_limit"], 1_200_000)

    def test_restricted_keys_treat_spur_as_a_reseller(self):
        self.assertEqual(provider_data_class("spur"), "reseller")


class SpurRouteTest(UnifiedApiTestCase):
    def setUp(self):
        super().setUp()
        os.environ["SPUR_API_KEY"] = SPUR_KEY
        self.headers = {"Authorization": "Bearer admin-test-key"}

    def _sent(self, path, model):
        with patch("requests.sessions.Session.request", return_value=self._chat_response("Hi")) as send:
            response = self.client.post(path, headers=self.headers,
                                        json={"model": model, "messages": [{"role": "user", "content": "Hello"}]})
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        send.assert_called_once()
        call = send.call_args
        url = call.kwargs.get("url") or call.args[1]
        body = call.kwargs.get("data") or call.kwargs.get("json")
        if isinstance(body, (bytes, str)):
            body = json.loads(body)
        return response, url, call.kwargs["headers"], body

    def test_unified_chat_sends_the_spur_model_with_the_spur_key(self):
        response, url, headers, body = self._sent("/v1/chat/completions", "spur:spur-glm-5-3")

        self.assertEqual(url, "https://ai.spuric.com/v1/chat/completions")
        self.assertEqual(headers["Authorization"], f"Bearer {SPUR_KEY}")
        self.assertEqual(body["model"], "spur-glm-5-3")
        self.assertEqual(response.json["choices"][0]["message"]["content"], "Hi")

    def test_raw_route_replaces_the_caller_key_with_the_spur_key(self):
        _, url, headers, body = self._sent("/spur/chat/completions", "spur-glm-5-3")

        self.assertEqual(url, "https://ai.spuric.com/v1/chat/completions")
        self.assertEqual(headers["Authorization"], f"Bearer {SPUR_KEY}")
        self.assertEqual(body["model"], "spur-glm-5-3")


if __name__ == "__main__":
    unittest.main()
