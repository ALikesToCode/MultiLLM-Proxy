import io
import json
import os
import unittest
from unittest.mock import patch

import pytest
import requests

from config import Config
from providers.registry import get_adapter
from services.auth_primitives import provider_api_key_env_names
from services.auto_route_service import DEFAULT_AUTO_ROUTES
from services.key_data_guards import provider_data_class
from services.model_registry import ModelRegistry
from services.provider_catalog_service import PROVIDER_CATALOG_SPECS
from services.rate_limit_service import PROVIDER_LIMIT_DEFAULTS
from tests.dispatch_fixture import verified_transport_principal  # noqa: F401
from tests.unified_api_test_case import UnifiedApiTestCase

KEY = "coralbricks-subscription-key"
BASE = "https://inference.coralbricks.ai/v1"


@pytest.mark.usefixtures("verified_transport_principal")
class CoralBricksProviderTest(unittest.TestCase):
    def test_registration(self):
        adapter = get_adapter("coralbricks", Config.API_BASE_URLS)

        self.assertEqual(adapter.chat_completions_url(), f"{BASE}/chat/completions")
        self.assertEqual(provider_api_key_env_names("coralbricks"), ("CORALBRICKS_API_KEY",))
        self.assertEqual(PROVIDER_CATALOG_SPECS["coralbricks"].upstream_path, "models")
        self.assertEqual(provider_data_class("coralbricks"), "subscription")
        self.assertEqual(PROVIDER_LIMIT_DEFAULTS["coralbricks"]["MAX_OUTPUT_TOKENS"], 131_072)
        self.assertIsNotNone(
            ModelRegistry.get_model("coralbricks:amazon-ergo-1.0-value", Config.API_BASE_URLS))

    def test_only_the_roleplay_routes_use_the_single_slot(self):
        self.assertEqual(DEFAULT_AUTO_ROUTES["auto:ergo-1.0"],
                         ("coralbricks:amazon-ergo-1.0-value", "nanogpt:amazon/ergo-1.0"))
        self.assertEqual([route for route, models in DEFAULT_AUTO_ROUTES.items()
                          if any(model.startswith("coralbricks:") for model in models)],
                         ["auto:ergo-1.0", "auto:kimi-k3.1-pro-abliterated"])


class CoralBricksRouteTest(UnifiedApiTestCase):
    def setUp(self):
        super().setUp()
        os.environ["CORALBRICKS_API_KEY"] = KEY
        self.headers = {"Authorization": "Bearer admin-test-key"}

    @staticmethod
    def _url(call):
        return call.kwargs.get("url") or call.args[1]

    def _chat(self, model, responses, **fields):
        with patch("requests.sessions.Session.request", side_effect=responses) as send:
            response = self.client.post(
                "/v1/chat/completions", headers=self.headers,
                json={"model": model, "messages": [{"role": "user", "content": "Hello"}], **fields})
        return response, [call for call in send.call_args_list if self._url(call).endswith("/chat/completions")]

    @staticmethod
    def _busy():
        busy = requests.Response()
        busy.status_code = 429
        busy.headers.update({"Content-Type": "application/json", "Retry-After": "2"})
        busy._content = json.dumps({"error": {"message": "Your subscription allows 1 request at a time on this key",
                                              "type": "rate_limit_error", "code": "concurrency_limit"}}).encode()
        return busy

    def test_chat_sends_the_subscription_model_and_key(self):
        response, calls = self._chat("coralbricks:amazon-ergo-1.0-value", [self._chat_response("Hi")])

        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertEqual(self._url(calls[0]), f"{BASE}/chat/completions")
        self.assertEqual(calls[0].kwargs["headers"]["Authorization"], f"Bearer {KEY}")
        self.assertEqual(json.loads(calls[0].kwargs["data"])["model"], "amazon-ergo-1.0-value")

    def test_a_busy_slot_moves_the_ergo_route_to_nanogpt_every_time(self):
        os.environ["NANOGPT_API_KEY"] = "nanogpt-test-key"
        # The second round shows that the first 429 does not block the route.
        for _ in range(2):
            with patch("services.proxy_service.ProxyService.probe_nanogpt_key", return_value=200):
                response, calls = self._chat("auto:ergo-1.0", [self._busy(), self._chat_response("Hi")])
            self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
            self.assertEqual(response.headers["X-MultiLLM-Auto-Selected-Model"], "nanogpt:amazon/ergo-1.0")
            self.assertEqual(self._url(calls[0]), f"{BASE}/chat/completions")
            self.assertIn("nano-gpt", self._url(calls[1]))

    def test_the_ergo_route_accepts_long_answers(self):
        response, calls = self._chat("auto:ergo-1.0", [self._chat_response("Hi")], max_tokens=32_768)

        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertEqual(json.loads(calls[0].kwargs["data"])["max_tokens"], 32_768)

    def test_audio_paths_do_not_repeat_v1(self):
        audio = requests.Response()
        audio.status_code = 200
        audio.headers["Content-Type"] = "audio/mpeg"
        audio._content = b"ID3"
        audio.raw = io.BytesIO(b"ID3")
        with patch("requests.sessions.Session.request", return_value=audio) as send:
            response = self.client.post("/v1/audio/speech", headers=self.headers,
                                        json={"model": "coralbricks:qwen3-tts-value", "input": "Hi", "voice": "default"})
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertEqual(self._url(send.call_args), f"{BASE}/audio/speech")

        text = self._chat_response("Hi")
        text._content = b'{"text": "Hi"}'
        with patch("requests.sessions.Session.request", return_value=text) as send:
            response = self.client.post(
                "/v1/audio/transcriptions", headers=self.headers, content_type="multipart/form-data",
                data={"model": "coralbricks:whisper-large-v3-turbo-value", "file": (io.BytesIO(b"RIFF"), "a.wav")})
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertEqual(self._url(send.call_args), f"{BASE}/audio/transcriptions")


if __name__ == "__main__":
    unittest.main()
