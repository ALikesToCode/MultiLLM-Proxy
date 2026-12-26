import os
from unittest.mock import patch

import requests

from services import nanogpt_subscription
from services.auto_route_service import DEFAULT_AUTO_ROUTES
from services.model_cooldown import model_cooldown
from services.nanogpt_key_pool import NanoGPTUnifiedKeyPool
from services.nanogpt_subscription import subscription_serves, usable_keys
from tests.unified_api_test_case import UnifiedApiTestCase

# conftest.py replaces the function on the module for each test.
REAL_FETCH = nanogpt_subscription.fetch_usage
ROUTE = "auto:kimi-k3.1-pro-abliterated"
KIMI, DEEPSEEK = DEFAULT_AUTO_ROUTES[ROUTE]
# NanoGPT's answer for an unpaid subscription on 2026-12-26, shortened.
UNPAID = {"active": False, "providerStatus": "unpaid", "state": "inactive", "routing": {
    "recommendedMode": "unavailable", "subscriptionQuotaAvailable": False, "paidSpendPolicyAllowsBalance": False}}


def test_only_a_definite_answer_marks_a_key_unusable():
    assert not subscription_serves(200, UNPAID)
    assert not subscription_serves(401, None)
    assert subscription_serves(200, {"active": True})
    assert subscription_serves(200, {**UNPAID, "routing": {"paidSpendPolicyAllowsBalance": True}})
    assert subscription_serves(500, None)
    assert subscription_serves(200, ["unexpected"])


def test_the_answer_is_kept_for_a_minute_and_recovery_is_noticed():
    answers = [(200, UNPAID), (200, {"active": True})]
    calls = []

    def fetch(key):
        calls.append(key)
        return answers[len(calls) - 1]

    assert usable_keys(["k"], fetch, now=1000) == []
    assert usable_keys(["k"], fetch, now=1059) == []
    assert calls == ["k"]
    assert usable_keys(["k"], fetch, now=1061) == ["k"]


def test_a_failed_check_keeps_the_key():
    def fetch(key):
        raise requests.ConnectionError("down")

    assert usable_keys(["k"], fetch, now=1000) == ["k"]


def test_requests_during_a_check_use_the_last_answer():
    calls = []

    def fetch(key):
        calls.append(key)
        # A second request arrives while this check is waiting for NanoGPT.
        assert usable_keys(["k"], fetch, now=1000) == ["k"]
        return 200, UNPAID

    assert usable_keys(["k"], fetch, now=1000) == []
    assert calls == ["k"]


def test_the_check_keeps_to_the_request_deadline(monkeypatch):
    seen = {}

    def send(*args, **options):
        seen.update(options)
        response = requests.Response()
        response.status_code = 500
        response._content, response._content_consumed = b"", True
        return response

    monkeypatch.setattr(nanogpt_subscription, "provider_http", send)
    monkeypatch.setattr(nanogpt_subscription, "bounded_timeout", lambda timeout: (0.1, 0.1))
    assert REAL_FETCH("https://nano-gpt.com/api/subscription", "k", 5) == (500, None)
    assert seen["timeout"] == (0.1, 0.1)


class KimiRouteTest(UnifiedApiTestCase):
    def setUp(self):
        super().setUp()
        self.env = patch.dict(os.environ, {
            "CORALBRICKS_API_KEY": "coralbricks-subscription-key", "NANOGPT_API_KEY": "nanogpt-test-key",
            "NANO_GPT_KEY": "", "MODEL_COOLDOWN_ENABLED": "true"})
        self.env.start()
        self.addCleanup(self.env.stop)
        for reset in (model_cooldown.reset, NanoGPTUnifiedKeyPool.reset, nanogpt_subscription.reset):
            reset()
            self.addCleanup(reset)

    def _chat(self, model, responses):
        with patch("requests.sessions.Session.request", side_effect=responses) as send:
            response = self.client.post(
                "/v1/chat/completions", headers={"Authorization": "Bearer admin-test-key"},
                json={"model": model, "messages": [{"role": "user", "content": "Hello"}]})
        return response, send.call_count

    def _usage(self, payload):
        return patch.object(nanogpt_subscription, "fetch_usage", return_value=(200, payload))

    def test_kimi_writes_while_the_subscription_is_active(self):
        response, _ = self._chat(ROUTE, [self._chat_response("Hi")])
        self.assertEqual(response.headers["X-MultiLLM-Auto-Selected-Model"], KIMI)

    def test_an_unpaid_subscription_goes_straight_to_the_next_provider(self):
        with self._usage(UNPAID):
            response, sent = self._chat(ROUTE, [self._chat_response("Hi")])
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertEqual(response.headers["X-MultiLLM-Auto-Selected-Model"], DEEPSEEK)
        self.assertEqual(sent, 1)

    def test_a_direct_request_names_the_subscription(self):
        with self._usage(UNPAID):
            response, sent = self._chat(KIMI, [])
        self.assertEqual((response.status_code, sent), (503, 0))
        self.assertEqual(response.get_json()["error"], "provider_subscription_inactive")

    def test_a_caller_with_data_controls_skips_the_check(self):
        with patch("routes.provider_credentials.has_data_controls", return_value=True), \
             patch.object(nanogpt_subscription, "fetch_usage") as fetch:
            self._chat(ROUTE, [self._chat_response("Hi")])
        fetch.assert_not_called()

    def _assert_a_resting_key_is_skipped(self, status):
        refused = self._chat_response()
        refused.status_code = status
        first, _ = self._chat(ROUTE, [refused, self._chat_response("Hi")])
        # Now the key rests, and only the second provider is asked.
        second, sent = self._chat(ROUTE, [self._chat_response("Hi")])
        for response in (first, second):
            self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
            self.assertEqual(response.headers["X-MultiLLM-Auto-Selected-Model"], DEEPSEEK)
        self.assertEqual(sent, 1)

    def test_a_rejected_key_that_is_resting_does_not_block_the_route(self):
        self._assert_a_resting_key_is_skipped(401)

    def test_a_used_up_key_that_is_resting_does_not_block_the_route(self):
        self._assert_a_resting_key_is_skipped(429)

    def test_a_route_whose_providers_all_rest_keeps_the_retry_advice(self):
        os.environ["CORALBRICKS_API_KEY"] = ""
        refused = self._chat_response()
        refused.status_code = 429
        self._chat(ROUTE, [refused])
        response, sent = self._chat(ROUTE, [])
        self.assertEqual((response.status_code, sent), (429, 0))
        self.assertIn("Retry-After", response.headers)
