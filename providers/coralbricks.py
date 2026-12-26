"""CoralBricks, an OpenAI-compatible inference API, on its flat-price subscription key.

Chat goes to https://inference.coralbricks.ai/v1/chat/completions with CORALBRICKS_API_KEY
as a bearer token. The subscription key serves only the models below. It takes one request
at a time: another waits up to 5 seconds for the slot, then gets a 429 `concurrency_limit`,
so auto routes that start here name a second provider. The key also reaches Clef 2, which
answers only on /v1/systemone and is not a chat model.
"""

from __future__ import annotations

CORALBRICKS_API_BASE_URL = "https://inference.coralbricks.ai/v1"
# Built-in until the first catalog refresh; the live list replaces it.
CORALBRICKS_MODEL_IDS = (
    "amazon-ergo-1.0-value",
    "deepseek-v4.1-flash-value",
    "deepseek-v4.1-flash-abliterated-value",
    "qwen4-35b-a3b-value",
    "qwen4-35b-a3b-abliterated-value",
    "qwen3-tts-value",
    "whisper-large-v3-turbo-value",
    "qwen3-asr-1.7b-value",
    "cohere-transcribe-2.0-value",
)
