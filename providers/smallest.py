"""smallest.ai Waves text-to-speech behind the OpenAI speech endpoint, as provider `smallest`.

`/v1/audio/speech` with `smallest:lightning_v3.1_pro` posts to
https://api.smallest.ai/waves/v1/tts with SMALLEST_API_KEY as a bearer token. Waves takes the
text (up to 8,000 characters), a catalog `voice_id`, a speed from 0.5 to 2 and a sample
rate, and returns MP3, WAV or headerless 16-bit PCM; 24 kHz mono matches OpenAI's PCM.
OpenAI voice names, which Waves does not have, use the default voice; catalog voices
(`GET /waves/v1/lightning-v3.1-pro/get_voices`) and cloned `voice_…` IDs pass through.
`language: auto` lets Waves pick the language from the text, so one voice reads Hindi,
Japanese or English. Waves has no style prompt, so OpenAI's `instructions` are dropped.
"""

from __future__ import annotations

import re

SMALLEST_API_BASE_URL = "https://api.smallest.ai/waves/v1"
SPEECH_PATH = "tts"
SPEECH_MODELS = frozenset({"lightning_v3.1_pro"})
SPEECH_FORMATS = ("mp3", "wav", "pcm")
CONTENT_TYPES = {"mp3": "audio/mpeg", "wav": "audio/wav", "pcm": "audio/pcm"}
SAMPLE_RATE = 24000
DEFAULT_VOICE = "meher"
MIN_SPEED, MAX_SPEED = 0.5, 2.0
OPENAI_VOICES = frozenset({"alloy", "ash", "ballad", "coral", "echo", "fable", "nova", "onyx", "sage", "shimmer",
                           "verse", "marin", "cedar"})
_VOICE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


def voice_id(value: object) -> str:
    if isinstance(value, dict):
        value = value.get("id")
    if not isinstance(value, str) or not _VOICE_ID.fullmatch(value) or value.lower() in OPENAI_VOICES:
        return DEFAULT_VOICE
    return value


def speech_body(fields: dict, model: str) -> dict:
    """The Waves request for an OpenAI speech body that `validate_speech_fields` accepted."""
    body = {"text": fields["input"], "voice_id": voice_id(fields.get("voice")), "model": model,
            "sample_rate": SAMPLE_RATE, "output_format": fields["response_format"], "language": "auto"}
    speed = fields.get("speed")
    if isinstance(speed, (int, float)) and not isinstance(speed, bool):
        body["speed"] = min(MAX_SPEED, max(MIN_SPEED, float(speed)))
    return body
