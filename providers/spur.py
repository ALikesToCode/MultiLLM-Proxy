"""SPUR Compute, an OpenAI-compatible inference API hosted in Canada.

Chat goes to https://ai.spuric.com/v1/chat/completions with SPUR_API_KEY as a bearer
token and SPUR's own model IDs, for example `spur-glm-5-3` (GLM-5.3, 1M-token context,
native tool calling). The catalog refresh reads the authenticated /v1/models list;
https://ai.spuric.com/api/catalog is the public lineup with prices and live state.
"""

from __future__ import annotations

SPUR_API_BASE_URL = "https://ai.spuric.com/v1"
# Built-in until the first catalog refresh; the live list replaces it.
SPUR_MODEL_IDS = ("spur-glm-5-3",)
