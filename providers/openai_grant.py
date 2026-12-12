"""A second, model-limited OpenAI key (an AI Grants project key) as provider `openai-grant`.

The key reaches api.openai.com like `openai` but its project serves only `gpt-5-nano`,
`text-embedding-3-small` and `text-embedding-ada-002`, so it is its own provider: routes put
it ahead of the paid `openai` key, and a refusal (spent grant, revoked key) moves on to the
next candidate. `auto:embed` serves the same `text-embedding-3-small` vectors from either key.
"""

from __future__ import annotations

OPENAI_GRANT_API_BASE_URL = "https://api.openai.com"
OPENAI_GRANT_MODEL_IDS = ("gpt-5-nano", "text-embedding-3-small", "text-embedding-ada-002")
