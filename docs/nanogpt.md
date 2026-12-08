# NanoGPT gateway

MultiLLM Proxy exposes NanoGPT as a raw, protocol-preserving provider under
`/nanogpt/*`. Request bodies, multipart boundaries, binary responses, JSON
bytes, SSE event types, query parameters, status codes, and safe upstream
response headers are not translated.

The implementation follows NanoGPT's live
[full documentation](https://docs.nano-gpt.com/llms-full.txt) and
[OpenAPI document](https://docs.nano-gpt.com/api-reference/openapi.json).
Model and feature availability changes over time, so applications should use
the catalog endpoints instead of hard-coding model IDs.

## Configuration

```env
NANOGPT_API_KEY=your-nanogpt-api-key
NANOGPT_API_KEY_1=your-second-nanogpt-api-key
# Continue with NANOGPT_API_KEY_2, NANOGPT_API_KEY_3, ...
NANOGPT_PREFERRED_KEY_INDEX=1

# Compatibility aliases are also accepted:
# NANO_GPT_KEY=your-nanogpt-api-key
# NANO_GPT_KEY_1=your-second-nanogpt-api-key

# Optional overrides
NANOGPT_BILLING_MODE=subscription
# Empty (default) stays on subscription; fast|throughput|latency is PAYG.
NANOGPT_SPEED_ROUTING=
NANOGPT_SUBSCRIPTION_BASE_URL=https://nano-gpt.com/api/subscription
NANOGPT_BASE_URL=https://nano-gpt.com/api
NANOGPT_BATCH_BASE_URL=https://api.nano-gpt.com/api/v1
NANOGPT_ORIGIN_URL=https://nano-gpt.com
NANOGPT_MAX_REQUEST_BYTES=16777216
NANOGPT_KEY_CHECK_TIMEOUT_SECONDS=5
NANOGPT_KEY_CHECK_TTL_SECONDS=300
NANOGPT_KEY_CHECK_EVERY_REQUESTS=50
NANOGPT_KEY_REJECTED_COOLDOWN_SECONDS=60
```

The default request limit is 16 MiB. Increase it only when a documented media
endpoint requires a larger body and the deployment can safely accept it.

With multiple keys, the Container checks the read-only model catalog for the
selected traffic class before the first authenticated request and remembers the
first 2xx key. Raw traffic and unified/subscription traffic keep independent
working-key health so a standard-catalog result cannot override a subscription
selection. A single configured key is used immediately. Both cases revalidate after 50 completed upstream
requests or five minutes by default. A transient catalog error retains the last
working key; a definite
`401`, `402`, `403`, or `429` invalidates it. Direct `/nanogpt/*` calls return
that rejection unchanged and use another key on a later request, preserving
the raw gateway's single-attempt boundary. Unified Chat, Responses, and image
calls may immediately try another configured key after only those definite
pre-generation rejections; their response includes
`X-MultiLLM-Credential-Attempts`. Ambiguous transport and `5xx` outcomes are
never replayed. Cloudflare roleplay sessions follow the same safe-retry policy
while persisting only the successful key identifier, never the secret.
`NANOGPT_PREFERRED_KEY_INDEX` promotes one numbered credential before the
normal key order without removing any fallback. Index `0` covers the
unnumbered `NANOGPT_API_KEY` and `NANO_GPT_KEY` aliases.

## Replace a NanoGPT key

1. Issue a new key in NanoGPT for the same account and billing mode. Check the
   new key against the authenticated model catalog for that mode before rollout.
2. Update the secret in the slot being replaced. The primary slot is
   `NANOGPT_API_KEY`; numbered keys use `NANOGPT_API_KEY_N`. If the retired
   credential is also configured under a compatibility alias, update that
   reference too. On Cloudflare, use the
   [Worker secret setup](deployment-cloudflare.md#required-secrets). For local
   deployments, update the runtime secret and restart the proxy.
3. Confirm the replacement is in use before revoking the old key in NanoGPT.
   A successful pooled request may have used a fallback key. Record only the
   affected slot and verification result in the rotation handoff.

## Subscription-only text mode

`NANOGPT_BILLING_MODE=subscription` is the default for unified Chat, the
Responses compatibility bridge, roleplay, model discovery, and key checks.
Those requests use `https://nano-gpt.com/api/subscription`. The deployed
default does not add `X-Billing-Mode: paygo`, provider-selection headers, or a
body `provider` field. It also removes `caching: true`: live validation showed
that flag opts the request into NanoGPT's PAYG provider path, while the same
GLM request succeeds on the subscription endpoint without it.

Use the unified endpoint for a subscription model:

```bash
curl "$PROXY_BASE_URL/v1/chat/completions" \
  -H "Authorization: Bearer $ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "model":"nanogpt:z-ai/glm-5.3-flash",
    "messages":[{"role":"user","content":"Continue."}]
  }'
```

NanoGPT's subscription `/v1/responses` path currently returns `404`, so
MultiLLM translates unified Responses input to subscription Chat Completions
and converts the successful result back to the Responses shape. Raw
`/nanogpt/*` and NanoGPT media paths retain the standard provider contract;
the NanoGPT account's disabled-PAYG setting remains the final billing guard.
Set `NANOGPT_BILLING_MODE=standard` only when PAYG is intentional.

## Speed routing

`NANOGPT_SPEED_ROUTING` appends NanoGPT's provider-selection suffix to the
upstream model id:

| Value | NanoGPT selects |
| --- | --- |
| `fast` | Best estimated completion time, weighing first-token delay and generation speed |
| `throughput` | Highest tokens per second |
| `latency` | Lowest time to first token |

Any other value, including the empty default, leaves the model id untouched.

It covers unified `/v1/chat/completions`, the unified Responses bridge, raw
`/nanogpt/*` chat and responses calls, and the Worker roleplay endpoint. Image,
audio, video and batch routes are untouched, and the suffix is added once — a
model id that already ends in `:fast`, `:throughput` or `:latency` is kept as
sent. Only the upstream request body carries the suffix, so model ids, routing
stats and telemetry stay keyed on the plain id. A request that already pins a
provider through a body `provider` field or the `X-Provider`, `X-Billing-Mode`,
`X-BYOK-Provider` or `x-use-byok` headers is left alone, because NanoGPT rejects
a routing suffix combined with another provider selection.

Speed routing takes priority over cache-provider selection. When the upstream
model ends in `:fast`, `:throughput` or `:latency`, the proxy removes
`caching: true` and skips automatic cache routing, including when the caller
supplies the suffix. This prevents NanoGPT's `Invalid provider selection`
error. Thinking model suffixes, explicit thinking and reasoning settings, and
cache annotations remain intact; `caching: false` is preserved. Unified and
roleplay responses report `X-MultiLLM-Prompt-Cache-Mode: nanogpt-speed-routing`.

Provider selection bills pay-as-you-go at the selected provider's rate plus a 5%
provider-selection markup and does not draw on subscription coverage. Setting
the variable therefore also switches the text endpoint to
`https://nano-gpt.com/api` and turns off the subscription-only payload and
header sanitizers, since those guards exist to protect subscription billing.

```bash
NANOGPT_SPEED_ROUTING=fast
# moonshotai/kimi-k2.6 -> moonshotai/kimi-k2.6:fast
```

The empty setting retains subscription routing. NanoGPT refuses a suffixed request
it cannot bill: `402 Insufficient balance` when no pay-as-you-go balance covers it,
`403 provider_selected` when the key has paid usage turned off. On either refusal
the same model is retried once without the suffix, and the suffix is paused for
`NANOGPT_SPEED_ROUTING_COOLDOWN_SECONDS` (900 s by default) in that process. The
gateway retries on the same endpoint; roleplay retries on the subscription
endpoint with the subscription-only guards back on, so the turn stays on the
same provider instead of falling back. Roleplay retries on any `403` from a
suffixed request, since a genuine key fault fails the plain retry the same way.

Production sets the variable to `""` (since 2026-10-05): its subscription-only key
cannot pay for provider selection, so `:fast` would only add a refused round trip
before each process's first turn after every cooldown. It has to be set empty rather
than removed, because `keep_vars` keeps a deployed value that `wrangler.jsonc` omits.

Provider selection also accepts `quantizations` and `min_quantization`
(`int4`, `fp4`, `fp6`, `int8`, `fp8`, `fp16`, `bf16`, `fp32`, `unknown`), and
`GET /api/models/<url-encoded canonical id>/providers` lists each provider with
its `quantization`, price and availability. Both are pay-as-you-go features. A
completed response does not name the provider that served it: the only
identifying headers are `x-requested-model` and `x-request-id`.

The built-in catalog seeds the current roleplay GLM choices even before a live
catalog refresh:

- `z-ai/glm-5.3-flash`
- `z-ai/glm-5.3-flash-uncensored`
- `z-ai/glm-5.3` plus the legacy `zai-org/glm-5.3` identifiers
- `zai-org/glm-5.2` and `zai-org/glm-5.2:thinking`

In subscription roleplay routing, the automatic order is
`z-ai/glm-5.3-flash`, `z-ai/glm-5.3-flash-uncensored`, then
`zai-org/glm-5.2:thinking`. Full `z-ai/glm-5.3` remains selectable with
`roleplay:5.3` but is excluded from automatic subscription routing because it
uses the plan's 2x request multiplier. `roleplay:glm-speed` measures delivered
streaming tokens per second for the three 1x choices instead of trusting a
catalog snapshot.

NanoGPT uses its native thinking defaults. Unified Chat, the Responses bridge,
and roleplay omit `reasoning_effort` unless the caller explicitly supplies an
effort. The general `ROLEPLAY_DEFAULT_REASONING_EFFORT` setting does not apply
to NanoGPT, and its memory-compaction requests also leave effort unset.
Omitting effort does not send `none` or otherwise disable thinking.

Explicit client overrides remain supported. On unified and roleplay routes,
GLM-5.2, GLM-5.3, and GLM-5.3 Flash receive literal `max`; `xhigh` is accepted
as an alias for that tier. GLM-5.1 and the uncensored Flash variant have a
`high` ceiling. These model-specific tiers follow the
[detailed model catalog](https://nano-gpt.com/api/v1/models?detailed=true),
which is more specific than the generic Chat Completions effort enum.
Raw `/nanogpt/*` routes preserve the caller's
native fields. NanoGPT's [reasoning documentation](https://docs.nano-gpt.com/api-reference/miscellaneous/extended-thinking)
describes the effort controls and separate reasoning output fields; those
fields need client support to be displayed.

Effort selects a reasoning level; it does not require a fixed token count.
`max_tokens` is an output ceiling, and a model can finish below it. Reasoning
token counts can vary between runs, so a single longer response does not prove
that one effort setting provides better reasoning.

NanoGPT's full GLM-5.3 preview
may have different logging or training terms from Flash; verify the live model
record before sending sensitive roleplay data.

## URL mapping

Use the proxy origin in place of NanoGPT's origin:

| NanoGPT URL family | Proxy URL family |
| --- | --- |
| `https://nano-gpt.com/api/<path>` | `$PROXY_BASE_URL/nanogpt/<path>` |
| `https://api.nano-gpt.com/api/v1/files*` | `$PROXY_BASE_URL/nanogpt/v1/files*` |
| `https://api.nano-gpt.com/api/v1/batches*` | `$PROXY_BASE_URL/nanogpt/v1/batches*` |
| `https://nano-gpt.com/oauth/register` | `$PROXY_BASE_URL/nanogpt/oauth/register` |
| `https://nano-gpt.com/oauth/token` | `$PROXY_BASE_URL/nanogpt/oauth/token` |
| `https://nano-gpt.com/.well-known/*` | `$PROXY_BASE_URL/nanogpt/.well-known/*` |

The proxy automatically sends `/v1/files*` and `/v1/batches*` to NanoGPT's
dedicated batch host. Callers do not need a second proxy base URL.

Browser authentication remains direct:

- `https://nano-gpt.com/auth`
- `https://nano-gpt.com/oauth/authorize`
- `https://nano-gpt.com/cli-login/verify`

Those pages depend on browser redirects or session cookies, which the raw
credential-isolated transport deliberately does not proxy.

## Authentication

For the common server-key flow, authenticate to MultiLLM Proxy with either an
OpenAI-style bearer header or an Anthropic-style API-key header. The proxy
replaces it with the selected configured NanoGPT key upstream.

```bash
# OpenAI-style client
curl "$PROXY_BASE_URL/nanogpt/v1/chat/completions" \
  -H "Authorization: Bearer $ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model":"MODEL_FROM_CATALOG","messages":[{"role":"user","content":"Hello"}]}'

# Anthropic-style client
curl "$PROXY_BASE_URL/nanogpt/v1/messages" \
  -H "X-Api-Key: $ADMIN_API_KEY" \
  -H "Anthropic-Version: 2023-06-01" \
  -H "Content-Type: application/json" \
  -d '{"model":"MODEL_FROM_CATALOG","max_tokens":1024,"messages":[{"role":"user","content":"Hello"}]}'
```

When the upstream credential must come from the caller, put the proxy
credential in `X-MultiLLM-Api-Key`. This leaves the native authentication
header available for a NanoGPT OAuth key, partner JWT, downstream user key, or
other caller-scoped credential:

```bash
curl "$PROXY_BASE_URL/nanogpt/v1/chat/completions" \
  -H "X-MultiLLM-Api-Key: $ADMIN_API_KEY" \
  -H "Authorization: Bearer $USER_NANOGPT_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model":"MODEL_FROM_CATALOG","messages":[{"role":"user","content":"Hello"}]}'
```

`X-MultiLLM-Api-Key` can also be combined with `X-Api-Key` when the caller
wants to supply NanoGPT's native API-key header. Caller-supplied authentication
works even when `NANOGPT_API_KEY` is not configured.

Public or optional-auth NanoGPT endpoints still require a valid MultiLLM Proxy
credential; “public” only means the proxy does not add a NanoGPT credential.

## Capability map

All documented methods under these paths are passed through. The table groups
the current public surface; consult the live docs for each request schema and
model-specific parameters.

| Capability | NanoGPT paths exposed under `/nanogpt` |
| --- | --- |
| OpenAI text | `/v1/chat/completions`, `/v1/completions`, `/v1/responses`, `/v1/responses/{id}` |
| Alternate text modes | `/v1legacy/chat/completions`, `/v1thinking/chat/completions`, `/subscription/v1/chat/completions` |
| Anthropic Messages | `/v1/messages`, `/v1/messages/count_tokens` |
| Models and routing | `/v1/models`, `/paid/v1/models`, `/subscription/v1/models`, `/personalized/v1/models`, `/models/{model}/providers` |
| Usage and balance | `/v1/usage`, `/subscription/v1/usage`, `/check-balance` |
| Embeddings | `/v1/embeddings`, `/v1/embedding-models` |
| Moderation and detection | `/v1/moderations`, `/v1/moderation-models`, `/v1/ai-detection`, `/nsfw/image` |
| Images and edits | `/v1/images`, `/v1/images/generations`, `/v1/images/edits`, `/v1/images/edit` |
| Image discovery | `/v1/image-models`, `/v1/images/models`, `/v1/images/models/{model}/endpoints` |
| Video | `/generate-video`, `/video/status`, `/generate-video/content`, `/generate-video/recover`, `/v1/video-models` |
| Text to speech | `/v1/audio/speech`, `/v1/speech`, `/tts`, `/tts/status` |
| Speech to text and cloning | `/v1/audio/transcriptions`, `/transcribe`, `/transcribe/status`, `/voice-clone/minimax`, `/v1/audio-models` |
| Memory | `/v1/memory` |
| Search and extraction | `/v1/data/web/search`, `/v1/data/url/scrape`, `/v1/data/x/search`, `/v1/data/google-maps/search`, `/v1/data/hunter/domain-search` |
| Provider-native data APIs | `/v1/firecrawl`, `/v1/googlemaps`, `/v1/hunter`, `/v1/reddit`, `/v1/facebook/ads`, `/v1/instagram/*`, `/v1/tiktok` |
| Convenience extraction | `/scrape-urls`, `/youtube-transcribe`, `/web` |
| Batch files and jobs | `/v1/files*`, `/v1/batches*` |
| Characters | `/v1/characters`, `/v1/character-models` |
| Evals | `/v1/evals/datasets*`, `/v1/evals/experiments*`, `/v1/evals/scorers*` |
| TEE verification | `/v1/tee/attestation`, `/v1/tee/signature/{requestId}` |
| Accountless payments | `/v1/x402/endpoints`, `/x402/complete/{id}`, `/x402/status/{id}` |
| Deposits and invitations | `/transaction/*`, `/invitations/create` |
| Partner and key management | `/partners/*`, `/user/provider-keys`, `/v1/auth/keys`, `/v1/auth/keys/code` |
| OAuth PKCE machine endpoints | `/.well-known/*`, `/oauth/register`, `/oauth/token`, `/auth.md` |

### OpenAI Responses

Direct NanoGPT Responses traffic preserves the native protocol. Unified
Responses uses that native path in standard billing mode; subscription mode
bridges to subscription Chat Completions because the subscription Responses
path currently returns `404`:

```bash
curl "$PROXY_BASE_URL/v1/responses" \
  -H "Authorization: Bearer $ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model":"nanogpt:MODEL_FROM_CATALOG","input":"Summarize this change","stream":true}'
```

The bridge applies only to unified subscription traffic. Raw `/nanogpt/*`
requests remain protocol-preserving.

### Media and multipart bodies

```bash
curl "$PROXY_BASE_URL/nanogpt/v1/audio/transcriptions" \
  -H "Authorization: Bearer $ADMIN_API_KEY" \
  -F "file=@audio.mp3" \
  -F "model=MODEL_FROM_AUDIO_CATALOG"
```

Binary audio and image responses are streamed unchanged. Video and asynchronous
audio calls return their native job IDs; poll the corresponding NanoGPT status
path through the same `/nanogpt` prefix.

### Batches

```bash
curl "$PROXY_BASE_URL/nanogpt/v1/files" \
  -H "Authorization: Bearer $ADMIN_API_KEY" \
  -F "purpose=batch" \
  -F "file=@requests.jsonl"

curl "$PROXY_BASE_URL/nanogpt/v1/batches" \
  -H "Authorization: Bearer $ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"input_file_id":"file_...","endpoint":"/v1/chat/completions","completion_window":"24h"}'
```

### Accountless x402 and L402

For an initial quote, authenticate the proxy normally and request an
accountless quote. The configured NanoGPT key is deliberately omitted:

```bash
curl "$PROXY_BASE_URL/nanogpt/v1/chat/completions" \
  -H "Authorization: Bearer $ADMIN_API_KEY" \
  -H "x-x402: true" \
  -H "Content-Type: application/json" \
  -d '{"model":"MODEL","messages":[{"role":"user","content":"Hello"}]}'
```

For a payment replay, forward NanoGPT's `X-PAYMENT` header. For L402, separate
the two credentials:

```bash
curl "$PROXY_BASE_URL/nanogpt/v1/chat/completions" \
  -H "X-MultiLLM-Api-Key: $ADMIN_API_KEY" \
  -H "Authorization: L402 $L402_CREDENTIAL" \
  -H "Content-Type: application/json" \
  -d @request.json
```

The proxy exposes `WWW-Authenticate`, `X-PAYMENT-RESPONSE`, and `X-Poll-After`
to browser clients.

## Transport and retry behavior

NanoGPT calls are single-attempt. The proxy does not follow upstream redirects,
store upstream cookies, normalize JSON/SSE, or automatically retry a paid
generation request. This avoids duplicated work and billing. Implement retries
in the caller only when the selected NanoGPT endpoint documents a safe
idempotency strategy.

## Intentional browser-session exclusions

NanoGPT web-app settings, Teams administration, conversation UI routes, and
other endpoints that require a `nano-gpt.com` browser session cookie are not
proxied. Forwarding those cookies through a shared server gateway would break
credential isolation. API-key, OAuth-key, partner-JWT, batch, billing, media,
data, and model endpoints listed above remain available. Use NanoGPT directly
for session-bound web UI and team-management operations.
