<p align="center"><img src="static/logo.svg" alt="MultiLLM Proxy" width="96"></p>

# MultiLLM Proxy

**One self-hosted gateway in front of 25 LLM providers.** Point any OpenAI- or Anthropic-compatible client at it and get scoped API keys, automatic failover between providers, rate limiting, streaming and per-request cost and latency records. It runs as a Flask app or on Cloudflare Workers.

```mermaid
flowchart LR
    C["Your apps and agents<br/>OpenAI SDK, Anthropic SDK, curl"] -->|one API key| G
    subgraph G["MultiLLM Proxy"]
        direction TB
        A["Auth and scoped keys"] --> R["Routing<br/>provider:model or auto:model"]
        R --> F["Failover, retries,<br/>circuit breakers"]
        F --> T["Usage, cost and<br/>latency telemetry"]
    end
    G --> P1["OpenAI"]
    G --> P2["Anthropic"]
    G --> P3["Gemini and Vertex AI"]
    G --> P4["Groq, Together, Cerebras,<br/>OpenRouter and 17 more"]
    G --> P5["Local servers<br/>Ollama, vLLM, llama.cpp"]
```

## Quick start

You need Python 3.11 or later and one provider key. This example uses Groq.

```bash
git clone https://github.com/ALikesToCode/MultiLLM-Proxy.git
cd MultiLLM-Proxy
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt

export ADMIN_USERNAME=admin ADMIN_API_KEY=choose-a-long-key
export FLASK_SECRET_KEY=change-me JWT_SECRET=change-me-too
export GROQ_API_KEY_1=your-groq-key
python app.py          # listens on http://localhost:1400
```

In a second terminal:

```bash
curl http://localhost:1400/healthz

curl http://localhost:1400/groq/openai/v1/chat/completions \
  -H "Authorization: Bearer choose-a-long-key" \
  -H "Content-Type: application/json" \
  -d '{"model": "llama-3.3-70b-versatile", "messages": [{"role": "user", "content": "Hello!"}]}'
```

Sign in at `http://localhost:1400` as `admin` with the same key for the dashboard, and open `/docs` there for every endpoint and model your keys can reach. [Setup](#setup) covers `.env` files and all provider keys.

## What it does

- **One API for every provider.** OpenAI-compatible `/v1/chat/completions` and `/v1/responses`, and Anthropic-compatible `/v1/messages`, with request translation between them.
- **Failover that is safe by construction.** An `auto:<model>` route tries providers in the order you set and moves on only before any output reached the caller.
- **Keys you can hand out.** Scoped, hashed API keys with quotas, rotation and immediate revocation; provider keys never leave the proxy.
- **Operations built in.** Provider health, circuit state, route traces, a request explorer, and request, latency and cost telemetry, with opt-in Prometheus metrics.
- **Two ways to deploy.** A Flask app for a server or container, and a Cloudflare Worker for the edge.

<details>
<summary><strong>Supported providers</strong></summary>

OpenAI, Anthropic, Groq, Together AI, Google AI on Vertex AI, Google Gemini API and hosted Gemma models, Cerebras, X.AI, Azure AI, Scaleway, Hyperbolic, SambaNova, OpenRouter, OpenCode Go, Xiaomi MiMo Token Plan, NanoGPT, NavyAI, AIHubMix, GGUU AI image generation, Codex Everywhere, Kimi Code, LinkAPI, PaLM API, Nineteen AI and Chutes AI. [Local inference](docs/local-inference.md) adds Ollama, vLLM, LM Studio, llama.cpp and SGLang servers.

</details>

**Licence:** source-available and free for personal, non-commercial use. Other uses need written permission; see [LICENSING.md](LICENSING.md).

## Features

- Secure authentication system with user management and scoped API keys
- Universal API key support with provider-specific key management
- Automatic token-based rate limiting and request distribution
- Operator control plane with provider health, circuit state, route traces, and request exploration
- [Provider authenticity diagnostics](docs/provider-authenticity.md) give bounded, content-free conformance signals for each provider
- Dashboard-managed `auto:<model>` priorities with safe rate-limit failover across providers
- Four-state provider recovery with bounded parallel half-open probes
- [Upstream outcomes](docs/upstream-outcomes.md) separate valid responses, credential rejection, throttling and ambiguous transport failure in circuit recovery
- Request, latency, response-class, and configured cost telemetry
- Opt-in Prometheus scrapes for public route health and admin-only request window metrics
- Streaming support for compatible providers
- Opt-in [first-event stream validation](docs/stream-preflight.md) before an `auto:` route commits to a provider
- Cloudflare-native roleplay sessions with adaptive Kimi/GLM routing and durable continuity memory
- Opt-in [candidate-specific roleplay context](docs/roleplay-candidate-context.md) fits protected fallback history to each model window
- Configurable timeouts and retry mechanisms per provider
- Automatic parameter handling and compatibility checks
- [`/v1/messages/count_tokens`](docs/token-counting.md) can use explicitly configured native provider counts, with labeled local estimates otherwise

The rationale for selectively adopting OmniRoute-style operational features
without replacing MultiLLM's provider adapters is documented in
[the OmniRoute assessment](docs/omniroute-assessment.md).

The [operator workbench](docs/workbench.md) adds saved connection profiles, blind
synthetic comparisons, private session timelines, continuity editing, independent
branches, explicit interrupted-response recovery, and Worker/Container release
checks. [External PostgreSQL and encrypted backups](docs/control-plane-storage.md)
keep control-plane settings independent of ephemeral Container storage.

### Opt-in gateway features

Most of these stay off until a setting or request header enables them, or an
operator runs a script. Partial usage accounting and the authenticated OpenAPI
document are always on. Each document lists its settings, and features that
store data name the D1 migration to apply before enabling them.

- [Cache policy isolation](docs/cache-policy.md): `RESPONSE_CACHE_POLICY_REVISION` keys cached chat responses by the current route and guardrail policy.
- [Partial usage and unknown cost](docs/usage-uncertainty.md): the usage ledger records a missing token count or price as unknown instead of zero.
- [Conversion fidelity diagnostics](docs/conversion-fidelity.md): sending `X-MultiLLM-Conversion-Report: 1` returns headers that rate a chat, responses or messages translation and list the affected fields.
- [OpenAPI contract](docs/openapi.md): `GET /openapi.json` returns the client API description to authenticated callers.
- [Versioned prompt templates](docs/prompt-templates.md): `PROMPT_TEMPLATES_ENABLED` adds admin-published templates and a render endpoint.
- [Capability probes](docs/capability-probes.md): an operator script checks tool calls, JSON schema output and vision on selected models.
- [Configuration snapshots](docs/config-snapshots.md): `CONFIG_SNAPSHOTS_ENABLED` adds reviewed, revisioned auto-route changes with a diff and audit records.
- [Health probe cost forecast](docs/probe-cost-forecast.md): an offline script bounds the API calls and spend of a probe plan.
- [Three-arm evaluation](docs/evaluation-noise-floor.md): `SHADOW_EVAL_NOISE_FLOOR_ENABLED` compares a candidate against two replays of the production model, and an offline script replays routing cost.
- [Quantization and precision preferences](docs/model-precision.md): `MODEL_PRECISION_PREFERENCE` orders catalog and intelligence candidates by model precision.
- [Upstream Retry-After advice](docs/retry-advice.md): `UPSTREAM_RETRY_AFTER_ADVICE_ENABLED` waits for a provider's bounded reset hint before an already-permitted retry.
- [Native edge request metrics](docs/edge-request-metrics.md): `NATIVE_EDGE_METRICS_ENABLED` records native Worker generations in the usage ledger and Prometheus without double-counting forwarded requests.
- [Prompt cache usage and cost](docs/prompt-cache-cost.md): `PROMPT_CACHE_USAGE_BUCKETS_ENABLED` records ordinary input, cache-read, cache-write and output tokens and costs separately (migration 0016).
- [Model-scoped credential cooldown](docs/model-cooldown.md): `MODEL_COOLDOWN_ENABLED` rests a pooled key for one model or quota bucket instead of the whole provider.
- [Zero-content retention](docs/zero-content-retention.md): `CONTENT_RETENTION_ENABLED` lets a policy or `X-MultiLLM-Retention: zero` keep request content out of caches, samples, roleplay memory and Knowledge memos.
- [Revision-aware configuration sync](docs/config-revision-sync.md): `CONFIG_REVISION_SYNC_ENABLED` reloads configuration from committed revisions and fails closed when key controls can't be verified (migration 0017).
- [Shared concurrency admission](docs/admission-leases.md): `ADMISSION_ENABLED` limits concurrent generations per account and model group across the Worker and Containers.
- [Disconnect-aware cancellation](docs/request-cancellation.md): a client disconnect closes the upstream request once and records the usage as unknown, not zero.
- [Rate-limit headers](docs/rate-limit-headers.md): `RATE_LIMIT_HEADERS_ENABLED` adds `X-MultiLLM-RateLimit-*` headers for the gateway's own request counters.
- [MCP contract digests](docs/mcp-contract-drift.md): `MCP_CONTRACT_DIGESTS_ENABLED` adds schema digests to `/mcp` discovery and rejects a call whose pinned digest no longer matches.
- [Prompt cache affinity](docs/prompt-cache-affinity.md): `PROMPT_CACHE_AFFINITY_ENABLED` sends a managed automatic route back to the credential that last completed the same reusable prompt prefix, so provider prompt caches are reused, without overriding eligibility.
- [Generation deadlines](docs/generation-deadline.md): `X-MultiLLM-Deadline-Ms` gives one generation a single time budget across setup, admission, retries, preflight and streaming, capped by `GENERATION_DEADLINE_MAX_MS`.
- [Shared generation cache](docs/shared-generation-cache.md): `GENERATION_CACHE_SHARED_ENABLED` with `GENERATION_CACHE_BACKEND=d1-r2` shares exact, deterministic, complete responses between Containers and the Worker, isolated by account and policy (migration 0019).
- [Gateway alerts](docs/gateway-alerts.md): `GATEWAY_ALERTS_ENABLED` sends content-free webhook alerts for spend, unpriced usage, open circuits, exhausted pools and provider failures (migration 0022).
- [Managed request idempotency](docs/managed-idempotency.md): `MANAGED_IDEMPOTENCY_ENABLED` accepts `Idempotency-Key` on managed non-streaming chat and replays a completed response instead of generating again (migration 0023).
- [Usage reservations](docs/usage-reservations.md): `USAGE_RESERVATIONS_ENABLED` keeps a budget hold when a provider call's outcome or usage is uncertain, until it is settled or reconciled (migration 0020).
- [Output schema validation](docs/output-schema-validation.md): `OUTPUT_SCHEMA_VALIDATION_ENABLED` lets a managed request ask the gateway to check the response against a JSON schema and return 502 when it does not match.
- [Deferred tool discovery](docs/deferred-tools.md): `DEFERRED_TOOLS_ENABLED` adds `multillm.tools.discover` to the MCP endpoints, with per-principal tool grants (migration 0018).
- [Protocol extras](docs/protocol-extras.md): `PROTOCOL_EXTRAS_ENABLED` keeps reviewed protocol-specific fields, such as Messages `top_k`, through translation; they reach a provider only if it admits the field.
- [Sticky session tiers](docs/session-tiers.md): `SESSION_TIER_MODE=sticky` keeps a session's approved model tier stable through tool calls in the main, delegation and aux lanes (migration 0021).
- [Hosted Responses state](docs/responses-state.md): `HOSTED_RESPONSES_ENABLED` lets a managed `/v1/responses` request with `gateway_state: true` keep its completed response under a gateway ID, continue from it with `previous_response_id`, and read or delete it later (migration 0028).
- [Gateway batches](docs/gateway-batches.md): `GATEWAY_BATCHES_ENABLED` adds OpenAI-compatible `/v1/files` and `/v1/batches` with a required spend budget, and `BATCH_SPILLOVER_ENABLED` turns a chat request sent with `X-MultiLLM-Priority: batch` and `Prefer: respond-async` into a one-item batch (migration 0027).
- [Observability exports](docs/observability-exports.md): `OBSERVABILITY_EXPORTERS_JSON` sends content-free request observations to the Langfuse or Helicone collectors you name.
- [Context pages](docs/context-pages.md): `CONTEXT_PAGING_ENABLED` lets a client that sends the `multillm_context_retrieve` capability replace older conversation turns with exact, owner-scoped page handles it can retrieve later (migration 0024).
- [Semantic generation cache](docs/semantic-generation-cache.md): `SEMANTIC_CACHE_ENABLED` with `SEMANTIC_CACHE_POLICY_JSON` reuses a stored answer for a near-identical final user message on opted-in routes or accounts, under strict matching and a per-lookup embedding spend cap (migration 0026).
- [Canary traffic](docs/canary-traffic.md): `CANARY_TRAFFIC_ENABLED` splits an auto route's sessions into baseline and candidate cohorts, in shadow or live mode, from a reviewed policy (migration 0025).
- [Bandit recommendations](docs/bandit-recommendations.md): `BANDIT_MODE` proposes a reviewed one-step route order change from stored evaluation results, without calling providers.
- [Local inference](docs/local-inference.md): `OLLAMA_BASE_URL`, `VLLM_BASE_URL`, `LM_STUDIO_BASE_URL`, `LLAMA_CPP_BASE_URL` and `SGLANG_BASE_URL` add explicitly configured OpenAI-compatible local servers as providers.
- [PII redaction](docs/pii-rehydration.md): `PII_REDACTION_ENABLED` with `PII_REDACTION_POLICY_JSON` replaces detected emails, phone numbers and card numbers with request-local placeholders before dispatch and restores them in JSON and streamed responses.
- [Prompt injection heuristics](docs/prompt-injection.md): `PROMPT_INJECTION_MODE=log` or `block` scores managed requests for injection and jailbreak patterns before dispatch.
- [Reset-aware pool scheduling](docs/pool-reset-scheduling.md): `POOL_RESET_SCHEDULING_ENABLED` skips pooled accounts whose quota is freshly exhausted and prefers the earliest reset, using only data the gateway already receives.
- [Latency SLO admission](docs/latency-slo.md): `LATENCY_SLO_MODE=reject` or `reroute` with `LATENCY_SLO_POLICY_JSON` predicts deadline risk from recent model measurements and can reject requests or reroute eligible automatic selections before dispatch.
- [Hedged auto requests](docs/hedged-requests.md): `HEDGED_REQUESTS_ENABLED` with `HEDGED_REQUESTS_POLICY_JSON` races at most two candidates on auto routes explicitly marked idempotent-safe, and accounts for every attempt.
- [Realtime WebSocket transport](docs/realtime.md): `REALTIME_ENABLED` with `REALTIME_PROVIDERS_JSON` bridges authenticated OpenAI-compatible Realtime sockets directly in the Worker, under a per-session cost cap (migration 0029).
- [Stream cost breaker](docs/stream-cost-breaker.md): `STREAM_COST_BREAKER_ENABLED` lets a key carry `max_stream_cost_usd`, and stops a stream with the protocol's error when its observed or conservatively estimated cost would pass the cap (migration 0030).
- [Learned provider cooldowns](docs/learned-cooldown.md): `LEARNED_COOLDOWN_MODE=shadow` or `apply` with `LEARNED_COOLDOWN_POLICY_JSON` narrows a bounded cooldown interval from natural throttle and recovery observations, without probes (migration 0031).
- [Context-leak canary tokens](docs/context-canary.md): `CONTEXT_CANARY_MODE=log` or `block` with `CONTEXT_CANARY_POLICY_JSON` detects opted-in disclosure of a request-specific marker. It does not claim complete leak detection.
- [Signed usage receipts](docs/usage-receipts.md): `USAGE_RECEIPTS_ENABLED` with a reviewed Ed25519 key writes a hash-chained receipt per settled usage event that its owner can fetch and verify, keeping unknown cost explicit (migration 0032).
- [Enterprise integration contracts](docs/enterprise-contracts.md): typed identity, tenancy, quota and credit boundaries for later organisation, SSO and payment modules. `ENTERPRISE_PREVIEW_ENABLED` shows a read-only administrator preview; nothing else activates.
- [Organisations and teams](docs/tenant-hierarchy.md): `ORGANISATIONS_ENABLED` adds optional organisation and team membership with a workspace identity the server verifies, and keeps each workspace's caches, idempotency, hosted state and usage separate (migration 0033).
- [Tenant governance](docs/tenant-governance.md): `TENANT_GOVERNANCE_ENABLED` intersects organisation, team and key grants, reserves organisation and team budgets together with the key's, and attributes usage to the verified workspace (migration 0034).
- [SAML federation](docs/saml-federation.md): `SAML_ENABLED` with `SAML_BROKER_URL`, `SAML_TRUST_CONFIG_JSON` and `SAML_CALLBACK_URL` signs gateway accounts in to the dashboard through an explicitly trusted SAML broker, only for subjects an administrator has linked to an account (migration 0035).
- [SCIM provisioning](docs/scim-provisioning.md): `SCIM_ENABLED` with `SCIM_TRUST_CONFIG_JSON` provisions scoped users and organisation teams through SCIM 2.0; it needs D1 storage and security revision sync (migration 0036).
- [Gateway credits](docs/credits-ledger.md): `CREDITS_ENABLED` keeps an append-only ledger of credits, holds and settlements, separate from usage estimates. `CREDITS_ENFORCEMENT=funded` or `all` makes requests reserve and settle credits (migration 0037).
- [Top-ups](docs/payment-billing.md): `PAYMENTS_ENABLED` with `PAYMENT_PROCESSOR_CONFIG_JSON` and `PAYMENT_WEBHOOK_KEY_REF` creates Stripe Checkout top-ups and credits explicit USD payments only from verified, idempotent webhooks (migration 0038).

## Setup

1. Clone the repository:
```bash
git clone https://github.com/ALikesToCode/MultiLLM-Proxy.git
cd MultiLLM-Proxy
```

2. Create a virtual environment and install dependencies:
```bash
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -r requirements.txt
```

3. Copy the example environment file and configure your settings:
```bash
cp .env.example .env
```

4. Configure the required environment variables in `.env`:

### Required Configuration:
```env
# Server Configuration
SERVER_HOST=localhost
SERVER_PORT=1400

# Authentication (Required)
ADMIN_USERNAME=admin
ADMIN_API_KEY=your-universal-api-key
FLASK_SECRET_KEY=your-flask-secret-key
JWT_SECRET=your-jwt-secret-key
```

### Provider-Specific Configuration:
```env
# OpenAI
OPENAI_API_KEY=your-openai-api-key
# Optional second OpenAI key limited to gpt-5-nano and two embedding models (provider openai-grant)
OPENAI_GRANT_API_KEY=your-openai-grant-api-key

# Anthropic
ANTHROPIC_API_KEY=your-anthropic-api-key

# Cerebras
CEREBRAS_API_KEY=your-cerebras-api-key

# X.AI
XAI_API_KEY=your-xai-api-key

# Google AI
GOOGLE_APPLICATION_CREDENTIALS=path-to-your-google-credentials.json

# Groq (supports multiple keys for rate limiting)
GROQ_API_KEY_1=your-first-groq-api-key
GROQ_API_KEY_2=your-second-groq-api-key

# Together AI
TOGETHER_API_KEY=your-together-api-key

# Azure AI
AZURE_API_KEY=your-azure-api-key

# Scaleway
SCALEWAY_API_KEY=your-scaleway-api-key

# Hyperbolic
HYPERBOLIC_API_KEY=your-hyperbolic-api-key

# SambaNova
SAMBANOVA_API_KEY=your-sambanova-api-key

# OpenRouter
OPENROUTER_API_KEY=your-openrouter-api-key

# OpenCode Go
OPENCODE_GO_API_KEY=your-opencode-go-key
# Optional compatibility alias: OPENCODE_API_KEY=your-opencode-go-key
# Optional free-model catalog/inference override:
# OPENCODE_ZEN_BASE_URL=https://opencode.ai/zen/v1

# Xiaomi MiMo Token Plan
MIMO_API_KEY=your-mimo-token-plan-api-key

# NanoGPT
NANOGPT_API_KEY=your-nanogpt-api-key
NANOGPT_API_KEY_1=your-second-nanogpt-api-key
NANOGPT_PREFERRED_KEY_INDEX=1
# Compatibility aliases: NANO_GPT_KEY and NANO_GPT_KEY_N

# NavyAI
NAVYAI_API_KEY=your-navyai-api-key

# AIHubMix
AIHUBMIX_API_KEY=your-aihubmix-api-key
# Optional trusted-origin overrides
AIHUBMIX_BASE_URL=https://aihubmix.com
AIHUBMIX_BACKUP_BASE_URL=https://api.inferera.com

# Codex Everywhere (preferred key name)
CODEX_EASY_API_KEY=your-codex-everywhere-key
# Optional compatibility alias: CODEX_API_KEY=your-codex-everywhere-key

# Kimi Code
KIMI_CODE_API_KEY=your-kimi-code-key

# ClinePass (Cline subscription; key from app.cline.bot Settings > API Keys)
CLINE_API_KEY=your-cline-api-key

# SPUR Compute (OpenAI-compatible, hosted in Canada; key from ai.spuric.com)
SPUR_API_KEY=your-spur-api-key

# CoralBricks subscription (OpenAI-compatible, one request at a time; key from coralbricks.ai)
CORALBRICKS_API_KEY=your-coralbricks-subscription-key

# smallest.ai Waves text-to-speech (first on auto:tts; key from app.smallest.ai)
SMALLEST_API_KEY=your-smallest-api-key

# LinkAPI (preferred key name)
LINKAPI_KEY=your-linkapi-key

# Optional official-origin override used by both Worker and Flask paths
LINKAPI_BASE_URL=https://hk.linkapi.ai

# PaLM API
PALM_API_KEY=your-palm-api-key

# Nineteen AI
NINETEEN_API_KEY=your-nineteen-api-key

# Chutes AI
CHUTES_API_TOKEN=your-chutes-api-token

# Gemini API and hosted Gemma models
GEMINI_API_KEY=your-gemini-api-key
```

### Resilience and operational telemetry

MultiLLM tracks normalized provider transports as `closed`, `degraded`, `open`,
or `half_open`. The defaults admit two bounded half-open probes so two Codex
instances can verify provider recovery without opening an unlimited retry flood.
Fidelity-first raw transports remain retry- and circuit-free and are labeled
`passthrough`; OpenCode is shown as `mixed` because its direct native paths are
raw while normalized routes are managed. Configure the thresholds with the
`CIRCUIT_BREAKER_*` settings in `.env.example`. Circuit state is process-local,
resets on restart, and is not presented as shared across application replicas.

API responses expose the selected provider, model, route decision, circuit
state, proxy latency, and—when configured—an estimated cost through
`X-MultiLLM-*` headers. Pricing is operator-supplied:

```env
MODEL_PRICING_USD_PER_MILLION='{"provider:model":{"input":1.00,"output":2.00},"provider:*":{"input":1.00,"output":2.00}}'
```

Exact model entries take precedence over provider wildcards and the global
`"*"` wildcard. Estimates use the incoming prompt-token estimate and the
caller's requested output limit; they are operational planning signals, not
provider invoices. If no output limit is supplied, MultiLLM does not invent one.
When no matching price is configured, the request remains visibly unpriced.

Every billable request is recorded in a durable usage ledger (D1 on Cloudflare,
SQLite or PostgreSQL elsewhere). Each key can have daily and monthly dollar budgets,
a model allowlist, an expiry time and client address ranges; the dashboard's Usage
page and `GET /v1/usage` show spend and remaining budget, and request telemetry can be
exported over OTLP. See [usage, budgets and key controls](docs/usage-and-budgets.md).
Keys can also restrict provider data classes and enforce request preferences; see
[key data controls and usage details](docs/key-data-guards.md).

Administrators can query `GET /admin/providers/usage` from an authenticated
dashboard session to combine provider-account allowances with local request,
latency, failure, and configured-cost telemetry. See
[provider usage aggregation](docs/provider-usage.md) for the response contract,
supported authoritative sources, caching, and privacy boundaries.

5. Run the server:
```bash
python app.py
```

The server will start at `http://localhost:1400` (or your configured host/port).

## Usage

### Authentication

The proxy uses a secure authentication system with:
- Session-based authentication for web dashboard
- Opaque, scoped API keys for API access
- Hashed API-key storage with one-time key display
- Immediate key revocation and rotation
- CSRF protection

### API Endpoints

After signing in, open `/docs` on the running proxy for the live setup guide.
It combines runtime credential status, provider capabilities, native endpoint
paths, saved `auto:` priorities, copyable chat/image requests, and every model
known from built-in configuration, the last successful provider catalog refresh,
or a saved route. Use `/docs.json` for the same credential-safe catalog as JSON.

Provider catalogs refresh themselves: `/v1/models`, `/admin/models`, `/docs`,
Operations and the Worker's health-check cron start a background refresh of every
catalog older than `PROVIDER_CATALOG_REFRESH_SECONDS` (default `1800`), so the
global model search lists each provider's current models without an operator
refresh. Views serve the last good catalog while it runs; only the first view of a
new process waits, for at most `PROVIDER_CATALOG_COLD_WAIT_SECONDS` (default `10`).
Set `PROVIDER_CATALOG_AUTO_REFRESH=false` to refresh only from Operations.

ClinePass models use their full Cline IDs, for example `cline-pass:cline-pass/glm-5.3`
on the unified API or `cline-pass/glm-5.3` on `/cline-pass/chat/completions`. Its
catalog is Cline's public recommended-models list (the subscription and free
models), so the models are listed even before `CLINE_API_KEY` is set; calls need it.

SPUR Compute models use SPUR's own IDs: `spur:spur-glm-5-3` on the unified API, or
`spur-glm-5-3` on `/spur/chat/completions` (the proxy sends `SPUR_API_KEY` to
`https://ai.spuric.com/v1`). The catalog refresh reads SPUR's `/v1/models` list once the
key is set; until then `spur-glm-5-3` is the only listed model.

CoralBricks models use the subscription's own IDs, for example
`coralbricks:amazon-ergo-1.0-value` or `coralbricks:deepseek-v4.1-flash-value` on the unified
API. The subscription key takes one request at a time: another waits up to 5 seconds, then gets
a 429. `auto:ergo-1.0` asks CoralBricks first and NanoGPT when that slot is busy. Speech
(`coralbricks:qwen3-tts-value`, voices such as `default` or `serena`) and transcription
(`coralbricks:whisper-large-v3-turbo-value`) use the same slot, so no automatic audio route
includes them.

Each provider is accessible through their respective endpoints:

For automatic free-only fallback, use `/v1/free` with model `free:text` or
`free:vision`. Fixed-purpose bases `/v1/free/text` and `/v1/free/vision` are also
available. See [free model pools](docs/free-model-pools.md) for setup, quota
cooldowns, image input, and a local test request. These routes never select a
paid model; Groq/Gemini require an explicit free-tier account assertion.

Use `anthropic:claude-haiku-5-5` to select Claude Haiku 5.5 with the server's
`ANTHROPIC_API_KEY`. The unified API translates Chat Completions and Responses
to Claude Messages, including streaming, tools, and adaptive thinking. Native
Claude clients can use `/anthropic` as their base URL with an admin proxy key.
See [Anthropic integration](docs/anthropic.md) for configuration and examples.

The unified API speaks OpenAI Chat Completions (`/v1/chat/completions`), OpenAI
Responses (`/v1/responses`) and Anthropic Messages (`/v1/messages`, with
`x-api-key` auth). Any `provider:model`, `auto:*` route or `free:*` pool works
on each; requests are passed through when the model speaks that protocol and
translated otherwise, streams included. Point Claude Code or an Anthropic SDK at
the proxy with `ANTHROPIC_BASE_URL`. See
[protocol translation](docs/protocol-translation.md) for the coverage and
limits.

For Claude Haiku 5.5 in a coding harness, use the `/lean` base path
(`/lean/v1/messages`, `/lean/v1/chat/completions`, `/lean/v1/responses`). It
turns on prompt caching, clears old tool results server-side, condenses shell
output and keeps every prompt under the 100,000-token long-prompt price. See
[lean endpoint](docs/lean.md).

```bash
# OpenAI-compatible endpoint
curl -X POST "http://localhost:1400/openai/v1/chat/completions" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "gpt-3.5-turbo",
    "messages": [{"role": "user", "content": "Hello!"}]
  }'

# Groq endpoint
curl -X POST "http://localhost:1400/groq/openai/v1/chat/completions" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "llama3-70b-8192",
    "messages": [{"role": "user", "content": "Hello!"}]
  }'
```

### Provider Endpoints

OpenCode Go supports both native client protocols through the proxy:

```text
OpenAI-compatible base:   http://localhost:1400/opencode/v1
Anthropic-compatible base: http://localhost:1400/opencode
Models:                    http://localhost:1400/opencode/v1/models
```

See [OpenCode Go integration](docs/opencode-go.md) for model/protocol mapping,
authentication, subscription limits, and the backward-compatible legacy chat
route.

AIHubMix exposes its free text catalog and three image contracts through the
same proxy. Use `aihubmix:<model>` on unified routes, or preserve the native
provider contract under `/aihubmix/*`:

```text
Models:                    http://localhost:1400/aihubmix/v1/models
Chat:                      http://localhost:1400/aihubmix/v1/chat/completions
Unified image generation: http://localhost:1400/v1/images/generations
Native image generation:  http://localhost:1400/aihubmix/v1/images/generations
Native image editing:     http://localhost:1400/aihubmix/v1/images/edits
```

See [AIHubMix free models and image generation](docs/aihubmix.md) for the
current seeded free catalog, model-specific payloads, response normalization,
and backup-origin behavior.

GPT Image generation defaults to `moderation: "low"` when the caller omits the
field. Explicit `auto` or `low` values are preserved across unified, native,
and Cloudflare fast-path requests. See
[GPT Image moderation defaults](docs/gpt-image-moderation.md) for supported
model families and route boundaries.

`POST /v1/moderations` supports standalone moderation through OpenAI, NavyAI,
and NanoGPT. Operations also offers an optional child-safety text screen,
off by default, with configurable behavior when moderation is unavailable.
See [Moderation and OpenAI safety identifiers](docs/moderation.md) for input
contracts, settings, and coverage.

Quick reference for all provider endpoint URLs:

```plaintext
# OpenAI
http://localhost:1400/openai/v1/chat/completions

# Groq
http://localhost:1400/groq/openai/v1/chat/completions

# Together AI
http://localhost:1400/together/v1/chat/completions

# Google AI (Gemini)
http://localhost:1400/googleai/predict

# Gemini API and hosted Gemma models
http://localhost:1400/gemini/chat/completions
http://localhost:1400/gemini/v1beta/models/{model}:generateContent
http://localhost:1400/gemma/chat/completions
http://localhost:1400/gemma/v1beta/models/{model}:generateContent

# Cerebras
http://localhost:1400/cerebras/v1/chat/completions

# X.AI
http://localhost:1400/xai/v1/chat/completions

# Azure AI
http://localhost:1400/azure/v1/chat/completions

# Scaleway
http://localhost:1400/scaleway/chat/completions

# Hyperbolic
http://localhost:1400/hyperbolic/chat/completions

# SambaNova
http://localhost:1400/sambanova/chat/completions
http://localhost:1400/sambanova/completions

# OpenRouter
http://localhost:1400/openrouter/chat/completions
http://localhost:1400/openrouter/models

# Chutes AI
http://localhost:1400/chutes/v1/completions

# Xiaomi MiMo Token Plan
http://localhost:1400/mimo/chat/completions

# NanoGPT
http://localhost:1400/nanogpt/v1/chat/completions
http://localhost:1400/nanogpt/v1/messages
http://localhost:1400/nanogpt/v1/responses
http://localhost:1400/nanogpt/v1/models?detailed=true
http://localhost:1400/nanogpt/v1/images/*
http://localhost:1400/nanogpt/v1/audio/*
http://localhost:1400/nanogpt/v1/files
http://localhost:1400/nanogpt/v1/batches

# NavyAI
http://localhost:1400/navyai/v1/chat/completions
http://localhost:1400/navyai/v1/messages
http://localhost:1400/navyai/v1/responses
http://localhost:1400/navyai/v1/models
http://localhost:1400/navyai/v1/images/generations
http://localhost:1400/navyai/v1/audio/*
http://localhost:1400/navyai/v1/embeddings
http://localhost:1400/navyai/v1/moderations
http://localhost:1400/navyai/v1/usage

# OpenCode Go native protocol routes
http://localhost:1400/opencode/v1/chat/completions
http://localhost:1400/opencode/v1/messages
http://localhost:1400/opencode/v1/responses
http://localhost:1400/opencode/v1/models

# Codex Everywhere OpenAI-compatible routes
http://localhost:1400/codex-easy/v1/models
http://localhost:1400/codex-easy/v1/responses
http://localhost:1400/codex-easy/v1/chat/completions
http://localhost:1400/codex-easy/v1/images/*

# Kimi Code OpenAI-compatible routes
http://localhost:1400/kimi-code/v1/models
http://localhost:1400/kimi-code/v1/chat/completions

# LinkAPI native and OpenAI-compatible routes
http://localhost:1400/linkapi/v1/models
http://localhost:1400/linkapi/v1/messages
http://localhost:1400/linkapi/v1/responses
http://localhost:1400/linkapi/v1/chat/completions
http://localhost:1400/linkapi/v1/images/generations
http://localhost:1400/linkapi/v1/images/edits
http://localhost:1400/linkapi/v1beta/models/{model}:generateContent

# PaLM
http://localhost:1400/palm/models/chat-bison-001:generateText

# Nineteen AI
http://localhost:1400/nineteen/v1/completions
```

For detailed usage examples with headers and request bodies, refer to the API Endpoints section above.

### Automatic provider priorities

`POST /v1/chat/completions` accepts dashboard-managed virtual models such as
`auto:glm-5.2`. The seeded route tries NanoGPT's exact
`zai-org/glm-5.2:thinking` model, OpenCode, then NavyAI and moves
forward only before any output reached the caller: after a definite
authentication, payment, model-availability, rate-limit, or local circuit
rejection, an upstream `500`, `502` or `503`, or a connection that never opened.
Timeouts, `504` and started streams are never repeated elsewhere. Direct
`provider:model` requests remain unchanged. Routes can optionally order
candidates by recent health and latency.

Unified GLM-5.2 requests default to the strongest reasoning level supported by
the selected provider. An explicit `reasoning_effort` still lowers the effort;
`max` means the provider's real maximum rather than a literal unsupported value.

Long unified and roleplay requests also select a provider-supported prompt-cache
mode automatically. NanoGPT standard/PAYG mode receives `caching: true`, while
subscription-only mode deliberately omits that flag because NanoGPT routes it
through PAYG provider selection. Known affinity-key transports receive a stable
hashed key, and automatic-cache providers keep their native schema. Configure `PROMPT_CACHE_ENABLED` and
`PROMPT_CACHE_MIN_TOKENS`; response headers report the selected mode. This does
not replay generated responses, and raw provider routes remain caller-controlled.
A caller can opt in to replaying deterministic chat answers with
`X-MultiLLM-Cache: on` (see [response cache](docs/auto-routing.md#response-cache)).

Administrators can reorder candidates and create more virtual models from the
Operations dashboard. See [Automatic model priorities](docs/auto-routing.md)
for the exact retry boundary, response headers, persistence behavior, and API.
`/status` and `/status.json` publish route and provider health without a login,
and a Worker cron runs free provider checks; see
[status and health](docs/status-and-health.md) for health-aware ordering,
the checks, keep-warm and its cost.

Image and video generation use the same routes: `auto:image` serves the newest GPT
Image release GGUU lists (GPT Image 2.6 since November 2026) at `max` quality and 4K
without a code change for the next release, with fallback
across GGUU, Codex Everywhere, AIHubMix's free model and Workers AI; `/v1/images/batch`
runs many prompts and sizes in one call; and `/v1/videos` creates asynchronous Veo,
Grok Imagine Video and Sora jobs. See [Image and video generation](docs/media-generation.md);
agents can install `/agent-onboarding/media/SKILL.md`.

LLMs and coding agents can learn the gateway from `/llms.txt` and four installable
skills: `/agent-onboarding/chat/SKILL.md` (chat models from code),
`/agent-onboarding/media/SKILL.md` (images, batches and video),
`/agent-onboarding/mcp/SKILL.md` (the MultiLLM MCP server) and
`/agent-onboarding/SKILL.md` (Knowledge). Coding agents can call models, free pools,
images and video as MCP tools at `/v1/mcp`; see [MultiLLM MCP server](docs/mcp.md).
Free pools also accept function tools, routed only to free models that support them.

### Provider-Specific Features

- **OpenAI**: Full support for chat completions, embeddings, and function calling
- **Groq**: Ultra-fast inference with token-based rate limiting
- **Google AI**: Support for Gemini models and multimodal tasks
- **Gemini API / Gemma**: OpenAI-compatible chat plus native
  `generateContent`, streaming, multimodal input, tools, thought signatures,
  token-count preflight, and Google Search grounding
- **Together AI**: Access to various open-source models
- **Cerebras**: Text generation and chat capabilities
- **X.AI**: Access to X-1 and other models
- **Azure AI**: Support for Azure-hosted models
- **Scaleway**: OpenAI-compatible text and chat inference
- **Hyperbolic**: OpenAI-compatible hosted model inference
- **SambaNova**: Text generation with streaming support
- **OpenRouter**: Gateway to multiple AI providers
- **OpenCode Go**: Protocol-native OpenAI Chat Completions, OpenAI Responses,
  Anthropic Messages, streaming, and live model discovery under `/opencode/v1/*`;
  unified catalog entries include the native endpoint/protocol for every current
  Go model
- **Xiaomi MiMo Token Plan**: MiMo-V2.5-Pro through the SGP OpenAI-compatible endpoint
- **NanoGPT**: Raw OpenAI and Anthropic text APIs plus models, embeddings, images, video, audio, memory, search/extraction, moderation, batches, evals, TEE verification, partner auth, and x402 payments under `/nanogpt/*`
- **NavyAI**: Raw OpenAI Chat and Responses, Anthropic Messages, images and video jobs, embeddings, speech, moderation, models/status, usage, and OAuth token flows under `/navyai/*`
- **Codex Everywhere**: Raw OpenAI Responses, Chat Completions, key-group-specific model discovery, and conditional image routes under `/codex-easy/v1/*`
- **Kimi Code**: OpenAI-compatible Chat Completions for `k3` through the fixed `https://api.kimi.com/coding/v1` coding endpoint
- **LinkAPI**: Native Claude Messages, Gemini `generateContent`, OpenAI Responses, OpenAI-compatible chat, model discovery, and image generation/editing under `/linkapi/*`; JSON generation is also available through unified `/v1/images/generations` with a `linkapi:<model>` ID
- **PaLM API**: Google's PaLM language models
- **Nineteen AI**: High-performance inference for open-source models with streaming support
- **Chutes AI**: DeepSeek and other hosted models with streaming completions

### Cloudflare-native roleplay

`POST /v1/roleplay` keeps orchestration and state in the Cloudflare Worker and
a session-scoped Durable Object. JanitorAI and other OpenAI-compatible clients
can use the full `/roleplay/v1/chat/completions` alias. It keeps turns ordered,
stores bounded continuity memory, and records per-model latency and
reliability. OpenCode generations use Container egress because OpenCode rejects
Worker-origin HTTP signatures.

NanoGPT subscription GLM routing prioritizes the 1x models in this order:
GLM-5.3-Flash, GLM-5.3-Flash Uncensored, then GLM-5.2. Full GLM-5.3 is an
explicit 2x choice. `roleplay:glm-speed` measures streaming tokens per second
and ranks that 1x pool for the current session; versioned aliases pin an exact
variant. NavyAI remains a later provider tier. LinkAPI remains a
Kimi-only roleplay tier; OpenRouter is omitted from the roleplay chain.
Automatic fallback handles explicit model, capacity, authentication,
rate-limit, and service-unavailable rejections. Ambiguous transport and
gateway failures stop to avoid duplicate generation.
On `roleplay:glm`, an exact private refusal trigger from GLM-5.3-Flash is
discarded and regenerated with GLM-5.3-Flash Uncensored; normal roleplay text
never activates this semantic fallback.
Each route carries its own context/output limits. The Worker filters out routes
that cannot fit the current input, so a larger NavyAI or NanoGPT GLM context can
be selected without assuming every gateway exposes the same capacity.
Raw roleplay dialogue remains in Durable Object storage and is resent until the
conversation crosses 128,000 estimated tokens. Only then does forced
compaction replace older dialogue with structured continuity memory while
keeping the newest 32 messages verbatim.

```bash
curl "$PROXY_BASE_URL/v1/roleplay" \
  -H "Authorization: Bearer $ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: story-42-turn-1" \
  -d '{
    "session_id":"story-42-main",
    "input":"Continue from the locked library door.",
    "character":{"name":"Mira","persona":"A guarded court mage."},
    "memory":{"mode":"auto"},
    "stream":true
  }'
```

Compaction thresholds derive from eligible provider contexts by default.
Storage-only compaction preserves the complete current request when it still
fits; context-forced compaction uses the continuity digest. If compaction cannot
make a request fit, generation does not start. Omitted `max_tokens` uses the
largest output that fits the selected route, with no proxy-wide 20k ceiling.
Authenticated JanitorAI-origin requests are treated as unlimited even when the
client sends a numeric placeholder. If an upstream SSE leg reaches
`finish_reason: length`, the Worker suppresses that intermediate terminator and
continues the same assistant response until the model returns a natural stop or
the configured continuation safety bound is exhausted. A provider `stop` may
use one separately bounded repair when the caller declared a mandatory
`IMAGE PROMPT:` block and its canonical required fields are incomplete. Current
and legacy field labels are accepted. Repairs that add no required field are
discarded, and only one final image block is returned or stored.

See [the roleplay endpoint guide](docs/roleplay.md) for the complete request
contract, lore activation, adaptive metrics, token controls, retention, and
Cloudflare configuration.

### NanoGPT and NavyAI raw gateways

Both integrations preserve upstream request and response protocols: JSON bytes,
multipart boundaries, binary media, SSE event types, query parameters, status
codes, and safe response metadata. They are single-attempt transports so paid
generation requests are never duplicated by an automatic proxy retry.

Use OpenAI-style clients with these base URLs:

```text
$PROXY_BASE_URL/nanogpt/v1
$PROXY_BASE_URL/navyai/v1
```

Use Anthropic-style clients with:

```text
$PROXY_BASE_URL/nanogpt
$PROXY_BASE_URL/navyai
```

Normal clients send the MultiLLM Proxy key in `Authorization: Bearer ...` or
`X-Api-Key`; the server replaces it with a validated `NANOGPT_API_KEY[_N]` or
`NAVYAI_API_KEY`. When multiple NanoGPT keys are configured, the proxy checks
the read-only model catalog, caches the working key, and rotates after an auth
or rate-limit rejection. Unified chat, Responses, image, and roleplay requests
can try the next key only after a definite `401`, `402`, `403`, or `429`; raw
NanoGPT routes keep their single-attempt transport contract. To forward a
caller-owned upstream bearer/API key, partner
JWT, Navy OAuth token, or NanoGPT L402 credential, authenticate the proxy with
`X-MultiLLM-Api-Key` and keep the provider credential in its native header.
Set `NANOGPT_PREFERRED_KEY_INDEX=1` to try the `_1` credential before key 0;
the remaining credentials stay available as fallbacks.

NanoGPT unified text routing defaults to `NANOGPT_BILLING_MODE=subscription`
and uses `https://nano-gpt.com/api/subscription`. Key checks and live model
discovery use that same subscription catalog, and `/v1/responses` is bridged to
subscription Chat Completions because NanoGPT's subscription Responses path is
not available. Set `NANOGPT_BILLING_MODE=standard` only for an account that
intentionally permits PAYG. Raw `/nanogpt/*` and NanoGPT media routes retain the
standard provider contract and remain subject to the account's own billing
guard.

`NANOGPT_SPEED_ROUTING` opts NanoGPT text routes into provider selection by
appending a suffix to the upstream model id: `fast` (best estimated completion
time), `throughput` (highest tokens/second), or `latency` (lowest time to first
token). It applies to unified `/v1/chat/completions`, unified `/v1/responses`,
raw `/nanogpt/*` chat and responses calls, and the Worker roleplay endpoint;
image, audio, video and batch routes are untouched. Only the upstream request
body carries the suffix, so model ids, routing stats and telemetry stay keyed on
the plain id, and a request that already pins a provider through `provider`,
`X-Provider`, `X-Billing-Mode`, `X-BYOK-Provider` or `x-use-byok` is left alone.
These routes bypass subscription coverage and bill pay-as-you-go at the selected
provider's rate plus a 5% provider-selection markup, so setting the variable
also switches the text endpoint to `https://nano-gpt.com/api` and disables the
subscription-only payload and header guards. Leave it empty to stay on
subscription.

NanoGPT batch routes are automatically sent to its dedicated batch host.
Browser-based NanoGPT and NavyAI authorization pages remain direct because the
proxy deliberately does not retain upstream cookies or follow redirects.

See the complete capability, authentication, polling, x402, OAuth, and route
matrices in [NanoGPT gateway](docs/nanogpt.md) and
[NavyAI gateway](docs/navyai.md).

### Codex Everywhere OpenAI fast path

Cloudflare serves `/codex-easy/*` directly from the Worker without waking the Flask Container. The upstream is fixed to `https://codex-easy.ai`. Configure the preferred `CODEX_EASY_API_KEY` Worker secret; the existing `CODEX_API_KEY` name remains a fallback alias.

Choose the deployed base URL according to what the client appends:

| Client behavior | Proxy base URL |
| --- | --- |
| Client appends `/v1` itself, including Codex Responses clients | `$PROXY_BASE_URL/codex-easy` |
| Client expects a base URL that already ends in `/v1`, including many Hermes and OpenAI-compatible setups | `$PROXY_BASE_URL/codex-easy/v1` |

Direct routes are:

| Operation | Proxy route | Caller authentication |
| --- | --- | --- |
| Key-group model catalog | `$PROXY_BASE_URL/codex-easy/v1/models` | `Authorization: Bearer $ADMIN_API_KEY` |
| OpenAI Responses | `$PROXY_BASE_URL/codex-easy/v1/responses` | `Authorization: Bearer $ADMIN_API_KEY` |
| Chat Completions | `$PROXY_BASE_URL/codex-easy/v1/chat/completions` | `Authorization: Bearer $ADMIN_API_KEY` |
| Images | `$PROXY_BASE_URL/codex-easy/v1/images/*` | `Authorization: Bearer $ADMIN_API_KEY` |

The Worker verifies the caller against `ADMIN_API_KEY`, removes that credential, and authenticates upstream with `CODEX_EASY_API_KEY` or its `CODEX_API_KEY` alias. The direct path is admin-only and bypasses Flask dashboard-user authentication, application-level request-size checks, RPM/TPM/daily limits, Flask request/rate-limit accounting, and request metrics. Use the Container-backed `/v1/responses` or `/v1/chat/completions` route with a `codex-easy:<model>` model ID when those controls are required.

Model catalogs are specific to the purchased API-key group. Query `/codex-easy/v1/models` before selecting a model. The `grok-4.5` requests below demonstrate current Responses and Chat request shapes only; use the exact model ID returned for your key group:

```bash
curl "$PROXY_BASE_URL/codex-easy/v1/responses" \
  -H "Authorization: Bearer $ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model":"grok-4.5","reasoning":{"effort":"high"},"prompt_cache_key":"conversation-123","input":"Explain this repository","stream":true}'

curl "$PROXY_BASE_URL/codex-easy/v1/chat/completions" \
  -H "Authorization: Bearer $ADMIN_API_KEY" \
  -H "X-Grok-Conv-Id: conversation-123" \
  -H "Content-Type: application/json" \
  -d '{"model":"grok-4.5","reasoning_effort":"high","messages":[{"role":"user","content":"Explain this repository"}],"stream":true}'
```

Request and response bytes are passed through unchanged, including native SSE and multipart/image bodies, except that a JSON GPT Image generation missing `moderation` is normalized once to insert `"low"`. The Codex Everywhere and LinkAPI raw OpenAI fast paths, `/codex-easy/v1/*` and `/linkapi/v1/*`, preserve a Responses `prompt_cache_key` in the request body and forward the Chat `X-Grok-Conv-Id` header. For Grok requests, [xAI's prompt-caching guidance](https://docs.x.ai/developers/advanced-api-usage/prompt-caching/maximizing-cache-hits) recommends a stable `prompt_cache_key` for Responses or `x-grok-conv-id` for Chat to improve cache routing. These fields do not guarantee a cache hit; caching remains an upstream behavior and stable request prefixes still matter.

`/v1/images/*` works only for image-generation key groups. Generation POSTs are single-attempt: the proxy never retries them and does not provide idempotency. Retry only when the selected upstream endpoint explicitly documents an idempotency guarantee.

### Kimi Code OpenAI-compatible routes

Configure `KIMI_CODE_API_KEY` as a Cloudflare secret. The Worker authenticates `/kimi-code/*` callers before any Container wakeup and serves the configured `k3` model catalog at the edge. Chat Completions then stream through the Container because Kimi's edge rejects Worker-origin egress; the Container makes one request to the fixed `https://api.kimi.com/coding/v1` upstream.

| Operation | Proxy route | Caller authentication |
| --- | --- | --- |
| Model catalog | `$PROXY_BASE_URL/kimi-code/v1/models` | `Authorization: Bearer $ADMIN_API_KEY` |
| Chat Completions | `$PROXY_BASE_URL/kimi-code/v1/chat/completions` | `Authorization: Bearer $ADMIN_API_KEY` |

Kimi Code's generation API is Chat Completions only in this integration; `/kimi-code/v1/responses` is not supported. Use model `k3` on the raw route, or `kimi-code:k3` through the unified `/v1/chat/completions` route when request-size checks, rate limits, and unified accounting are required. Both generation routes are single-attempt and preserve the provider stream.

For K3's strongest reasoning setting, send `"reasoning_effort":"max"`. A stable `prompt_cache_key` can improve upstream cache affinity for repeated conversation prefixes, but it does not guarantee a cache hit:

```bash
curl "$PROXY_BASE_URL/kimi-code/v1/chat/completions" \
  -H "Authorization: Bearer $ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model":"k3","reasoning_effort":"max","prompt_cache_key":"conversation-123","messages":[{"role":"user","content":"Explain this repository"}],"stream":true}'
```

The direct path validates `ADMIN_API_KEY`, replaces it with `KIMI_CODE_API_KEY`, and preserves the OpenAI-compatible request and response stream. Generation requests are single-attempt to avoid duplicated work and billing.

### Adaptive and explicit context optimization

Unified GLM-5.2 chat requests automatically run the deterministic optimizer once their estimated input exceeds `GLM_AUTO_OPTIMIZE_TRIGGER_TOKENS` (8,000 by default). It can remove only older high-confidence image-prompt blocks while retaining the surrounding assistant story, newest full image prompt, global system/developer instructions, recent turns, media, tools, and reasoning structures. It never summarizes or drops ordinary text and never makes another provider call. Set `GLM_AUTO_OPTIMIZE=false` to disable it.

Prompt detection uses a bounded, process-local SHA-256 analysis cache. Cache entries contain only content hashes and prompt-span offsets—never conversation text, credentials, or generated replies. Configure it with `CONTEXT_ANALYSIS_CACHE_ENABLED`, `CONTEXT_ANALYSIS_CACHE_TTL_SECONDS` (300), and `CONTEXT_ANALYSIS_CACHE_MAX_ENTRIES` (2,048). Exact content changes automatically miss the cache.

`POST /optimize/v1/chat/completions` remains the explicit Container-backed wrapper for every unified Chat Completions model. `/v1/responses` and provider-specific routes remain unchanged.

The default `deterministic` mode makes no extra model call. After `trigger_input_tokens` is exceeded, it can replace high-confidence older detailed image-generation prompts with a stable marker while retaining the newest detailed image prompt, recent turns, system/developer instructions, multimodal exchanges, tool chains, and reasoning/thinking structures. Set `image_prompt_history` to `all` to disable image-prompt compaction, and use `preserve_message_indices` for messages that must remain byte-for-byte present.

```bash
curl "$PROXY_BASE_URL/optimize/v1/chat/completions" \
  -H "Authorization: Bearer $ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "model":"kimi-code:k3",
    "messages":[{"role":"user","content":"Continue the conversation."}],
    "reasoning_effort":"max",
    "prompt_cache_key":"conversation-123",
    "optimization":{
      "mode":"deterministic",
      "trigger_input_tokens":96000,
      "target_input_tokens":96000,
      "keep_recent_turns":8
    }
  }'
```

`summarize` mode requires an explicit `summary_model` in `provider:model` form. When older safe plain-text history needs compression, it makes exactly one additional billed, rate-limited summary request before the final request. Summary transport is restricted to `codex-easy`, `kimi-code`, or `linkapi`; summary calls use a bounded 45-second read timeout and two-slot per-process pool, never retry, and fall back to deterministic safe pruning on failure or local saturation. Example options are `"mode":"summarize"`, `"summary_model":"kimi-code:k3"`, and `"summary_max_tokens":800`.

By default, the summary model must use the same provider as the final model. The selected summary provider receives the eligible historical user/assistant plaintext verbatim before returning a bounded digest, so that history can include sensitive text. Prefer the same provider, use `preserve_message_indices` for messages that must never leave the final request, and remove secrets before sending. To deliberately send eligible history to another provider, set `"allow_cross_provider_summary":true`; omitting this explicit disclosure opt-in returns `400`. The validated digest is reinserted as an untrusted historical assistant message so old assistant text is never promoted to user authority.

The optimizer accepts at most `OPTIMIZER_MAX_REQUEST_BYTES` (16 MiB by default) before parsing. The transformed final request must still satisfy the selected provider's `MAX_REQUEST_BYTES`, prompt, output, RPM, TPM, and daily limits. The final provider's model, key, output cap, and an RPM/daily slot are validated before any paid summary call.

Optimization metadata is returned in headers without changing the upstream JSON or SSE body: `X-MultiLLM-Optimization`, `X-MultiLLM-Optimization-Mode`, `X-MultiLLM-Estimated-Input-Before`, `X-MultiLLM-Estimated-Input-After`, `X-MultiLLM-Image-Prompts-Compacted`, `X-MultiLLM-Messages-Summarized`, `X-MultiLLM-Optimization-Target-Met`, `X-MultiLLM-Summary`, `X-MultiLLM-Optimization-Cache-Hits`, and `X-MultiLLM-Optimization-Cache-Misses`. Token values are provider-neutral byte-based estimates, not tokenizer-exact usage or billing counts.

### LinkAPI native fast path

On Cloudflare, requests under `/linkapi/*` run directly in the Worker and do not wake the Flask Container. Use your deployed Worker origin as `PROXY_BASE_URL`:

| Client protocol | Proxy URL | Caller authentication |
| --- | --- | --- |
| Claude Messages | `$PROXY_BASE_URL/linkapi/v1/messages` | `x-api-key: $ADMIN_API_KEY` plus `anthropic-version` |
| OpenAI Responses | `$PROXY_BASE_URL/linkapi/v1/responses` | `Authorization: Bearer $ADMIN_API_KEY` |
| OpenAI compatible | `$PROXY_BASE_URL/linkapi/v1/chat/completions` | `Authorization: Bearer $ADMIN_API_KEY` |
| OpenAI model catalog | `$PROXY_BASE_URL/linkapi/v1/models` | `Authorization: Bearer $ADMIN_API_KEY` |
| OpenAI image generation | `$PROXY_BASE_URL/linkapi/v1/images/generations` | `Authorization: Bearer $ADMIN_API_KEY` |
| OpenAI image editing | `$PROXY_BASE_URL/linkapi/v1/images/edits` | `Authorization: Bearer $ADMIN_API_KEY` |
| Gemini native | `$PROXY_BASE_URL/linkapi/v1beta/models/{model}:generateContent` | Prefer `x-goog-api-key: $ADMIN_API_KEY`; `?key=$ADMIN_API_KEY` is compatibility-only |

The Worker validates the caller against `ADMIN_API_KEY`, removes that credential, and authenticates upstream with `LINKAPI_KEY`. `LINKAPI_BASE_URL` is restricted to the allowlisted official LinkAPI hosts; arbitrary HTTPS origins are rejected.

This fast path is `ADMIN_API_KEY`-only and intentionally bypasses Flask dashboard-user authentication, application-level request-size checks, RPM/TPM/daily limits, Flask request/rate-limit accounting, and request metrics. When those controls are required, use the Container-backed `/v1/chat/completions` endpoint with a `linkapi:<model>` model ID, or `/v1/images/generations` with an image-capable `linkapi:<model>` ID.

Gemini clients should prefer the `x-goog-api-key` header. Query-string `?key=` authentication is supported for compatibility, but it places the caller key in the URL, where clients and intermediaries may retain it, even though automatic Worker invocation logs are disabled.

Native request and response bodies, including SSE event types and bytes, are streamed without compatibility translation. On the raw OpenAI routes, the Worker leaves `prompt_cache_key` in Responses bodies and forwards the Chat `X-Grok-Conv-Id` header; for Grok, these are the request shapes recommended by xAI for cache routing, not a proxy or provider-level cache guarantee. The proxy never retries generation POSTs and does not provide idempotency, because repeating a request can duplicate work and billing. A caller should retry only when the selected upstream protocol and endpoint explicitly document an idempotency guarantee, using its own retry policy.

LinkAPI's live pricing page lists `gpt-image-2-c` for both `/linkapi/v1/images/generations` and `/linkapi/v1/images/edits`. Gemini Flash Image models use the native Gemini route, for example `/linkapi/v1beta/models/gemini-2.5-flash-image:generateContent`. See [the LinkAPI image guide](docs/linkapi.md) for complete examples, current model guidance, and the distinction between the raw and unified routes.

## Configuration Options

The proxy server supports extensive configuration through environment variables and the config.py file:

- Custom timeouts per provider
- Retry mechanisms with configurable backoff
- Token rate limiting
- Model-specific parameter handling
- Development and production environment settings

## Documentation

Additional setup and deployment notes are organized under [`docs/`](docs/README.md).

## Testing

Python tests live in `tests/` and can be run with the project test runner:

```bash
npm test
```

The Cloudflare Worker and dashboard JavaScript suites use Node's built-in
runner through the complete project script:

```bash
npm run test:worker
```

## Security

- Provider keys are replaced at the proxy boundary and redacted from supported
  logs and error payloads
- Request validation and sanitization
- Rate limiting and quota management
- Secure session handling
- CSRF protection

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) before submitting a Pull Request.

## License

Source-available software, free for personal, non-commercial use; commercial and organisational licensing available by written permission. See [LICENSE](LICENSE) for the terms, [LICENSING.md](LICENSING.md) for guidance, [LICENSE-MIT](LICENSE-MIT) for earlier versions, and [CONTRIBUTING.md](CONTRIBUTING.md) for contributions.
