# Image, video and audio generation

MultiLLM serves the leading image and video models, and embeddings, speech and
transcription, behind automatic routes that try providers in order and fall back when
one fails. Agents can learn the API from
`/agent-onboarding/media/SKILL.md` (linked from `/llms.txt`). With an R2 bucket bound,
generated media is kept and returned as durable gateway links; see
[media storage](media-storage.md).

## Routes

The seeded image routes start with the newest GPT Image release each relay lists. GGUU
serves them first because its public price is a flat ¥0.04 per image at 1K, 2K and 4K,
against about $0.21 for GPT Image 2.5 Sunburst at `max` from OpenAI. Codex Everywhere's
image pool (`ce-image`, $0.015 per image) comes next, then AIHubMix's free GPT Image 2 and
a Workers AI model. Image routes use no pay-as-you-go provider: Cloudflare GPT Image,
OpenAI, xAI, Together and OpenRouter are left out. Request them by name (for example
`openai:gpt-image-2.5-sunburst`) when you want them.

| Route | Candidates in order |
| --- | --- |
| `auto:image` | `gguu:gpt-image@latest`, `gguu-grok:grok-imagine-image@latest`, `ce-image:gpt-image@latest`, `aihubmix:gpt-image-2-free`, `cloudflare:@cf/leonardo/lucid-origin` |
| `auto:image-fast` | `gguu:gpt-image@latest-fast`, `gguu-grok:grok-imagine-image@latest-fast`, `ce-image:gpt-image@latest-fast`, `cloudflare:@cf/black-forest-labs/flux-1-schnell` |
| `auto:gpt-image-2.5` | `gguu:gpt-image-2.5-sunburst`, `gguu:gpt-image-2.5`, `gguu:gpt-image-2.5-flare`, `ce-image:gpt-image-2.5-sunburst`, `ce-image:gpt-image-2.5-flare` |
| `auto:image-edit` | `gguu:gpt-image@latest`, `ce-image:gpt-image@latest`, `aihubmix:gpt-image-2-free` |
| `auto:video` | `gemini:veo-3.1-generate-preview`, `xai:grok-imagine-video-1.5`, `cloudflare:google/veo-3.1`, `openai:sora-2-pro`, `openai:sora-2` |

### Newest model placeholders

`<provider>:<family>@latest` stands for the models of that family the provider lists now,
newest version first, so a new release leads the route without anyone editing it. On
2026-11-08 GGUU listed `gpt-image-2`, `gpt-image-2.5-flare`, `gpt-image-2.5-sunburst` and
`gpt-image-2.6`, so `gguu:gpt-image@latest` meant `gguu:gpt-image-2.6`,
`gguu:gpt-image-2.5-sunburst`, `gguu:gpt-image-2.5-flare` and `gguu:gpt-image-2`, in that
order. Within one version, Sunburst (OpenAI's detail model) comes first, then the
unsuffixed ID, other suffixes, and Flare (the speed model). `@latest-fast` tries speed
variants (Flare, Lite, Mini) first, newest version first, then the other variants, and
leaves out Sunburst. Dated snapshots such as `gpt-image-2-2026-04-21` and names without a
version number such as `grok-imagine-image-lite` are skipped. A placeholder adds at most
four models, and none when the provider lists no model of the family.

The provider's list is its last good `/v1/models` catalog, which model-list views and the
half-hourly health check refresh (a relay at most every five minutes per process). Before
a relay's first refresh the placeholder uses the relay's built-in model list. New GPT
Image versions also get the newest settings automatically: version 2.5 and later accept
`xhigh` and `max` quality, and every GPT Image version gets the `moderation: "low"`
default.

Placeholders work in any route. In Operations, type the provider model as
`gpt-image@latest` or `gpt-image@latest-fast`; the candidate shows the models it stands
for now, and saving keeps the placeholder. A misspelled placeholder such as
`gpt-image@latest-slow` is refused. Responses name the concrete model that served the
request in `X-MultiLLM-Auto-Selected-Model`.

A candidate without a credential (or Cloudflare AI without its binding) is skipped before
any request. Operators reorder or extend routes in **Operations**; the order is stored in
D1 ([control-plane storage](control-plane-storage.md#automatic-routes-in-d1)). A stored route
that still holds an earlier seeded default follows the current default.

GGUU API keys belong to a group, so GGUU appears as two providers. `gguu` uses a
`gpt-image` group key (`GGUU_API_KEY`) for the GPT Image models; `gguu-grok` uses a
`Grok-image` group key (`GGUU_GROK_API_KEY`, alias `GGUUAI_API_KEY_GROK`) for
`grok-imagine-image-2.0` and `grok-imagine-image-quality`. A provider without its key is
skipped. Batch image generation through GGUU's own `/v1/images/batches` API needs a
group with batch generation enabled.

## Images

`POST /v1/images/generations` takes the OpenAI Images body. On automatic routes:

- `quality` defaults to `max` and `size` to `2880x2880`, a square with 3840x2160's pixel
  count. GGUU charges the same for 1K and 4K. Edits get no default size, so they keep the
  source image's shape. Send `auto` to let the model choose the shape.
- `size` is `auto` or `WIDTHxHEIGHT`. Every candidate receives the closest settings its
  model supports:

  | Model | `size` | `quality` |
  | --- | --- | --- |
  | GPT Image 2.5 and later: 2.6, 2.5 Sunburst and 2.5 Flare (GGUU, Codex Everywhere, OpenAI) | Edges up to 3840 in multiples of 16, ratio at most 3:1, at most 8,294,400 pixels. 4K: `3840x2160`, `2160x3840`, `2880x2880`. | `low` to `max` |
  | GPT Image 2 (GGUU, Codex Everywhere, Together, OpenAI) | Same as GPT Image 2.5 | `low` to `high` |
  | GPT Image 2.5 and 2 on Cloudflare | `1024x1024`, `1536x1024`, `1024x1536` | as above |
  | GPT Image 1 and 1.5 | `1024x1024`, `1536x1024`, `1024x1536` | `low` to `high` |
  | Grok Imagine Image 2.0 | `aspect_ratio` and `resolution` (`1k`, or `2k` above 1024 px) instead of `size`; no 4K | `low`, `medium` |
  | Grok Imagine Image Quality | Same as Grok Imagine Image 2.0 | not accepted |
  | Workers AI `@cf/` models | Lucid Origin up to 2500 px per edge (the default becomes 2496x2496), Phoenix 1.0 up to 2048, FLUX.1 schnell fixed; JPEG output | diffusion steps |

  Larger requests are scaled down to the model's edge and pixel limits; shapes a model
  lacks snap to its closest one. OpenAI calls outputs above 2560x1440 experimental.
- `n` from 1 to 10 sends one request per image, up to four at a time, and merges the
  results; `X-MultiLLM-Images-Returned` reports how many succeeded.
- Image requests allow ten minutes per provider, because `max` quality at 4K can take
  several minutes.

### Quality checks

Image generations, `/v1/images/batch` and asynchronous `/v1/images/batches` accept
`quality_check: true` or an object:

```json
{"quality_check": {"judge_model": "free:vision", "min_score": 7, "max_attempts": 2,
                   "criteria": ["The title must be spelled correctly"]}}
```

Clients can instead send `X-MultiLLM-Image-QA: on`. Set `quality_check: false` or
`X-MultiLLM-Image-QA: off` to disable QA; header case and surrounding whitespace
are ignored. The field wins when controls disagree. `min_score` is 0–10;
`max_attempts` is 1–3, including the first image; `criteria` allows five strings of
200 characters each. Batch options can appear at the top level, in `defaults`, or
on an item; item values take precedence. Invalid options are refused before generation.
The gateway removes `quality_check` and the QA header before forwarding upstream.

The default judge is `IMAGE_QA_JUDGE_MODEL`, or `free:vision` when unset. Configure
eligible free vision providers, or set an approved vision chat model explicitly.
The judge uses normal chat routing and failover, with the key's model allowlist,
budget, rate limits and usage ledger. Any `free:*` or `auto:*` judge excludes the
Gemini provider and model IDs containing `gemini` (case-insensitive). Opaque provider
routers (`openrouter/free`, `openrouter/auto`, `orcarouter/free`) are also excluded
because they cannot guarantee that exclusion. Only a concrete Gemini model explicitly
named in the request or `IMAGE_QA_JUDGE_MODEL` may use Gemini. This restriction applies
only during judge dispatch; ordinary chat is unchanged. With no eligible candidate,
QA returns the image with `judge_error`. Each generation and judge call is recorded
separately. Extra takes cost the same as ordinary generation.

Every image receives `quality` with `score`, `passed`, `attempts`, `issues` and
`judge_model`. Quoted text in the original prompt (straight or curly quotes) is
compared with the judge's transcription using normalized Levenshtein similarity;
`text_similarity` is included and limits the final score. A failing image is retried
on the exact provider/model that produced it, with targeted fixes appended to the
original prompt. Empty fixes fall back to joined issues (up to 300 characters);
with no fixes or issues the prompt is unchanged. The best scored image wins; passing images are not retried.
Images run through independent generate/judge/retry pipelines, up to four at once,
with results kept in image-index order. When supplied, the original idempotency key
is retained for image 0's first take; other takes derive distinct, deterministic keys
from the original key, image index and attempt number.
`X-MultiLLM-Image-QA` reports `attempts=<total> best=<score>` on synchronous replies.

Judge failures return an ungraded image with `quality.judge_error`; a failed judge
on a retry keeps the prior best grade and reports `stopped_reason: "judge_error"`. A budget or
allowance refusal stops each affected image's further takes and adds
`quality.stopped_reason`. If admission or generation fails before an image exists,
a partial success includes `errors` entries with the original `index`, `error` and,
when applicable, `stopped_reason`; batch items preserve these entries. If every
image fails to generate, the request
returns the generation error. Images are
judged from their bytes, using a data URL capped at 4 MiB of decoded image data.
Larger images are reduced with Pillow. When reduction fails, owned R2 storage supplies
a signed link and `quality.judge_image_source: "signed_url"`. Provider URL results
are fetched in memory through the SSRF-safe Worker fetch (up to 50 MiB);
only signed-URL fallback requires a storage write. Responses
without a usable score report `best=unknown`. Asynchronous results retain the same
per-image quality metadata. Judge parsing accepts one JSON markdown fence, extra keys,
missing text_accuracy and finite numeric score strings, and truncates bounded text
fields; duplicate keys and content over 8 KiB are rejected. Batch items also run up
to four at a time, each with its own image-pipeline bound. Large QA requests may take substantially longer
than a single image; prefer asynchronous batches for those requests.

### Failover

Any HTTP error from a provider means it delivered no image, so the next candidate runs,
including 5xx errors and content-policy refusals. A request that never connected also
moves on. A timeout or a dropped connection after the request was sent does not: that
generation may already be billed, so the route stops with `504` and
`X-MultiLLM-Transport-Failure: timeout` (or `interrupted`). Chat routes keep their
stricter rule, which only moves on after refusals.

### Edits and reference images

`POST /v1/images/edits` takes OpenAI's multipart form: `image` (or `image[]`, up to 16
PNG, JPEG or WebP files of at most 20 MiB each and 30 MiB together), an optional PNG
`mask` (at most 4 MiB, applied to the first image), `prompt`, `model` (default
`auto:image-edit`), `size`, `quality`, `n`, `background`, `output_format`,
`output_compression`, `input_fidelity` and `response_format`. JSON works too, with the
images as HTTPS or data URLs:

```json
{"model": "auto:image-edit", "prompt": "Put the cat in a spacesuit",
 "images": ["https://example.com/cat.png", {"image_url": "data:image/png;base64,..."}]}
```

The Worker downloads HTTPS images (public hosts only, at most three redirects), so a URL
never reaches the Container's private network. An image stored with `POST /v1/media/uploads`
or generated by the gateway can be sent as `{"file_id": "mu_…"}` (JSON) or the form fields
`image_file_id` and `mask_file_id` ([media storage](media-storage.md#uploading-large-source-images)).

Image and audio upload routes (`/v1/images/edits`, `/v1/images/generations`,
`/v1/audio/transcriptions`, `/v1/media/uploads` and their provider-native forms such as
`/gguu/v1/images/edits`) accept request bodies up to `MEDIA_UPLOAD_MAX_BYTES` (default
48 MiB); other routes keep each provider's body limit (1 MiB unless configured). A `POST /v1/images/generations` body with
`images` is sent the same way: the images become references for the models that accept
them, and other candidates of the route are skipped.

Each provider receives the edit in its own format. OpenAI, AIHubMix, LinkAPI and the image
relays (GGUU's GPT Image group and the others with edits enabled) take OpenAI's form.
xAI takes JSON image URLs, at most three and no mask. Cloudflare's GPT Image models take
up to 16 images (16 MiB in total) and no mask. Settings are translated as for
generation, without `moderation`. A candidate that cannot take the request is skipped
before anything is sent; after that the failover rule above applies.

### Batches

`POST /v1/images/batch` runs different prompts, sizes and models in one call:

```json
{
  "defaults": {"model": "auto:image", "response_format": "url"},
  "items": [
    {"id": "hero", "prompt": "Mountain lake at dawn", "size": "3840x2160"},
    {"id": "icon", "prompt": "Flat lake icon", "size": "1024x1024", "n": 2}
  ]
}
```

Items inherit `defaults` and default to `auto:image`. A batch takes up to 16 items and
returns up to 32 images with `response_format: "url"`, or 8 with base64. Up to four
images generate at a time, each through its route's failover. The reply lists every item
with `status` (`succeeded` or `failed`), its `images` or `error`, and the model that
served it, plus a `summary`. A batch counts as one request against rate limits. For up to
500 items, or to avoid holding the connection open, use the asynchronous
`POST /v1/images/batches` ([media storage](media-storage.md#asynchronous-image-batches)).

## Video

Video is asynchronous:

1. `POST /v1/videos` with `prompt` and optionally `model` (default `auto:video`),
   `seconds` (1 to 20, default 8), `aspect_ratio` (`16:9`, `9:16`, `1:1`), `resolution`
   (`720p` or `1080p`, default `1080p`), `image_url` (https or a PNG, JPEG or WebP data URL)
   and `generate_audio` (default true). The reply is a job with a `video_…` ID. An
   optional `webhook_url` is called when the job ends
   ([webhooks](media-storage.md#webhooks)).
2. `GET /v1/videos/{id}` returns `queued`, `in_progress`, `completed` or `failed`, and a
   `content_url` once completed.
3. `GET /v1/videos/{id}/content` streams the MP4.

The route falls back only while creating the job, under the image rule above. Each
provider receives its nearest supported settings: Veo lengths are 4, 6 or 8 seconds,
Sora 4, 8 or 12 at 1280x720 (Sora 2 Pro at 1792x1024 for 1080p), and Grok up to 15.
Veo through the Gemini API takes still images only as data URLs. Cloudflare's Veo
returns the finished clip when the create request ends, so that request can take
several minutes.

Job IDs are signed with `FLASK_SECRET_KEY` (or `JWT_SECRET`) and name the provider job
and the key's user. The Container keeps no job state, so jobs survive restarts, and
another key gets `404`. Without either secret, jobs last only until the Container
restarts.

## Embeddings, speech and transcription

`POST /v1/embeddings`, `POST /v1/audio/speech` and `POST /v1/audio/transcriptions` take
the OpenAI bodies and run on an automatic route (the default when `model` is omitted)
or on an explicit `provider:model`. They need the `embeddings` or `audio` scope and count
against the normal rate limits.

| Route | Candidates in order |
| --- | --- |
| `auto:embed` | `openai-grant:text-embedding-3-small`, `openai:text-embedding-3-small`, `nanogpt:text-embedding-3-small` |
| `auto:tts` | `smallest:lightning_v3.1_pro`, `gemini:gemini-3.8-flash-lite-tts`, `gemini:gemini-3.8-flash-tts`, `openai:gpt-4o-mini-tts`, `cloudflare:@cf/deepgram/aura-2-en` |
| `auto:tts-narration` | `gemini:gemini-3.8-flash-tts`, `gemini:gemini-3.8-flash-lite-tts`, `smallest:lightning_v3.1_pro`, `openai:gpt-4o-mini-tts` |
| `auto:stt` | `gemini:gemini-3.5-transcribe`, `openai:gpt-4o-mini-transcribe`, `nanogpt:gpt-4o-mini-transcribe`, `together:openai/whisper-large-v3`, `cloudflare:@cf/openai/whisper-large-v3-turbo` |

`auto:tts` starts with smallest.ai Lightning v3.1 Pro (`SMALLEST_API_KEY`, grant voice
credits): it returns MP3, WAV or PCM in about 0.6 s, reads 31 languages with
`language: auto`, and maps OpenAI voice names to its `meher` voice; any Waves catalog voice
ID or cloned `voice_…` ID passes through, and `instructions` are dropped. It returns no
opus, aac or flac, so those formats skip it. When its credits run out the 4xx refusal moves
the route on. Otherwise speech and transcription run on Gemini, so they draw on the Google
AI credits of the project behind `GEMINI_API_KEY`. Gemini 3.8 Flash-Lite TTS is the fast default,
Gemini 3.8 Flash TTS (the first `auto:tts-narration` candidate) has the highest fidelity
for long narration, and both detect the language of the text (Hindi included).
Gemini 3.5 Transcribe detects 85+ languages and code-switching. Aura speaks English
only, so `auto:tts` skips it for text in another script.

`auto:embed` serves one model from three keys, because vectors from different models
cannot be compared; pin a model for anything you store. `openai-grant` is a second OpenAI
key (`OPENAI_GRANT_API_KEY`) whose project serves only `gpt-5-nano`,
`text-embedding-3-small` and `text-embedding-ada-002`, so it goes first and the paid
`openai` key takes over when it is refused. Explicit models may use
OpenAI, NanoGPT (pay-as-you-go), NavyAI and Together for all three operations, Gemini
for all three (`gemini:gemini-embedding-001`, any `gemini:…-tts` and `gemini:…-transcribe`
model), and Workers AI through the `AI` binding: `@cf/baai/bge-m3`,
`@cf/baai/bge-large-en-v1.5` and `@cf/baai/bge-base-en-v1.5` for text embeddings (no
`dimensions` or base64), `@cf/deepgram/aura-2-en` for English speech (OpenAI voices
become `luna`) and `@cf/openai/whisper-large-v3-turbo` for audio up to 8 MiB.

- Embeddings: `input` is a string, up to 2,048 strings or token arrays, with optional
  `dimensions`, `encoding_format` (`float` or `base64`) and `user`.
- Speech: `input` up to 4,096 characters, `voice` (default `Kore` on Gemini and `alloy`
  elsewhere), `response_format` (`mp3`, `opus`, `aac`, `flac`, `wav` or `pcm`), `speed`
  and `instructions`. The reply is audio.
- Transcription: multipart with one `file` (up to 25 MiB), optional `language`,
  `prompt`, `temperature` and `response_format` (`json` or `text`).

These calls are cheap but billable, so a route moves on only after a refusal that
proves no work was done (`400`, `401`, `402`, `403`, `404`, `409`, `413`, `415`, `422`,
`429`, an open circuit, or a connection that never opened). A `5xx`, timeout or dropped
connection stops the route.

The [intelligence gateway](intelligence-gateway.md#audio-and-embeddings) keeps its own
path: requests from intelligence principals, and requests naming exactly the model the
enabled policy pins for the operation, use its pinned, accounted handling. When the
policy cannot be read, an explicit `provider:model` stays on that path and fails closed;
`auto:` routes never consult the policy.

### Gemini speech and transcription

Gemini runs through its native `generateContent` API with the `x-goog-api-key` header.
The OpenAI fields are translated:

- `input` is spoken verbatim. `instructions` and `speed` become the turn's delivery
  style (`speech_metadata.style`); Gemini has no numeric speed, so `speed` 1.08 or more
  asks for a slightly faster pace, 1.3 or more for a rapid one, and 0.93 or less for a
  slower one. Inline tags such as `<short pause>` in `input` work as Gemini documents.
- `voice` takes a Gemini prebuilt voice (`Kore`, `Charon`, `Puck`, `Aoede`, `Sulafat`
  and the other 25, any case) or a custom `voice_…` ID. OpenAI voice names, which Gemini
  does not have, use `Kore`.
- Gemini returns 24 kHz 16-bit PCM. The gateway sends it back as `wav`, `pcm` or `mp3`
  (encoded with LAME at 96 kbps); `opus`, `aac` and `flac` requests skip Gemini.
- Transcription sends the audio inline, so files above 14 MiB skip Gemini. `language`
  (`hi`, `en` or a BCP-47 locale such as `hi-IN`) becomes a language hint, and `prompt`
  is read as a comma- or line-separated vocabulary list. `temperature` is ignored.
- A prompt Gemini blocks before generating anything moves the route on; a reply with no
  audio or text stops it with `502`, because it may be billed.

## Storyboard narration

`POST /v1/audio/narration` turns a storyboard into one speech file per shot, each
timed to its shot. It needs the `audio` scope and counts as one request against rate
limits; budgets reserve one unit per shot.

```json
{
  "model": "auto:tts-narration",
  "voice": "Charon",
  "instructions": "Warm, unhurried documentary narrator",
  "shots": [
    {"id": "s01", "input": "हर कहानी एक छोटे से सपने से शुरू होती है।", "seconds": 4.5},
    {"id": "s02", "input": "और यह सपना था, आसमान को छूने का।", "start": 4.5, "end": 9.0},
    {"id": "s03", "input": "<short pause> फिर एक दिन, सब बदल गया।", "seconds": 5, "instructions": "Hushed"}
  ]
}
```

- Shots: up to 64, each with `input` (up to 4,096 characters; 60,000 in total), an
  optional unique `id`, a length as `seconds` or as `start` and `end`, and optional
  `voice` and `instructions` that override the request's. A shot without `start`
  begins where the previous one ends. A shot without a length is generated untimed.
- One voice carries the narration. On an `auto:` route the first shot that succeeds
  fixes the model, and every other shot uses that model; a shot that model rate-limits
  waits (up to 20 seconds, twice) and tries it again instead of switching voice. Shots
  run four at a time.
- Each take is measured. A take longer than its shot is retaken once, faster, up to
  `max_speed` (1 to 1.5, default 1.2; `1` turns retakes off). Speech is never cut: a take
  that still overruns is returned with `fits: false` and `overrun_seconds`, so shorten
  that line or lengthen the shot. With `pad` (default true) shorter takes get trailing
  silence up to the shot length, so each file placed at its shot's `start` lines up
  with the cut.
- `response_format` is `wav` (default; 24 kHz mono, exact length) or `mp3`. `speed`
  (0.25 to 4, default 1) sets the starting pace.

The reply lists every shot with `status`, `model`, `start`, `end`, `speech_seconds`
(the voice alone), `audio_seconds` (the file), `fits`, `speed`, `takes`, and the file:
a signed `url` and `file_id` when media storage is bound, otherwise `b64_audio`
(at most 48 MiB of audio per reply). A failed shot has `error` with the provider's
status; send it again with `model` set to the reply's `model` to keep the same voice.
`summary` counts shots, failures and overruns and gives the narration's total length.

## Cloudflare AI

`wrangler.jsonc` binds `AI`. The Worker exposes it to the Container as
`http://ai.internal`, so no Cloudflare token reaches the Container. Third-party models
(`openai/gpt-image-*`, `google/veo-3.1`) run through AI Gateway (the gateway named by the
optional `AI_GATEWAY_ID` Worker variable, default `default`) with Unified Billing and
zero data retention; they need AI Gateway credits. `@cf/` models run on Workers AI.
Cloudflare candidates are skipped when the binding is absent.

## Checking providers

- `GET /v1/media/providers` lists every media route with its `kind` (`image`,
  `image_edit`, `video`, `embeddings`, `speech` or `transcriptions`) and its candidates
  with `available` (credential or binding present, model enabled, operation supported),
  the provider circuit state and its last status. `storage`, `batches` and `webhooks`
  report whether those bindings are present. It never generates anything.
- `POST /v1/media/probe` with `{"route": "auto:image"}` needs an admin key. It generates
  one 1024x1024 `low` quality image on each available candidate, one at a time, and
  reports `status`, `seconds`, `error` and the `working` list. Expect to spend about
  $0.01 to $0.04 per candidate. Videos are not probed because each clip costs dollars;
  test them with one `POST /v1/videos`.
