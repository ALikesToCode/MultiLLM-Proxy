import os
import re
from datetime import timedelta

from env_loader import load_runtime_env
from providers.aihubmix import (
    AIHUBMIX_PRIMARY_BASE_URL,
    AIHUBMIX_SECONDARY_BASE_URL,
    trusted_aihubmix_origin,
)
from providers.cline_pass import CLINE_API_BASE_URL
from providers.codex_everywhere import codex_everywhere_base_urls
from providers.image_relays import image_relay_base_urls
from providers.local_inference import local_inference_base_urls
from providers.coralbricks import CORALBRICKS_API_BASE_URL
from providers.nanogpt import nanogpt_text_base_url
from providers.openai_grant import OPENAI_GRANT_API_BASE_URL
from providers.smallest import SMALLEST_API_BASE_URL
from providers.spur import SPUR_API_BASE_URL


load_runtime_env()


def load_numbered_env_values(base_name: str) -> list[str]:
    """Load BASE_NAME plus BASE_NAME_1, BASE_NAME_2, ... in numeric order."""
    values = []
    direct_value = os.environ.get(base_name)
    if direct_value:
        values.append(direct_value)

    numbered_values = []
    pattern = re.compile(rf"^{re.escape(base_name)}_(\d+)$")
    for key, value in os.environ.items():
        match = pattern.match(key)
        if match and value:
            numbered_values.append((int(match.group(1)), value))

    values.extend(value for _, value in sorted(numbered_values))
    return values


def load_bounded_env_integer(
    name: str,
    default: int,
    minimum: int,
    maximum: int,
) -> int:
    try:
        value = int(os.environ.get(name, str(default)))
    except ValueError:
        return default
    return min(maximum, max(minimum, value))


def load_env_boolean(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def load_env_choice(
    name: str,
    default: str,
    choices: set[str],
) -> str:
    value = os.environ.get(name, default).strip().lower()
    return value if value in choices else default


class Config:
    GEMINI_DATA_TIER = os.environ.get("GEMINI_DATA_TIER", "free").strip().lower()
    FREE_ROUTE_EXTRA_PROVIDERS = os.environ.get('FREE_ROUTE_EXTRA_PROVIDERS', '')
    FREE_ROUTE_WORKERSAI_ACCOUNT_ID = os.environ.get('FREE_ROUTE_WORKERSAI_ACCOUNT_ID', '')
    FREE_ROUTE_FREE_TIER_PROVIDERS = os.environ.get('FREE_ROUTE_FREE_TIER_PROVIDERS', '')
    FREE_ROUTE_PROVIDER_ORDER = os.environ.get('FREE_ROUTE_PROVIDER_ORDER', '')
    PROJECT_ID = os.environ.get('PROJECT_ID')
    GOOGLE_APPLICATION_CREDENTIALS = os.environ.get('GOOGLE_APPLICATION_CREDENTIALS')
    LOCATION = os.environ.get('LOCATION')
    ENDPOINT = os.environ.get('GOOGLE_ENDPOINT')
    NANOGPT_BATCH_BASE_URL = os.environ.get(
        'NANOGPT_BATCH_BASE_URL',
        'https://api.nano-gpt.com/api/v1',
    )
    NANOGPT_ORIGIN_URL = os.environ.get(
        'NANOGPT_ORIGIN_URL',
        'https://nano-gpt.com',
    )
    NANOGPT_BILLING_MODE = load_env_choice(
        'NANOGPT_BILLING_MODE',
        'subscription',
        {'standard', 'subscription'},
    )
    NANOGPT_STANDARD_BASE_URL = os.environ.get(
        'NANOGPT_BASE_URL',
        'https://nano-gpt.com/api',
    )
    NANOGPT_SUBSCRIPTION_BASE_URL = os.environ.get(
        'NANOGPT_SUBSCRIPTION_BASE_URL',
        'https://nano-gpt.com/api/subscription',
    )
    # NanoGPT picks a provider from a `:fast` / `:throughput` / `:latency`
    # model suffix. Those routes bypass subscription coverage and bill
    # pay-as-you-go plus a provider-selection markup, so leave this empty to
    # stay on the subscription endpoint.
    NANOGPT_SPEED_ROUTING = load_env_choice(
        'NANOGPT_SPEED_ROUTING',
        '',
        {'', 'fast', 'latency', 'throughput'},
    )
    # After a 402 the suffix is dropped for this long, so an unfunded account
    # degrades to subscription instead of 402ing every request.
    NANOGPT_SPEED_ROUTING_COOLDOWN_SECONDS = load_bounded_env_integer(
        'NANOGPT_SPEED_ROUTING_COOLDOWN_SECONDS', 900, 30, 86400
    )
    NANOGPT_TEXT_BASE_URL = nanogpt_text_base_url(
        NANOGPT_STANDARD_BASE_URL,
        NANOGPT_SUBSCRIPTION_BASE_URL,
        NANOGPT_BILLING_MODE,
        NANOGPT_SPEED_ROUTING,
    )
    NANOGPT_KEY_CHECK_TIMEOUT_SECONDS = load_bounded_env_integer(
        'NANOGPT_KEY_CHECK_TIMEOUT_SECONDS', 5, 1, 30
    )
    NANOGPT_KEY_CHECK_TTL_SECONDS = load_bounded_env_integer(
        'NANOGPT_KEY_CHECK_TTL_SECONDS', 300, 1, 3600
    )
    NANOGPT_KEY_CHECK_EVERY_REQUESTS = load_bounded_env_integer(
        'NANOGPT_KEY_CHECK_EVERY_REQUESTS', 50, 1, 100000
    )
    NANOGPT_KEY_REJECTED_COOLDOWN_SECONDS = load_bounded_env_integer(
        'NANOGPT_KEY_REJECTED_COOLDOWN_SECONDS', 60, 1, 3600
    )
    TOOL_CALL_REPAIR_DEFAULT = os.environ.get('TOOL_CALL_REPAIR_DEFAULT', 'repair')
    PROMPT_CACHE_ENABLED = load_env_boolean('PROMPT_CACHE_ENABLED', True)
    PROMPT_CACHE_MIN_TOKENS = load_bounded_env_integer(
        'PROMPT_CACHE_MIN_TOKENS', 1024, 1, 1000000
    )
    # Every provider's live model catalog refreshes in the background, so the global
    # model list stays current without an operator refresh (services/provider_catalog_refresh.py).
    PROVIDER_CATALOG_AUTO_REFRESH = load_env_boolean('PROVIDER_CATALOG_AUTO_REFRESH', True)
    PROVIDER_CATALOG_REFRESH_SECONDS = load_bounded_env_integer(
        'PROVIDER_CATALOG_REFRESH_SECONDS', 1800, 300, 86400
    )
    PROVIDER_CATALOG_COLD_WAIT_SECONDS = load_bounded_env_integer(
        'PROVIDER_CATALOG_COLD_WAIT_SECONDS', 10, 0, 60
    )
    PROVIDER_USAGE_CACHE_TTL_SECONDS = load_bounded_env_integer(
        'PROVIDER_USAGE_CACHE_TTL_SECONDS', 60, 5, 3600
    )
    PROVIDER_USAGE_TIMEOUT_SECONDS = load_bounded_env_integer(
        'PROVIDER_USAGE_TIMEOUT_SECONDS', 8, 1, 30
    )
    AIHUBMIX_BASE_URL = trusted_aihubmix_origin(
        os.environ.get('AIHUBMIX_BASE_URL'),
        AIHUBMIX_PRIMARY_BASE_URL,
    )
    AIHUBMIX_BACKUP_BASE_URL = trusted_aihubmix_origin(
        os.environ.get(
            'AIHUBMIX_BACKUP_BASE_URL',
            os.environ.get('AIHUBMIX_PREFERRED_BASE_URL'),
        ),
        AIHUBMIX_SECONDARY_BASE_URL,
    )
    DEFAULT_PORT = 1400
    DEFAULT_HOST = '0.0.0.0'  # Listen on all interfaces
    REQUEST_TIMEOUT = 30
    TOKEN_REFRESH_BUFFER = timedelta(minutes=5)
    TOKEN_LIFETIME = timedelta(hours=1)
    
    # Get host and port from environment or use defaults
    SERVER_HOST = os.environ.get('SERVER_HOST', DEFAULT_HOST)
    SERVER_PORT = int(os.environ.get('SERVER_PORT', DEFAULT_PORT))
    
    # Construct the base URL
    SERVER_BASE_URL = f"http://{SERVER_HOST}:{SERVER_PORT}"

    OPENCODE_ZEN_BASE_URL = os.environ.get(
        'OPENCODE_ZEN_BASE_URL',
        'https://opencode.ai/zen/v1',
    )

    API_BASE_URLS = {
        'openai': 'https://api.openai.com',
        'openai-grant': OPENAI_GRANT_API_BASE_URL,
        'smallest': SMALLEST_API_BASE_URL,
        'anthropic': 'https://api.anthropic.com',
        'cerebras': 'https://api.cerebras.ai',
        'googleai': f'https://{ENDPOINT}/v1/projects/{PROJECT_ID}/locations/{LOCATION}/endpoints/openapi',
        'xai': 'https://api.x.ai',
        'groq': 'https://api.groq.com',
        'together': 'https://api.together.xyz',
        'azure': 'https://models.inference.ai.azure.com',
        'scaleway': 'https://api.scaleway.ai/672113a8-636a-4c18-8096-b0e7d4a4f6be/v1',
        'hyperbolic': 'https://api.hyperbolic.xyz/v1',
        'sambanova': 'https://api.sambanova.ai/v1',
        'openrouter': 'https://openrouter.ai/api/v1',
        'opencode': os.environ.get(
            'OPENCODE_GO_BASE_URL',
            os.environ.get(
                'OPENCODE_BASE_URL',
                'https://opencode.ai/zen/go/v1',
            ),
        ),
        'mimo': 'https://token-plan-sgp.xiaomimimo.com/v1',
        'nanogpt': NANOGPT_TEXT_BASE_URL,
        'navyai': os.environ.get('NAVYAI_BASE_URL', 'https://api.navy'),
        'linkapi': os.environ.get(
            'LINKAPI_BASE_URL',
            'https://hk.linkapi.ai',
        ),
        'aihubmix': AIHUBMIX_BASE_URL,
        'codex-easy': 'https://codex-easy.ai',
        'kimi-code': 'https://api.kimi.com/coding/v1',
        'cline-pass': CLINE_API_BASE_URL,
        'spur': SPUR_API_BASE_URL,
        'coralbricks': CORALBRICKS_API_BASE_URL,
        'palm': 'https://generativelanguage.googleapis.com/v1beta',
        'nineteen': 'https://api.nineteen.ai',
        'chutes': 'https://llm.chutes.ai',
        'gemini': 'https://generativelanguage.googleapis.com/v1beta',
        'gemma': 'https://generativelanguage.googleapis.com/v1beta',
        **codex_everywhere_base_urls(),
        **image_relay_base_urls(),
        **local_inference_base_urls(),
    }
    
    # Provider-specific timeouts (connect_timeout, read_timeout)
    API_TIMEOUTS = {
        'openai': (5, 60),
        'openai-grant': (5, 60),
        'smallest': (5, 120),
        'anthropic': (5, 600),
        'cerebras': (5, 60),
        'googleai': (10, 120),  # Google AI can be slow to respond
        'xai': (5, 60),
        'groq': (5, 120),
        'together': (5, 120),  # Together AI can take longer for larger models
        'azure': (10, 120),
        'scaleway': (5, 60),
        'hyperbolic': (5, 60),
        'sambanova': (5, 120),  # SambaNova can take longer for larger models
        'openrouter': (5, 120),  # OpenRouter can take longer as it routes to various providers
        'opencode': (5, 120),  # OpenCode routes to hosted models over an OpenAI-compatible endpoint
        'mimo': (5, 300),  # MiMo Token Plan supports long-context agent requests
        'nanogpt': (5, 600),  # NanoGPT supports long-running research and media operations
        'navyai': (5, 660),  # NavyAI video jobs can run for up to ten minutes
        'linkapi': (5, 600),  # LinkAPI supports long-running native agent requests
        'aihubmix': (5, 600),  # Image generation and editing can be long-running
        'codex-easy': (5, 600),  # Codex Easy supports long-running Responses API agent requests
        'kimi-code': (5, 600),  # Kimi Code supports long-running agent and tool requests
        'cline-pass': (5, 600),  # ClinePass serves long-running coding-agent requests
        'coralbricks': (5, 600),  # Value requests may queue for 2 minutes before the first token
        'spur': (5, 600),  # SPUR's GLM-5.3 serves 1M-token agent contexts
        'palm': (10, 120),  # PaLM API can be slow to respond
        'nineteen': (5, 120),
        'chutes': (5, 120),  # Chutes API can take longer for larger models
        'gemini': (10, 120),  # Gemini API can be slow to respond
        'gemma': (10, 120),  # Gemma API can be slow to respond
        'default': (5, 60),
        # Codex Everywhere pools serve long-running Codex and Claude agent requests.
        **{
            provider: (5, 600)
            for provider in (*codex_everywhere_base_urls(), *image_relay_base_urls())
        },
    }
    
    # Provider-specific request retry settings
    API_RETRIES = {
        'openai': {'max_retries': 3, 'backoff_factor': 1},
        'openai-grant': {'max_retries': 3, 'backoff_factor': 1},
        'smallest': {'max_retries': 3, 'backoff_factor': 1},
        'cerebras': {'max_retries': 3, 'backoff_factor': 1},
        'googleai': {'max_retries': 5, 'backoff_factor': 2},  # More retries for Google AI
        'xai': {'max_retries': 3, 'backoff_factor': 1},
        'groq': {'max_retries': 3, 'backoff_factor': 1},
        'together': {'max_retries': 3, 'backoff_factor': 1},
        'azure': {'max_retries': 3, 'backoff_factor': 1},
        'scaleway': {'max_retries': 3, 'backoff_factor': 1},
        'hyperbolic': {'max_retries': 3, 'backoff_factor': 1},
        'sambanova': {'max_retries': 3, 'backoff_factor': 1},
        'openrouter': {'max_retries': 3, 'backoff_factor': 1},
        'opencode': {'max_retries': 3, 'backoff_factor': 1},
        'mimo': {'max_retries': 3, 'backoff_factor': 1},
        'nanogpt': {'max_retries': 3, 'backoff_factor': 1},
        'navyai': {'max_retries': 3, 'backoff_factor': 1},
        'cline-pass': {'max_retries': 3, 'backoff_factor': 1},
        'spur': {'max_retries': 3, 'backoff_factor': 1},
        'coralbricks': {'max_retries': 3, 'backoff_factor': 1},
        'palm': {'max_retries': 5, 'backoff_factor': 2},  # More retries for PaLM API
        'nineteen': {'max_retries': 3, 'backoff_factor': 1},
        'chutes': {'max_retries': 3, 'backoff_factor': 1},
        'gemini': {'max_retries': 5, 'backoff_factor': 2},  # More retries for Gemini API
        'gemma': {'max_retries': 5, 'backoff_factor': 2},  # More retries for Gemma API
        'default': {'max_retries': 3, 'backoff_factor': 1}
    }
    
    UNSUPPORTED_PARAMS = {
        'cerebras': ['frequency_penalty', 'presence_penalty', 'logit_bias'],
        'groq': ['logit_bias', 'logprobs', 'top_logprobs'],  # Parameters not supported by Groq
        'together': ['logit_bias'],  # Parameters not supported by Together AI
        'azure': ['logit_bias'],  # Parameters not supported by Azure
        'scaleway': ['logit_bias', 'frequency_penalty', 'presence_penalty'],  # Parameters not supported by Scaleway
        'hyperbolic': ['logit_bias'],  # Parameters not supported by Hyperbolic
        'sambanova': ['logit_bias', 'frequency_penalty', 'presence_penalty'],  # Parameters not supported by SambaNova
        'openrouter': ['logit_bias'],  # Parameters not supported by OpenRouter
        'palm': ['logit_bias', 'frequency_penalty', 'presence_penalty'],  # Parameters not supported by PaLM API
        'chutes': ['logit_bias'],  # Parameters not supported by Chutes
        'gemini': ['logit_bias', 'frequency_penalty', 'presence_penalty'],  # Parameters not supported by Gemini
        'gemma': ['logit_bias', 'frequency_penalty', 'presence_penalty']  # Parameters not supported by Gemma
    }

    # Groq specific settings
    GROQ_TOKEN_LIMIT = 6000  # Tokens per minute per API key
    GROQ_API_KEYS = load_numbered_env_values('GROQ_API_KEY')
    
    # Available Groq models
    GROQ_MODELS = [
        'llama3-groq-70b-8192-tool-use-preview',
        'gemma2-9b-it',
        'llama3-8b-8192',
        'llama-3.2-90b-vision-preview',
        'llama3-70b-8192',
        'llama-3.2-11b-vision-preview',
        'llama-3.2-11b-text-preview',
        'whisper-large-v3-turbo',
        'llava-v1.5-7b-4096-preview',
        'llama-3.1-70b-versatile',
        'llama-3.2-3b-preview',
        'whisper-large-v3',
        'llama-guard-3-8b',
        'mixtral-8x7b-32768',
        'gemma-7b-it',
        'distil-whisper-large-v3-en',
        'llama-3.2-1b-preview',
        'llama-3.2-90b-text-preview',
        'llama3-groq-8b-8192-tool-use-preview',
        'llama-3.1-8b-instant'
    ]
    
    # Together AI models
    TOGETHER_MODELS = [
        'meta-llama/Meta-Llama-3.1-8B-Instruct-Turbo',
        'meta-llama/Meta-Llama-3.1-70B-Instruct-Turbo',
        'mistralai/Mixtral-8x7B-Instruct-v0.1',
        'mistralai/Mistral-7B-Instruct-v0.2',
        'NousResearch/Nous-Hermes-2-Yi-34B',
        'openchat/openchat-3.5-1210'
    ]
    
    # Chutes AI models
    CHUTES_MODELS = [
        'deepseek-ai/DeepSeek-V3'
    ]
    
    # Gemini models
    GEMINI_MODELS = [
        'gemini-3.8-flash',
        'gemini-3.7-flash',
        'gemini-3.6-flash',
        'gemini-3.5-flash',
        'gemini-3.5-flash-lite',
        'gemini-3.1-pro-preview',
        'gemini-3.1-pro-preview-customtools',
        'gemini-3-flash-preview',
        'gemini-3.1-flash-lite',
        'gemini-2.5-pro',
        'gemini-2.5-flash',
        'gemini-2.5-flash-lite'
    ]
    
    # Gemma models
    GEMMA_MODELS = [
        'gemma-4-26b-a4b-it',
        'gemma-4-31b-it'
    ]
    
    # Groq supported parameters and their defaults
    GROQ_PARAMS = {
        'frequency_penalty': {'type': 'number', 'default': 0, 'min': -2.0, 'max': 2.0},
        'presence_penalty': {'type': 'number', 'default': 0, 'min': -2.0, 'max': 2.0},
        'max_tokens': {'type': 'integer', 'default': None},
        'n': {'type': 'integer', 'default': 1, 'max': 1},  # Only n=1 is supported
        'temperature': {'type': 'number', 'default': 1, 'min': 0, 'max': 2},
        'top_p': {'type': 'number', 'default': 1, 'min': 0, 'max': 1},
        'stream': {'type': 'boolean', 'default': False},
        'stop': {'type': ['string', 'array'], 'default': None, 'max_sequences': 4}
    }

class DevelopmentConfig(Config):
    DEBUG = True
    
class ProductionConfig(Config):
    DEBUG = False 
