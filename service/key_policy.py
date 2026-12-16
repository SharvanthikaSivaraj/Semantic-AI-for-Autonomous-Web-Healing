"""Reject placeholder and weak secrets at startup. Never logs, returns or echoes a key's value."""
from collections import Counter
import math
from typing import Optional

GENERATE_CMD = 'python -c "import secrets; print(secrets.token_urlsafe(32))"'
MIN_SERVICE_KEY_LEN = 24
MIN_LLM_KEY_LEN = 20

# Every key-like value that appears in .env.example, README, docs or tests, plus obvious strings.
# Compared case-insensitively. tests/api/test_key_policy.py fails if a new example value is added
# to those files without being listed here.
KNOWN_PLACEHOLDERS = frozenset(
    {
        "change_me_to_a_random_32_char_secret",
        "test-service-api-key-123456",
        "your_gemini_key_here",
        "your_groq_key_here",
        "your_discord_webhook_here",
        "secret-gemini-key-for-test",
        "super_secret_env_value_999",
        "topsecret_token_9999",
        "changeme", "change_me", "change-me", "changeit",
        "your_service_api_key", "your_service_api_key_here", "your-service-api-key",
        "your_api_key", "your_api_key_here", "your-api-key", "api_key", "apikey",
        "secret", "mysecret", "supersecret", "password", "passw0rd", "letmein", "admin",
        "test", "testing", "dummy", "example", "placeholder", "default", "none", "null", "xxx",
    }
)
# Substrings that only show up in hand-written placeholders, never in generated keys of this length.
_PLACEHOLDER_MARKERS = (
    "change_me", "changeme", "change-me", "replace_me", "replace-me", "your_", "your-",
    "placeholder", "example", "_here", "<", ">",
)


def _is_placeholder(value: str) -> bool:
    low = value.strip().lower()
    return low in KNOWN_PLACEHOLDERS or any(m in low for m in _PLACEHOLDER_MARKERS)


def _low_variety(value: str) -> bool:
    """Few distinct characters, low per-character entropy, or a short repeated pattern."""
    n = len(value)
    counts = Counter(value)
    entropy = -sum((c / n) * math.log2(c / n) for c in counts.values())
    repeated = any(n % p == 0 and value == value[:p] * (n // p) for p in range(1, n // 2 + 1))
    return len(counts) < 10 or entropy < 3.0 or repeated


def service_api_key_problem(value: Optional[str]) -> Optional[str]:
    """Why SERVICE_API_KEY is unacceptable (without the value), or None if it is acceptable."""
    if not value:
        return "is not set"
    if _is_placeholder(value):
        return "is a known placeholder or example value"
    if len(value) < MIN_SERVICE_KEY_LEN:
        return f"is too short ({len(value)} characters; at least {MIN_SERVICE_KEY_LEN} required)"
    if _low_variety(value):
        return "has too little character variety to be a random secret"
    return None


def service_api_key_error(problem: str) -> str:
    return (
        f"Refusing to start: SERVICE_API_KEY {problem}. Generate a random key with:\n"
        f"    {GENERATE_CMD}\n"
        "and put it in .env as SERVICE_API_KEY=<the generated value>."
    )


def llm_key_problem(value: Optional[str]) -> Optional[str]:
    """Why an LLM API key cannot be real (without the value), or None if it may be real."""
    if not value:
        return "is not set"
    if _is_placeholder(value):
        return "looks like a placeholder"
    if len(value) < MIN_LLM_KEY_LEN:
        return "is too short to be a real key"
    return None
