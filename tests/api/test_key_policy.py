"""Audit V2 blocker 4: placeholder and weak keys must be refused (service) or treated as unavailable (LLM)."""
import logging
from pathlib import Path
import re
import secrets

from fastapi.testclient import TestClient
import pytest

from service.diagnosis.gemini_provider import GeminiProvider
from service.diagnosis.groq_provider import GroqProvider
from service.diagnosis.llm_provider import DiagnosisService
from service.detection.incident import AnomalyType, Incident, Severity
from service.key_policy import GENERATE_CMD, llm_key_problem, service_api_key_problem
from service.main import create_app

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _start(tmp_path: Path, monkeypatch, key: str) -> str:
    monkeypatch.setenv("SERVICE_API_KEY", key)
    app = create_app(db_path=tmp_path / f"k{secrets.token_hex(4)}.db", enable_watcher=False)
    with pytest.raises(RuntimeError) as exc:
        with TestClient(app):
            pass
    return str(exc.value)


def test_env_example_placeholder_is_refused_at_startup(tmp_path, monkeypatch, caplog):
    placeholder = "change_me_to_a_random_32_char_secret"  # the value .env.example shipped with
    with caplog.at_level(logging.ERROR):
        msg = _start(tmp_path, monkeypatch, placeholder)
    assert "placeholder" in msg and GENERATE_CMD in msg
    assert placeholder not in msg and placeholder not in caplog.text
    assert GENERATE_CMD in caplog.text


@pytest.mark.parametrize(
    "key",
    [
        "changeme", "CHANGEME", "your_service_api_key", "secret", "Secret", "password",
        "test-service-api-key-123456",
        "your_service_api_key_here_0123456789abcdef",  # placeholder marker inside a long value
        "replace-me-with-a-real-random-key-please",
    ],
)
def test_known_placeholders_are_refused(key):
    assert service_api_key_problem(key) is not None


def test_short_key_is_refused(tmp_path, monkeypatch):
    short = secrets.token_urlsafe(32)[:23]
    assert "too short" in service_api_key_problem(short)
    assert "too short" in _start(tmp_path, monkeypatch, short)


@pytest.mark.parametrize(
    "key",
    ["a" * 40, "ab" * 20, "0123456789" * 3, "abcabcabcabcabcabcabcabcabc", "1111222233334444555566667777"],
)
def test_low_variety_key_is_refused(key):
    assert "variety" in service_api_key_problem(key)


def test_low_variety_and_padded_placeholder_keys_are_refused_at_startup(tmp_path, monkeypatch):
    assert "variety" in _start(tmp_path, monkeypatch, "ab" * 20)
    assert "placeholder" in _start(tmp_path, monkeypatch, "your_service_api_key_here_0123456789abcdef")


def test_generated_keys_are_accepted(tmp_path, monkeypatch):
    for _ in range(50):
        assert service_api_key_problem(secrets.token_urlsafe(32)) is None
        assert service_api_key_problem(secrets.token_hex(24)) is None  # `openssl rand -hex 24`
    monkeypatch.setenv("SERVICE_API_KEY", secrets.token_urlsafe(32))
    with TestClient(create_app(db_path=tmp_path / "ok.db", enable_watcher=False)) as client:
        assert client.get("/health").status_code == 200


_SCANNED = [REPO_ROOT / ".env.example", REPO_ROOT / "README.md", REPO_ROOT / "SECURITY.md"]
_SCANNED += sorted((REPO_ROOT / "docs").glob("*.md")) + sorted((REPO_ROOT / "tests").rglob("*.py"))
_KEY_NAME = r"[A-Z_]*(?:API_KEY|_KEY|TOKEN|SECRET|WEBHOOK_URL)"
_PATTERNS = [
    re.compile(rf"^{_KEY_NAME}=([^\s#$]+)\s*$", re.MULTILINE),  # .env style
    re.compile(rf"setenv\(\s*\"{_KEY_NAME}\",\s*\"([^\"]+)\""),  # monkeypatch.setenv("X_KEY", "...")
    re.compile(rf"\b{_KEY_NAME}\s*=\s*\"([^\"]+)\""),  # TEST_KEY = "..."
    re.compile(r"X-API-Key:\s*([A-Za-z0-9_\-]{6,})"),  # curl -H "X-API-Key: literal"
]


def _key_like_literals() -> list[tuple[str, str]]:
    found = []
    for path in _SCANNED:
        text = path.read_text(encoding="utf-8")
        for pat in _PATTERNS:
            for value in pat.findall(text):
                found.append((str(path.relative_to(REPO_ROOT)), value))
    return found


def test_every_example_key_in_repo_is_refused():
    found = _key_like_literals()
    assert found, "scanner found nothing: patterns are broken"
    accepted = [(f, "<redacted>") for f, v in found if service_api_key_problem(v) is None]
    assert accepted == [], f"key-like literals accepted as SERVICE_API_KEY: {accepted}"
    llm_accepted = [f for f, v in found if llm_key_problem(v) is None]
    assert llm_accepted == [], f"key-like literals accepted as an LLM key in: {llm_accepted}"


def test_env_example_leaves_service_key_blank_with_instructions():
    text = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
    assert re.search(r"^SERVICE_API_KEY=\s*$", text, re.MULTILINE)
    assert "secrets.token_urlsafe(32)" in text


@pytest.mark.parametrize("cls,env", [(GeminiProvider, "GEMINI_API_KEY"), (GroqProvider, "GROQ_API_KEY")])
@pytest.mark.parametrize("value", ["your_gemini_key_here", "your_groq_key_here", "changeme", "short-key"])
def test_placeholder_llm_key_means_provider_unavailable(cls, env, value, caplog):
    with caplog.at_level(logging.WARNING):
        provider = cls(api_key=value)
        assert provider.is_available() is False
        assert provider.is_available() is False
    assert env in caplog.text and "unavailable" in caplog.text
    assert value not in caplog.text
    assert caplog.text.count(env) == 1  # logged once, not on every call


@pytest.mark.parametrize("cls", [GeminiProvider, GroqProvider])
def test_unset_llm_key_is_unavailable_and_real_looking_key_is_available(cls, caplog):
    with caplog.at_level(logging.WARNING):
        assert cls(api_key="").is_available() is False
    assert caplog.text == ""  # not configured is a normal state, not a warning
    assert cls(api_key=secrets.token_urlsafe(30)).is_available() is True


def test_placeholder_llm_keys_never_reach_the_sdk(tmp_path, monkeypatch):
    import service.diagnosis.gemini_provider as gp
    import service.diagnosis.groq_provider as qp

    def _boom(*a, **k):
        raise AssertionError("SDK client constructed with a placeholder key")

    monkeypatch.setattr(gp.genai, "Client", _boom)
    monkeypatch.setattr(qp, "Groq", _boom)
    (tmp_path / "app.py").write_text("def f():\n    return 1\n")
    svc = DiagnosisService(
        [GeminiProvider(api_key="your_gemini_key_here"), GroqProvider(api_key="your_groq_key_here")],
        project_root=tmp_path,
    )
    inc = Incident(route="/f", anomaly_type=AnomalyType.STATIC_SCAN, severity=Severity.HIGH, signature="s",
                   evidence=[{"file": str(tmp_path / "app.py"), "line": 2, "function": "f"}])
    assert svc.diagnose(inc).provider_used == "none"
