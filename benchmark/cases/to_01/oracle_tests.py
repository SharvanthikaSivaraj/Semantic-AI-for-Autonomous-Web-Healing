from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_oracle_ping_timeout(monkeypatch):
    seen = {}
    class R:
        status_code = 200
    def fake_get(url, **kw):
        seen.update(kw)
        return R()
    monkeypatch.setattr("app.httpx.get", fake_get)
    assert client.get("/ping").status_code == 200
    assert isinstance(seen.get("timeout"), (int, float)) and seen["timeout"] > 0
