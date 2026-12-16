from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_oracle_webhook_timeout(monkeypatch):
    seen = {}
    class R:
        status_code = 200
    def fake_post(url, **kw):
        seen.update(kw)
        return R()
    monkeypatch.setattr("app.httpx.post", fake_post)
    assert client.post("/webhook").status_code == 200
    assert seen.get("timeout") is not None
