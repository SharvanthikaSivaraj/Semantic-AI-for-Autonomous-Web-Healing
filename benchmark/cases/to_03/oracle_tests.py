from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_oracle_upstream_timeout(monkeypatch):
    seen = {}
    class R:
        status_code = 200
    def fake_get(url, **kw):
        seen.update(kw)
        return R()
    monkeypatch.setattr("app.requests.get", fake_get)
    assert client.get("/upstream").status_code == 200
    assert seen.get("timeout") is not None
