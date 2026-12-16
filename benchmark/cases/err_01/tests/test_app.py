from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_bad_json_returns_400():
    assert client.get("/decode", params={"raw": "{bad"}).status_code == 400
