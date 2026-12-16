from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_oracle_decode():
    assert client.get("/decode", params={"raw": "{\"a\": 1}"}).json() == {"data": {"a": 1}}
    assert client.get("/decode", params={"raw": "{bad"}).status_code == 400
