from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_oracle_qty():
    assert client.get("/qty", params={"raw": "5"}).json() == {"qty": 5}
    assert client.get("/qty", params={"raw": "abc"}).status_code in (400, 422)
