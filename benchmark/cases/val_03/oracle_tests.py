from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_oracle_divide():
    assert client.get("/divide", params={"a": 10, "b": 2}).json() == {"result": 5.0}
    assert client.get("/divide", params={"a": 10, "b": 0}).status_code in (400, 422)
