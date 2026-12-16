from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_divide_by_zero():
    assert client.get("/divide", params={"a": 10, "b": 0}).status_code in (400, 422)
