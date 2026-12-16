from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_oracle_coupon():
    assert client.get("/coupons/SAVE10").json() == {"discount": 10}
    assert client.get("/coupons/NONE").status_code == 404
