from fastapi.testclient import TestClient
from demo_app.main import app

client = TestClient(app)

def test_products_should_not_500():
    """BUG-01: should fail initially due to KeyError"""
    response = client.get("/products")
    assert response.status_code == 200

def test_order_with_invalid_product_should_not_crash():
    """BUG-02: should fail initially due to missing validation"""
    response = client.post("/orders", params={"product_id": 9999, "quantity": 1})
    assert response.status_code in (400, 404)  # not 500

def test_missing_order_should_return_404():
    """BUG-03: should fail initially due to missing null check"""
    response = client.get("/orders/9999")
    assert response.status_code == 404

def test_report_includes_all_orders():
    """BUG-04: should fail initially due to off-by-one"""
    response = client.get("/report")
    assert response.status_code == 200
    # additional assertion added once seed orders exist

def test_health_check_has_timeout(monkeypatch):
    """BUG-05: should fail initially because httpx.get is called without a timeout"""
    captured_kwargs = {}

    class _DummyResponse:
        status_code = 200

    def _fake_get(url, **kwargs):
        captured_kwargs.update(kwargs)
        return _DummyResponse()

    monkeypatch.setattr("demo_app.main.httpx.get", _fake_get)
    response = client.get("/health-check")
    assert response.status_code == 200
    assert captured_kwargs.get("timeout") is not None
