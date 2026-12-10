from fastapi.testclient import TestClient

from app.main import app


def test_liveness_endpoint() -> None:
    response = TestClient(app).get("/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "alive"}


def test_openapi_is_available() -> None:
    response = TestClient(app).get("/openapi.json")
    assert response.status_code == 200
    assert response.json()["info"]["title"] == "AEGIS Security Platform"
