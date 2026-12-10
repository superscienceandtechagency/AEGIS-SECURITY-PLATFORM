from fastapi.testclient import TestClient

from app.database import Base, engine
from app.main import app


def setup_function() -> None:
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)


def login(client: TestClient) -> str:
    response = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@local.invalid", "password": "test-password"},
    )
    assert response.status_code == 200
    return response.json()["access_token"]


def test_login_is_rejected_for_wrong_password() -> None:
    response = TestClient(app).post(
        "/api/v1/auth/login",
        json={"email": "admin@local.invalid", "password": "wrong"},
    )
    assert response.status_code == 401


def test_asset_api_requires_authentication() -> None:
    response = TestClient(app).get("/api/v1/assets")
    assert response.status_code == 401


def test_asset_create_and_list_persists_data() -> None:
    client = TestClient(app)
    token = login(client)
    headers = {"Authorization": f"Bearer {token}"}

    created = client.post(
        "/api/v1/assets",
        headers=headers,
        json={"name": "Lab Server", "kind": "server", "hostname": "lab.example"},
    )
    assert created.status_code == 201

    listed = client.get("/api/v1/assets", headers=headers)
    assert listed.status_code == 200
    assert listed.json()["items"][0]["name"] == "Lab Server"


def test_finding_api_normalizes_and_persists_source() -> None:
    client = TestClient(app)
    token = login(client)
    headers = {"Authorization": f"Bearer {token}"}

    response = client.post(
        "/api/v1/findings",
        headers=headers,
        json={
            "title": "Test finding",
            "severity": "high",
            "source": "nuclei",
            "source_identifier": "template:test",
        },
    )
    assert response.status_code == 201
    payload = response.json()
    assert payload["severity"] == "high"
    assert payload["source"] == "nuclei"
