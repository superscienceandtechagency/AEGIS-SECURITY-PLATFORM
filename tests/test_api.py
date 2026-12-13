import json
import sys
import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.database import Base, SessionLocal, engine
from app.integrations import NucleiAdapter
from app.main import app, create_access_token, reset_login_attempts
from app.models import Finding, OrganizationMembership, User
from app.scan_worker import ScanWorker


def setup_function() -> None:
    reset_login_attempts()
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    from passlib.context import CryptContext
    from sqlalchemy.orm import Session

    from app.models import Organization, OrganizationMembership, Role, User
    with Session(engine) as db:
        db.add_all([
            Organization(id="local-org", name="Local Organization"),
            Organization(id="org-a", name="Organization A"),
            Organization(id="org-b", name="Organization B"),
            Role(name="organization_admin", description="Full organization administration"),
            Role(name="security_analyst", description="Security operations analysis"),
            Role(name="scan_operator", description="Approved scan operations"),
            Role(name="auditor", description="Read-only audit and reporting"),
        ])
        db.commit()
        password_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")
        user = User(
            id="test-admin",
            email="admin@local.invalid",
            password_hash=password_context.hash("test-password"),
            active=True,
        )
        db.add(user)
        db.commit()
        db.add(
            OrganizationMembership(
                organization_id="local-org",
                user_id="test-admin",
                role="organization_admin",
            )
        )
        db.commit()
        synthetic_memberships = [
            ("admin", "org-a", "organization_admin"),
            ("admin", "local-org", "organization_admin"),
            ("admin-a", "org-a", "organization_admin"),
            ("admin-b", "org-b", "organization_admin"),
            ("scanner", "org-a", "scan_operator"),
            ("auditor", "local-org", "auditor"),
            ("a-admin", "org-a", "organization_admin"),
            ("b-admin", "org-b", "organization_admin"),
            ("reader", "local-org", "auditor"),
            ("scan-admin", "local-org", "organization_admin"),
        ]
        synthetic_users = {}
        for subject, organization_id, role in synthetic_memberships:
            user = synthetic_users.get(subject)
            if user is None:
                user = User(id=f"synthetic-{subject}", email=subject, password_hash="unused", active=True)
                synthetic_users[subject] = user
                db.add(user)
                db.flush()
            db.add(
                OrganizationMembership(
                    organization_id=organization_id,
                    user_id=user.id,
                    role=role,
                )
            )
        db.commit()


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


def test_login_abuse_is_rate_limited() -> None:
    client = TestClient(app)
    for _ in range(6):
        response = client.post(
            "/api/v1/auth/login",
            json={"email": "admin@local.invalid", "password": "wrong"},
        )
    assert response.status_code == 429


def test_asset_api_requires_authentication() -> None:
    response = TestClient(app).get("/api/v1/assets")
    assert response.status_code == 401


def test_security_headers_are_present() -> None:
    response = TestClient(app).get("/health/live")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"


def test_login_sets_http_only_session_cookie() -> None:
    client = TestClient(app)
    response = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@local.invalid", "password": "test-password"},
    )
    assert response.status_code == 200
    cookie = response.cookies.get("aegis_session")
    assert cookie
    assert "HttpOnly" in str(response.headers)
    me = client.get("/api/v1/auth/me")
    assert me.status_code == 200


def test_logout_clears_session_cookie() -> None:
    client = TestClient(app)
    client.post(
        "/api/v1/auth/login",
        json={"email": "admin@local.invalid", "password": "test-password"},
    )
    response = client.post("/api/v1/auth/logout")
    assert response.status_code == 204
    assert client.get("/api/v1/auth/me").status_code == 401


def test_refresh_rotates_session_cookie() -> None:
    client = TestClient(app)
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@local.invalid", "password": "test-password"},
    )
    assert login.status_code == 200
    first_cookie = login.cookies.get("aegis_session")
    refresh = client.post("/api/v1/auth/refresh")
    assert refresh.status_code == 200
    second_cookie = refresh.cookies.get("aegis_session")
    assert second_cookie
    assert second_cookie != first_cookie


def test_logout_revokes_refresh_session() -> None:
    client = TestClient(app)
    client.post(
        "/api/v1/auth/login",
        json={"email": "admin@local.invalid", "password": "test-password"},
    )
    client.post("/api/v1/auth/logout")
    refresh = client.post("/api/v1/auth/refresh")
    assert refresh.status_code == 401


def test_logout_revokes_bearer_token_when_cookie_is_absent() -> None:
    client = TestClient(app)
    cookie_token = login(client)
    bearer_token = create_access_token("admin@local.invalid", "local-org", "organization_admin")
    assert bearer_token != cookie_token

    response = client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {bearer_token}"},
    )

    assert response.status_code == 204
    me = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {bearer_token}"},
    )
    assert me.status_code == 401


def test_access_token_is_rejected_after_user_is_deactivated() -> None:
    client = TestClient(app)
    token = login(client)
    with Session(engine) as db:
        user = db.scalar(select(User).where(User.email == "admin@local.invalid"))
        user.active = False
        db.commit()

    response = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401


def test_access_token_uses_current_membership_role() -> None:
    client = TestClient(app)
    token = login(client)
    with Session(engine) as db:
        membership = db.scalar(
            select(OrganizationMembership).where(
                OrganizationMembership.user_id == "test-admin",
                OrganizationMembership.organization_id == "local-org",
            )
        )
        membership.role = "auditor"
        db.commit()

    response = client.post(
        "/api/v1/users",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "email": "new@local.invalid",
            "password": "ValidPassword123!",
            "role": "auditor",
        },
    )

    assert response.status_code == 403


def test_refresh_is_rejected_after_membership_is_removed() -> None:
    client = TestClient(app)
    login(client)
    with Session(engine) as db:
        membership = db.scalar(
            select(OrganizationMembership).where(
                OrganizationMembership.user_id == "test-admin",
                OrganizationMembership.organization_id == "local-org",
            )
        )
        db.delete(membership)
        db.commit()

    response = client.post("/api/v1/auth/refresh")

    assert response.status_code == 401


def test_settings_require_an_explicit_strong_jwt_secret(monkeypatch) -> None:
    from pydantic import ValidationError

    monkeypatch.delenv("JWT_SECRET", raising=False)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, database_url="sqlite+pysqlite:///:memory:")

    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            database_url="sqlite+pysqlite:///:memory:",
            jwt_secret="replace-with-a-random-secret-at-least-32-bytes",
        )


def test_org_admin_has_asset_permissions() -> None:
    token = create_access_token("admin", "org-a", "organization_admin")
    client = TestClient(app)
    created = client.post(
        "/api/v1/assets",
        headers={"Authorization": f"Bearer {token}"},
        json={"name": "Org A Asset", "kind": "server", "hostname": "orga.local"},
    )
    assert created.status_code == 201
    listed = client.get(
        "/api/v1/assets",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert listed.status_code == 200
    assert any(item["name"] == "Org A Asset" for item in listed.json()["items"])


def test_user_cannot_access_another_org_asset() -> None:
    org_a_token = create_access_token("admin-a", "org-a", "organization_admin")
    org_b_token = create_access_token("admin-b", "org-b", "organization_admin")
    client = TestClient(app)
    created = client.post(
        "/api/v1/assets",
        headers={"Authorization": f"Bearer {org_a_token}"},
        json={"name": "Private Asset", "kind": "server", "hostname": "private.local"},
    )
    asset_id = created.json()["id"]

    cross_org = client.patch(
        f"/api/v1/assets/{asset_id}",
        headers={"Authorization": f"Bearer {org_b_token}"},
        json={"name": "Unauthorized Change"},
    )
    assert cross_org.status_code == 404


def test_scan_operator_is_forbidden_from_asset_mutation() -> None:
    token = create_access_token("scanner", "org-a", "scan_operator")
    client = TestClient(app)
    response = client.post(
        "/api/v1/assets",
        headers={"Authorization": f"Bearer {token}"},
        json={"name": "Forbidden Asset", "kind": "server"},
    )
    assert response.status_code == 403


def test_admin_can_list_roles_and_auditor_cannot_manage_users() -> None:
    admin = create_access_token("admin", "local-org", "organization_admin")
    auditor = create_access_token("auditor", "local-org", "auditor")
    client = TestClient(app)

    roles = client.get("/api/v1/roles", headers={"Authorization": f"Bearer {admin}"})
    assert roles.status_code == 200
    assert {"organization_admin", "security_analyst", "scan_operator", "auditor"} <= {
        role["name"] for role in roles.json()["items"]
    }

    forbidden = client.post(
        "/api/v1/users",
        headers={"Authorization": f"Bearer {auditor}"},
        json={"email": "new@local.invalid", "password": "ValidPassword123!", "role": "auditor"},
    )
    assert forbidden.status_code == 403


def test_admin_can_create_organization_user() -> None:
    admin = create_access_token("admin", "local-org", "organization_admin")
    client = TestClient(app)
    response = client.post(
        "/api/v1/users",
        headers={"Authorization": f"Bearer {admin}"},
        json={
            "email": "analyst@local.invalid",
            "password": "ValidPassword123!",
            "role": "security_analyst",
        },
    )
    assert response.status_code == 201


def test_admin_can_list_organization_users() -> None:
    admin = create_access_token("admin", "local-org", "organization_admin")
    client = TestClient(app)

    response = client.get(
        "/api/v1/users",
        headers={"Authorization": f"Bearer {admin}"},
    )

    assert response.status_code == 200
    items = response.json()["items"]
    assert isinstance(items, list)
    assert all("email" in item and "role" in item for item in items)


def test_cross_tenant_cannot_read_or_cancel_scans_reports_or_audit() -> None:
    org_a = create_access_token("a-admin", "org-a", "organization_admin")
    org_b = create_access_token("b-admin", "org-b", "organization_admin")
    client = TestClient(app)
    headers_a = {"Authorization": f"Bearer {org_a}"}
    headers_b = {"Authorization": f"Bearer {org_b}"}

    scan = client.post(
        "/api/v1/scans",
        headers=headers_a,
        json={"target": "http://127.0.0.1", "engine": "nuclei", "approved": True},
    )
    assert scan.status_code == 201
    scan_id = scan.json()["id"]
    with Session(engine) as db:
        db.add(
            Finding(
                organization_id="org-a",
                scan_job_id=scan_id,
                title="Organization A scan finding",
                severity="high",
                source="nuclei",
                source_identifier="org-a-template",
            )
        )
        db.commit()

    scans_b = client.get("/api/v1/scans", headers=headers_b)
    assert scans_b.status_code == 200
    assert scans_b.json()["items"] == []

    scans_a = client.get("/api/v1/scans", headers=headers_a)
    assert scans_a.status_code == 200
    assert [item["id"] for item in scans_a.json()["items"]] == [scan_id]
    findings_b = client.get("/api/v1/findings", headers=headers_b)
    assert findings_b.status_code == 200
    assert findings_b.json()["items"] == []

    cancelled = client.post(
        f"/api/v1/scans/{scan_id}/cancel",
        headers=headers_b,
    )
    assert cancelled.status_code == 404

    report = client.post(
        "/api/v1/reports",
        headers=headers_a,
        json={"title": "Org A Report"},
    )
    assert report.status_code == 201
    exported = client.get(
        f"/api/v1/reports/{report.json()['id']}/export",
        headers=headers_b,
    )
    assert exported.status_code == 404

    audit = client.get("/api/v1/audit", headers=headers_b)
    assert audit.status_code == 200
    assert all(item["action"] not in {"scan.created", "report.created"} for item in audit.json()["items"])


def test_cross_tenant_cannot_read_or_resolve_finding() -> None:
    org_a = create_access_token("a-admin", "org-a", "organization_admin")
    org_b = create_access_token("b-admin", "org-b", "organization_admin")
    client = TestClient(app)
    finding = client.post(
        "/api/v1/findings",
        headers={"Authorization": f"Bearer {org_a}"},
        json={
            "title": "Org A Finding",
            "severity": "high",
            "source": "nuclei",
            "source_identifier": "org-a-template",
        },
    )
    assert finding.status_code == 201

    updated = client.patch(
        f"/api/v1/findings/{finding.json()['id']}",
        headers={"Authorization": f"Bearer {org_b}"},
        json={"status": "resolved"},
    )
    assert updated.status_code == 404


def test_cors_allows_aegis_frontend_on_port_5174() -> None:
    response = TestClient(app).options(
        "/api/v1/auth/login",
        headers={
            "Origin": "http://127.0.0.1:5174",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://127.0.0.1:5174"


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


def test_asset_list_supports_search_status_and_pagination() -> None:
    client = TestClient(app)
    token = login(client)
    headers = {"Authorization": f"Bearer {token}"}
    client.post("/api/v1/assets", headers=headers, json={"name": "Production Web", "kind": "server"})
    client.post("/api/v1/assets", headers=headers, json={"name": "Lab Workstation", "kind": "workstation"})

    matched = client.get("/api/v1/assets?search=Production&limit=10&offset=0", headers=headers)
    assert matched.status_code == 200
    assert matched.json()["total"] == 1
    assert matched.json()["items"][0]["name"] == "Production Web"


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


def test_asset_detail_update_and_delete() -> None:
    client = TestClient(app)
    token = login(client)
    headers = {"Authorization": f"Bearer {token}"}
    created = client.post(
        "/api/v1/assets",
        headers=headers,
        json={"name": "Patch Test", "kind": "server", "hostname": "patch.local"},
    )
    asset_id = created.json()["id"]

    updated = client.patch(
        f"/api/v1/assets/{asset_id}",
        headers=headers,
        json={"name": "Patched Server", "status": "inactive"},
    )
    assert updated.status_code == 200
    assert updated.json()["name"] == "Patched Server"

    deleted = client.delete(f"/api/v1/assets/{asset_id}", headers=headers)
    assert deleted.status_code == 204


def test_asset_creation_persists_audit_event() -> None:
    client = TestClient(app)
    token = login(client)
    headers = {"Authorization": f"Bearer {token}"}
    created = client.post(
        "/api/v1/assets",
        headers=headers,
        json={"name": "Audited Asset", "kind": "server", "hostname": "audit.local"},
    )
    assert created.status_code == 201
    audit = client.get("/api/v1/audit", headers=headers)
    assert any(item["action"] == "asset.created" for item in audit.json()["items"])


def test_finding_status_can_be_updated_and_audit_persists() -> None:
    client = TestClient(app)
    token = login(client)
    headers = {"Authorization": f"Bearer {token}"}
    finding = client.post(
        "/api/v1/findings",
        headers=headers,
        json={
            "title": "Remediation test",
            "severity": "medium",
            "source": "nuclei",
            "source_identifier": "template:remediation",
        },
    ).json()

    updated = client.patch(
        f"/api/v1/findings/{finding['id']}",
        headers=headers,
        json={"status": "resolved"},
    )
    assert updated.status_code == 200
    assert updated.json()["status"] == "resolved"

    audit = client.get("/api/v1/audit", headers=headers)
    assert audit.status_code == 200
    assert any(item["action"] == "finding.status.updated" for item in audit.json()["items"])


def test_scan_requires_explicit_approval_and_authorized_scope() -> None:
    client = TestClient(app)
    token = login(client)
    headers = {"Authorization": f"Bearer {token}"}

    rejected = client.post(
        "/api/v1/scans",
        headers=headers,
        json={"target": "https://public.example", "engine": "nuclei", "approved": False},
    )
    assert rejected.status_code == 400

    approved = client.post(
        "/api/v1/scans",
        headers=headers,
        json={"target": "http://127.0.0.1", "engine": "nuclei", "approved": True},
    )
    assert approved.status_code == 201
    assert approved.json()["status"] == "queued"
    cancelled = client.post(
        f"/api/v1/scans/{approved.json()['id']}/cancel",
        headers=headers,
    )
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"

    public = client.post(
        "/api/v1/scans",
        headers=headers,
        json={"target": "https://public.example", "engine": "nuclei", "approved": True},
    )
    assert public.status_code == 400


def test_scan_endpoints_require_authentication_and_write_permission() -> None:
    client = TestClient(app)
    guest = TestClient(app)
    scan_id = client.post(
        "/api/v1/scans",
        headers={"Authorization": f"Bearer {login(client)}"},
        json={"target": "http://localhost", "engine": "nuclei", "approved": True},
    ).json()["id"]
    assert guest.get("/api/v1/scans").status_code == 401
    assert guest.post("/api/v1/scans", json={
        "target": "http://localhost",
        "engine": "nuclei",
        "approved": True,
    }).status_code == 401
    assert guest.post(f"/api/v1/scans/{scan_id}/cancel").status_code == 401

    auditor = create_access_token("reader", "local-org", "auditor")
    auditor_headers = {"Authorization": f"Bearer {auditor}"}
    assert client.get("/api/v1/scans", headers=auditor_headers).status_code == 200
    assert client.post(
        "/api/v1/scans",
        headers=auditor_headers,
        json={"target": "http://localhost", "engine": "nuclei", "approved": True},
    ).status_code == 403
    assert client.post(
        f"/api/v1/scans/{scan_id}/cancel",
        headers=auditor_headers,
    ).status_code == 403


def test_scan_creation_runs_nuclei_and_persists_api_results(monkeypatch, tmp_path) -> None:
    import app.main as main_module

    scanner = tmp_path / "fake-nuclei"
    output = json.dumps({
        "info": {"name": "Lifecycle test finding", "severity": "medium"},
        "template-id": "lifecycle-template",
        "host": "http://localhost",
    })
    scanner.write_text(f"#!{sys.executable}\nprint({output!r})\n")
    scanner.chmod(0o700)
    adapter = NucleiAdapter(binary=str(scanner), allowed_hosts={"localhost"})
    monkeypatch.setattr(main_module, "nuclei_adapter", adapter)
    monkeypatch.setattr(main_module, "scan_worker", ScanWorker(SessionLocal, adapter, poll_interval=0.01))
    headers = {
        "Authorization": f"Bearer {create_access_token('scan-admin', 'local-org', 'organization_admin')}",
    }

    with TestClient(app) as client:
        created = client.post(
            "/api/v1/scans",
            headers=headers,
            json={"target": "http://localhost", "engine": "nuclei", "approved": True},
        )
        assert created.status_code == 201
        scan_id = created.json()["id"]
        deadline = time.monotonic() + 5
        scan = None
        while time.monotonic() < deadline:
            response = client.get("/api/v1/scans", headers=headers)
            scan = next(item for item in response.json()["items"] if item["id"] == scan_id)
            if scan["status"] != "queued" and scan["status"] != "running":
                break
            time.sleep(0.01)

        assert scan["status"] == "completed"
        assert scan["findings"][0]["title"] == "Lifecycle test finding"
        persisted = client.get("/api/v1/findings", headers=headers)
        assert any(item["title"] == "Lifecycle test finding" for item in persisted.json()["items"])


def test_report_uses_persisted_counts() -> None:
    client = TestClient(app)
    token = login(client)
    headers = {"Authorization": f"Bearer {token}"}
    report = client.post("/api/v1/reports", headers=headers, json={"title": "Security Summary"})
    assert report.status_code == 201
    payload = report.json()
    assert payload["title"] == "Security Summary"
    assert payload["asset_count"] >= 0
    assert payload["finding_count"] >= 0


def test_report_csv_export_uses_persisted_data() -> None:
    client = TestClient(app)
    token = login(client)
    headers = {"Authorization": f"Bearer {token}"}
    report = client.post(
        "/api/v1/reports",
        headers=headers,
        json={"title": "Exportable Report"},
    ).json()

    exported = client.get(
        f"/api/v1/reports/{report['id']}/export",
        headers=headers,
    )
    assert exported.status_code == 200
    assert exported.headers["content-type"].startswith("text/csv")
    assert "Exportable Report" in exported.text


def test_duplicate_finding_is_rejected() -> None:
    client = TestClient(app)
    token = login(client)
    headers = {"Authorization": f"Bearer {token}"}
    payload = {
        "title": "Duplicate Test",
        "severity": "high",
        "source": "nuclei",
        "source_identifier": "template:duplicate",
    }
    first = client.post("/api/v1/findings", headers=headers, json=payload)
    duplicate = client.post("/api/v1/findings", headers=headers, json=payload)
    assert first.status_code == 201
    assert duplicate.status_code == 409


def test_finding_cannot_attach_another_org_asset() -> None:
    org_a = create_access_token("a-admin", "org-a", "organization_admin")
    org_b = create_access_token("b-admin", "org-b", "organization_admin")
    client = TestClient(app)
    asset = client.post(
        "/api/v1/assets",
        headers={"Authorization": f"Bearer {org_a}"},
        json={"name": "Org A Asset", "kind": "server"},
    )
    finding = client.post(
        "/api/v1/findings",
        headers={"Authorization": f"Bearer {org_b}"},
        json={
            "title": "Cross-tenant association",
            "severity": "medium",
            "source": "nuclei",
            "source_identifier": "template:cross-asset",
            "asset_id": asset.json()["id"],
        },
    )
    assert finding.status_code == 404
