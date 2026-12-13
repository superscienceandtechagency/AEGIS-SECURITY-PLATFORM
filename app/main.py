import csv
import io
import json
import os
import time
import uuid
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Annotated

import jwt
from fastapi import (
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    status,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from jwt import InvalidTokenError as JWTError
from passlib.context import CryptContext
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import Base, SessionLocal, engine, get_db
from app.integrations import NucleiAdapter
from app.intelligence import calculate_risk, normalize_severity
from app.models import (
    Asset,
    AuditEvent,
    Finding,
    Organization,
    OrganizationMembership,
    Report,
    RevokedSession,
    Role,
    ScanJob,
    SecurityEvent,
    User,
)
from app.scan_worker import ScanWorker

settings = get_settings()
nuclei_adapter = NucleiAdapter(
    binary=settings.nuclei_bin,
    allowed_hosts={"127.0.0.1", "localhost"},
    timeout_seconds=settings.nuclei_timeout_seconds,
)
scan_worker = ScanWorker(SessionLocal, nuclei_adapter)
password_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")
login_attempts: dict[str, list[float]] = {}
revoked_session_ids: set[str] = set()

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "organization_admin": {"*", "users.manage"},
    "security_analyst": {
        "assets.read", "assets.write", "findings.read", "findings.write",
        "scans.read", "scans.write", "reports.read", "reports.write",
        "audit.read", "integrations.read", "integrations.write",
    },
    "scan_operator": {"assets.read", "findings.read", "scans.read", "scans.write", "integrations.read"},
    "auditor": {"assets.read", "findings.read", "scans.read", "reports.read", "audit.read", "integrations.read"},
}


def reset_login_attempts() -> None:
    login_attempts.clear()
    revoked_session_ids.clear()


def is_login_limited(client_ip: str) -> bool:
    now = time.monotonic()
    attempts = [timestamp for timestamp in login_attempts.get(client_ip, []) if now - timestamp < 900]
    if len(attempts) >= 5:
        login_attempts[client_ip] = attempts
        return True
    attempts.append(now)
    login_attempts[client_ip] = attempts
    return False


@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(bind=engine)
    db_generator = get_db()
    db = next(db_generator)
    try:
        existing = db.scalar(select(Organization).where(Organization.id == "local-org"))
        if existing is None:
            db.add(Organization(id="local-org", name="Local Organization"))
            db.commit()
        roles = {
            "organization_admin": "Full organization administration",
            "security_analyst": "Security operations analysis",
            "scan_operator": "Approved scan operations",
            "auditor": "Read-only audit and reporting",
        }
        for name, description in roles.items():
            if db.scalar(select(Role).where(Role.name == name)) is None:
                db.add(Role(name=name, description=description))
        db.commit()
        if settings.admin_email and settings.admin_password:
            user = db.scalar(select(User).where(User.email == settings.admin_email))
            if user is None:
                user = User(
                    email=settings.admin_email,
                    password_hash=password_context.hash(settings.admin_password),
                    active=True,
                )
                db.add(user)
                db.commit()
                db.refresh(user)
            membership = db.scalar(
                select(OrganizationMembership).where(
                    OrganizationMembership.organization_id == "local-org",
                    OrganizationMembership.user_id == user.id,
                )
            )
            if membership is None:
                db.add(
                    OrganizationMembership(
                        organization_id="local-org",
                        user_id=user.id,
                        role="organization_admin",
                    )
                )
                db.commit()
    finally:
        db.close()
    scan_worker.start()
    try:
        yield
    finally:
        scan_worker.stop()


app = FastAPI(
    title="AEGIS Security Platform",
    version="0.1.0",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin.strip() for origin in settings.cors_origins.split(",")],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; connect-src 'self' http://127.0.0.1:8000 http://localhost:8000"
    return response


class LoginRequest(BaseModel):
    email: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class AssetCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    kind: str = Field(min_length=1, max_length=50)
    hostname: str | None = Field(default=None, max_length=255)
    ip_address: str | None = Field(default=None, max_length=45)


class FindingCreate(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    severity: str = Field(min_length=1, max_length=30)
    source: str = Field(min_length=1, max_length=100)
    source_identifier: str = Field(min_length=1, max_length=300)
    evidence: str | None = None
    asset_id: str | None = Field(default=None, max_length=36)


class AssetUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    kind: str | None = Field(default=None, min_length=1, max_length=50)
    hostname: str | None = Field(default=None, max_length=255)
    ip_address: str | None = Field(default=None, max_length=45)
    status: str | None = Field(default=None, max_length=30)


class FindingUpdate(BaseModel):
    status: str = Field(min_length=1, max_length=30)


class ScanCreate(BaseModel):
    target: str = Field(min_length=1, max_length=2048)
    engine: str = Field(min_length=1, max_length=50)
    approved: bool = False


class ReportCreate(BaseModel):
    title: str = Field(min_length=1, max_length=300)


class UserCreate(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=12, max_length=128)
    role: str


def create_access_token(subject: str, organization: str = "local-org", role: str = "organization_admin") -> str:
    expire = datetime.now(UTC) + timedelta(minutes=settings.access_token_expire_minutes)
    payload = {
        "sub": subject,
        "exp": expire,
        "organization": organization,
        "role": role,
        "jti": str(uuid.uuid4()),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def require_user(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    authorization: Annotated[str | None, Header()] = None,
) -> dict[str, str]:
    token = None
    if authorization and authorization.startswith("Bearer "):
        token = authorization.removeprefix("Bearer ").strip()
    if token is None:
        token = request.cookies.get("aegis_session")
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    try:
        payload = jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
    except JWTError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid access token") from exc
    subject = payload.get("sub")
    organization = payload.get("organization")
    session_id = payload.get("jti")
    if not subject or not organization:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid access token")
    if not session_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid access token")
    if db.scalar(select(RevokedSession).where(RevokedSession.jti == session_id)) is not None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid access token")
    account = db.scalar(select(User).where(User.email == subject, User.active.is_(True)))
    if account is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid access token")
    membership = db.scalar(
        select(OrganizationMembership).where(
            OrganizationMembership.user_id == account.id,
            OrganizationMembership.organization_id == organization,
        )
    )
    if membership is None or membership.role not in ROLE_PERMISSIONS:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid access token")
    return {"subject": subject, "organization": organization, "role": membership.role}


def require_permission(user: dict[str, str], permission: str) -> None:
    permissions = ROLE_PERMISSIONS.get(user["role"], set())
    if "*" not in permissions and permission not in permissions:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")


def record_audit(
    db: Session,
    *,
    organization_id: str,
    actor: str,
    action: str,
    target_type: str | None = None,
    target_id: str | None = None,
) -> None:
    db.add(
        AuditEvent(
            organization_id=organization_id,
            actor=actor,
            action=action,
            target_type=target_type,
            target_id=target_id,
        )
    )


@app.get("/health/live")
def liveness() -> dict[str, str]:
    return {"status": "alive"}


@app.get("/health/ready")
def readiness(db: Annotated[Session, Depends(get_db)]) -> dict[str, str]:
    db.execute(select(1))
    return {"status": "ready"}


@app.post("/api/v1/auth/login", response_model=TokenResponse)
def login(request: Request, payload: LoginRequest, response: Response, db: Annotated[Session, Depends(get_db)]) -> TokenResponse:
    client_ip = request.client.host if request.client else "unknown"
    if is_login_limited(client_ip):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts",
        )
    user = db.scalar(select(User).where(User.email == payload.email, User.active.is_(True)))
    if user is not None:
        authenticated = password_context.verify(payload.password, user.password_hash)
        membership = db.scalar(
            select(OrganizationMembership).where(
                OrganizationMembership.user_id == user.id,
                OrganizationMembership.organization_id == "local-org",
            )
        )
        organization = "local-org"
        role = membership.role if membership is not None else None
    else:
        authenticated = (
            settings.app_env == "testing"
            and settings.admin_email == payload.email
            and settings.admin_password is not None
            and password_context.verify(payload.password, password_context.hash(settings.admin_password))
        )
        organization = "local-org"
        role = "organization_admin"
    if not authenticated or role not in ROLE_PERMISSIONS:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    login_attempts.pop(client_ip, None)
    token = create_access_token(payload.email, organization, role)
    response.set_cookie(
        "aegis_session",
        token,
        httponly=True,
        secure=settings.app_env == "production",
        samesite="strict",
        max_age=settings.access_token_expire_minutes * 60,
        path="/",
    )
    response.headers["Cache-Control"] = "no-store"
    return TokenResponse(access_token=token)


@app.post("/api/v1/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    request: Request,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[dict[str, str], Depends(require_user)],
    authorization: Annotated[str | None, Header()] = None,
) -> Response:
    token = (
        authorization.removeprefix("Bearer ").strip()
        if authorization and authorization.startswith("Bearer ")
        else request.cookies.get("aegis_session")
    )
    if token:
        try:
            payload = jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
            session_id = payload.get("jti")
            if session_id:
                expires = datetime.fromtimestamp(payload["exp"], UTC)
                db.merge(RevokedSession(jti=session_id, expires_at=expires))
                db.commit()
        except JWTError:
            pass
    response.delete_cookie("aegis_session", path="/")
    response.headers["Cache-Control"] = "no-store"
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@app.post("/api/v1/auth/refresh")
def refresh_session(
    request: Request,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[dict[str, str], Depends(require_user)],
) -> TokenResponse:
    old_token = request.cookies.get("aegis_session")
    if not old_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    try:
        old_payload = jwt.decode(old_token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
    except JWTError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid access token") from exc
    old_session_id = old_payload.get("jti")
    if not old_session_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid access token")
    if db.scalar(select(RevokedSession).where(RevokedSession.jti == old_session_id)) is not None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid access token")
    db.merge(
        RevokedSession(
            jti=old_session_id,
            expires_at=datetime.fromtimestamp(old_payload["exp"], UTC),
        )
    )
    db.commit()
    token = create_access_token(user["subject"], user["organization"], user["role"])
    response.set_cookie(
        "aegis_session",
        token,
        httponly=True,
        secure=settings.app_env == "production",
        samesite="strict",
        max_age=settings.access_token_expire_minutes * 60,
        path="/",
    )
    response.headers["Cache-Control"] = "no-store"
    return TokenResponse(access_token=token)


@app.get("/api/v1/auth/me")
def auth_me(user: Annotated[dict[str, str], Depends(require_user)]) -> dict[str, str]:
    return {"email": user["subject"], "organization": user["organization"], "role": user["role"]}


@app.get("/api/v1/roles")
def list_roles(
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[dict[str, str], Depends(require_user)],
) -> dict[str, object]:
    require_permission(user, "users.manage")
    rows = db.scalars(select(Role).order_by(Role.name)).all()
    items = [{"name": row.name, "description": row.description} for row in rows]
    return {"items": items, "total": len(items), "limit": 100, "offset": 0}


@app.get("/api/v1/users")
def list_users(
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[dict[str, str], Depends(require_user)],
) -> dict[str, object]:
    require_permission(user, "users.manage")
    rows = db.execute(
        select(User, OrganizationMembership)
        .join(OrganizationMembership, OrganizationMembership.user_id == User.id)
        .where(OrganizationMembership.organization_id == user["organization"])
        .order_by(User.email)
    ).all()
    items = [
        {"id": account.id, "email": account.email, "active": account.active, "role": membership.role}
        for account, membership in rows
    ]
    return {"items": items, "total": len(items), "limit": 100, "offset": 0}


@app.post("/api/v1/users", status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreate,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[dict[str, str], Depends(require_user)],
) -> dict[str, object]:
    require_permission(user, "users.manage")
    if payload.role not in ROLE_PERMISSIONS:
        raise HTTPException(status_code=400, detail="Invalid role")
    if "@" not in payload.email or "." not in payload.email.rsplit("@", 1)[-1]:
        raise HTTPException(status_code=400, detail="Invalid email")
    if db.scalar(select(User).where(User.email == payload.email)) is not None:
        raise HTTPException(status_code=409, detail="User already exists")
    account = User(
        email=payload.email,
        password_hash=password_context.hash(payload.password),
        active=True,
    )
    db.add(account)
    db.commit()
    db.refresh(account)
    db.add(
        OrganizationMembership(
            organization_id=user["organization"],
            user_id=account.id,
            role=payload.role,
        )
    )
    record_audit(
        db,
        organization_id=user["organization"],
        actor=user["subject"],
        action="user.created",
        target_type="user",
        target_id=account.id,
    )
    db.commit()
    return {"id": account.id, "email": account.email, "active": account.active, "role": payload.role}


@app.get("/api/v1/assets")
def list_assets(
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[dict[str, str], Depends(require_user)],
    search: str | None = None,
    status: str | None = None,
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> dict[str, object]:
    require_permission(user, "assets.read")
    statement = select(Asset).where(Asset.organization_id == user["organization"])
    if search:
        statement = statement.where(
            Asset.name.ilike(f"%{search}%")
            | Asset.hostname.ilike(f"%{search}%")
        )
    if status:
        statement = statement.where(Asset.status == status)
    total = db.scalar(
        select(func.count()).select_from(statement.subquery())
    ) or 0
    rows = db.scalars(
        statement.order_by(Asset.created_at.desc()).limit(limit).offset(offset)
    ).all()
    items = [
        {
            "id": row.id,
            "name": row.name,
            "kind": row.kind,
            "hostname": row.hostname,
            "ip_address": row.ip_address,
        }
        for row in rows
    ]
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@app.post("/api/v1/assets", status_code=status.HTTP_201_CREATED)
def create_asset(
    payload: AssetCreate,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[dict[str, str], Depends(require_user)],
) -> dict[str, object]:
    require_permission(user, "assets.write")
    row = Asset(
        organization_id=user["organization"],
        name=payload.name,
        kind=payload.kind,
        hostname=payload.hostname,
        ip_address=payload.ip_address,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    record_audit(
        db,
        organization_id=user["organization"],
        actor=user["subject"],
        action="asset.created",
        target_type="asset",
        target_id=row.id,
    )
    db.commit()
    return {
        "id": row.id,
        "name": row.name,
        "kind": row.kind,
        "hostname": row.hostname,
        "ip_address": row.ip_address,
    }


@app.get("/api/v1/assets/{asset_id}")
def get_asset(
    asset_id: str,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[dict[str, str], Depends(require_user)],
) -> dict[str, object]:
    require_permission(user, "assets.read")
    row = db.scalar(
        select(Asset).where(
            Asset.id == asset_id,
            Asset.organization_id == user["organization"],
        )
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    return {
        "id": row.id,
        "name": row.name,
        "kind": row.kind,
        "hostname": row.hostname,
        "ip_address": row.ip_address,
        "status": row.status,
    }


@app.patch("/api/v1/assets/{asset_id}")
def update_asset(
    asset_id: str,
    payload: AssetUpdate,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[dict[str, str], Depends(require_user)],
) -> dict[str, object]:
    require_permission(user, "assets.write")
    row = db.scalar(
        select(Asset).where(
            Asset.id == asset_id,
            Asset.organization_id == user["organization"],
        )
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    for field, value in payload.model_dump(exclude_unset=True).items():
        setattr(row, field, value)
    db.commit()
    db.refresh(row)
    record_audit(
        db,
        organization_id=user["organization"],
        actor=user["subject"],
        action="asset.updated",
        target_type="asset",
        target_id=row.id,
    )
    db.commit()
    return {
        "id": row.id,
        "name": row.name,
        "kind": row.kind,
        "hostname": row.hostname,
        "ip_address": row.ip_address,
        "status": row.status,
    }


@app.delete("/api/v1/assets/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_asset(
    asset_id: str,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[dict[str, str], Depends(require_user)],
) -> None:
    require_permission(user, "assets.write")
    row = db.scalar(
        select(Asset).where(
            Asset.id == asset_id,
            Asset.organization_id == user["organization"],
        )
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    record_audit(
        db,
        organization_id=user["organization"],
        actor=user["subject"],
        action="asset.deleted",
        target_type="asset",
        target_id=row.id,
    )
    db.delete(row)
    db.commit()


@app.get("/api/v1/findings")
def list_findings(
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[dict[str, str], Depends(require_user)],
    severity: str | None = None,
    status: str | None = None,
    source: str | None = None,
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> dict[str, object]:
    require_permission(user, "findings.read")
    statement = select(Finding).where(Finding.organization_id == user["organization"])
    if severity:
        statement = statement.where(Finding.severity == severity)
    if status:
        statement = statement.where(Finding.status == status)
    if source:
        statement = statement.where(Finding.source == source)
    total = db.scalar(
        select(func.count()).select_from(statement.subquery())
    ) or 0
    rows = db.scalars(
        statement.order_by(Finding.created_at.desc()).limit(limit).offset(offset)
    ).all()
    items = [
        {
            "id": row.id,
            "title": row.title,
            "severity": row.severity,
            "source": row.source,
            "source_identifier": row.source_identifier,
            "risk_score": row.risk_score,
            "status": row.status,
            "asset_id": row.asset_id,
        }
        for row in rows
    ]
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@app.post("/api/v1/findings", status_code=status.HTTP_201_CREATED)
def create_finding(
    payload: FindingCreate,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[dict[str, str], Depends(require_user)],
) -> dict[str, object]:
    require_permission(user, "findings.write")
    existing = db.scalar(
        select(Finding).where(
            Finding.organization_id == user["organization"],
            Finding.source == payload.source,
            Finding.source_identifier == payload.source_identifier,
        )
    )
    if existing is not None:
        raise HTTPException(status_code=409, detail="Duplicate finding")
    if payload.asset_id:
        asset = db.scalar(
            select(Asset).where(
                Asset.id == payload.asset_id,
                Asset.organization_id == user["organization"],
            )
        )
        if asset is None:
            raise HTTPException(status_code=404, detail="Associated asset not found")
    severity = normalize_severity(payload.severity)
    row = Finding(
        organization_id=user["organization"],
        title=payload.title,
        severity=severity,
        source=payload.source,
        source_identifier=payload.source_identifier,
        evidence=payload.evidence,
        asset_id=payload.asset_id,
        risk_score=calculate_risk(severity=severity),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    record_audit(
        db,
        organization_id=user["organization"],
        actor=user["subject"],
        action="finding.created",
        target_type="finding",
        target_id=row.id,
    )
    db.commit()
    return {
        "id": row.id,
        "title": row.title,
        "severity": row.severity,
        "source": row.source,
        "source_identifier": row.source_identifier,
        "risk_score": row.risk_score,
        "status": row.status,
        "asset_id": row.asset_id,
    }


@app.patch("/api/v1/findings/{finding_id}")
def update_finding(
    finding_id: str,
    payload: FindingUpdate,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[dict[str, str], Depends(require_user)],
) -> dict[str, object]:
    require_permission(user, "findings.write")
    row = db.scalar(
        select(Finding).where(
            Finding.id == finding_id,
            Finding.organization_id == user["organization"],
        )
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    row.status = payload.status
    db.commit()
    db.refresh(row)
    record_audit(
        db,
        organization_id=user["organization"],
        actor=user["subject"],
        action="finding.status.updated",
        target_type="finding",
        target_id=row.id,
    )
    db.commit()
    return {
        "id": row.id,
        "title": row.title,
        "severity": row.severity,
        "source": row.source,
        "source_identifier": row.source_identifier,
        "risk_score": row.risk_score,
        "status": row.status,
    }


@app.get("/api/v1/scans")
def list_scans(
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[dict[str, str], Depends(require_user)],
) -> dict[str, object]:
    require_permission(user, "scans.read")
    rows = db.scalars(
        select(ScanJob).where(ScanJob.organization_id == user["organization"]).order_by(ScanJob.created_at)
    ).all()
    items = [
        {
            "id": row.id,
            "target": row.target,
            "status": row.status,
            "approved": row.approved,
            "findings": json.loads(row.results_json or "[]"),
            "error_reason": row.error_reason,
            "created_at": row.created_at,
        }
        for row in rows
    ]
    return {"items": items, "total": len(items), "limit": 100, "offset": 0}


@app.post("/api/v1/scans", status_code=status.HTTP_201_CREATED)
def create_scan(
    payload: ScanCreate,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[dict[str, str], Depends(require_user)],
) -> dict[str, object]:
    require_permission(user, "scans.write")
    if payload.engine != "nuclei":
        raise HTTPException(status_code=400, detail="Unsupported scan engine")
    if not payload.approved:
        raise HTTPException(status_code=400, detail="Explicit target approval is required")
    if not nuclei_adapter.validate_scope(payload.target):
        raise HTTPException(status_code=400, detail="Target is outside the approved scope")

    row = ScanJob(
        organization_id=user["organization"],
        target=payload.target,
        approved=True,
        status="queued",
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    record_audit(
        db,
        organization_id=user["organization"],
        actor=user["subject"],
        action="scan.created",
        target_type="scan",
        target_id=row.id,
    )
    db.commit()
    return {"id": row.id, "target": row.target, "status": row.status, "approved": row.approved}


@app.post("/api/v1/scans/{scan_id}/cancel")
def cancel_scan(
    scan_id: str,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[dict[str, str], Depends(require_user)],
) -> dict[str, object]:
    require_permission(user, "scans.write")
    row = db.scalar(
        select(ScanJob).where(
            ScanJob.id == scan_id,
            ScanJob.organization_id == user["organization"],
        )
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    if row.status in {"completed", "failed", "cancelled"}:
        raise HTTPException(status_code=400, detail=f"Scan cannot be cancelled from {row.status}")
    if not scan_worker.cancel(scan_id, user["organization"]):
        db.refresh(row)
        raise HTTPException(status_code=400, detail=f"Scan cannot be cancelled from {row.status}")
    record_audit(
        db,
        organization_id=user["organization"],
        actor=user["subject"],
        action="scan.cancelled",
        target_type="scan",
        target_id=row.id,
    )
    db.commit()
    return {"id": row.id, "target": row.target, "status": "cancelled", "approved": row.approved}


@app.get("/api/v1/audit")
def list_audit(
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[dict[str, str], Depends(require_user)],
) -> dict[str, object]:
    require_permission(user, "audit.read")
    rows = db.scalars(
        select(AuditEvent).where(AuditEvent.organization_id == user["organization"]).order_by(AuditEvent.created_at.desc())
    ).all()
    items = [
        {
            "id": row.id,
            "actor": row.actor,
            "action": row.action,
            "target_type": row.target_type,
            "target_id": row.target_id,
            "result": row.result,
            "created_at": row.created_at,
        }
        for row in rows
    ]
    return {"items": items, "total": len(items), "limit": 100, "offset": 0}


@app.post("/api/v1/reports", status_code=status.HTTP_201_CREATED)
def create_report(
    payload: ReportCreate,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[dict[str, str], Depends(require_user)],
) -> dict[str, object]:
    require_permission(user, "reports.write")
    asset_count = len(db.scalars(
        select(Asset).where(Asset.organization_id == user["organization"])
    ).all())
    finding_count = len(db.scalars(
        select(Finding).where(Finding.organization_id == user["organization"])
    ).all())
    row = Report(
        organization_id=user["organization"],
        title=payload.title,
        asset_count=asset_count,
        finding_count=finding_count,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    record_audit(
        db,
        organization_id=user["organization"],
        actor=user["subject"],
        action="report.created",
        target_type="report",
        target_id=row.id,
    )
    db.commit()
    return {
        "id": row.id,
        "title": row.title,
        "asset_count": row.asset_count,
        "finding_count": row.finding_count,
    }


@app.get("/api/v1/reports")
def list_reports(
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[dict[str, str], Depends(require_user)],
) -> dict[str, object]:
    require_permission(user, "reports.read")
    rows = db.scalars(
        select(Report).where(Report.organization_id == user["organization"]).order_by(Report.created_at.desc())
    ).all()
    items = [
        {
            "id": row.id,
            "title": row.title,
            "asset_count": row.asset_count,
            "finding_count": row.finding_count,
            "created_at": row.created_at,
        }
        for row in rows
    ]
    return {"items": items, "total": len(items), "limit": 100, "offset": 0}


@app.get("/api/v1/reports/{report_id}/export")
def export_report(
    report_id: str,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[dict[str, str], Depends(require_user)],
) -> StreamingResponse:
    require_permission(user, "reports.read")
    row = db.scalar(
        select(Report).where(
            Report.id == report_id,
            Report.organization_id == user["organization"],
        )
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Report not found")

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["title", "asset_count", "finding_count", "created_at"])
    writer.writerow([row.title, row.asset_count, row.finding_count, row.created_at.isoformat()])
    buffer.seek(0)
    return StreamingResponse(
        iter([buffer.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="aegis-report-{row.id}.csv"'},
    )


@app.get("/api/v1/events")
def list_events(
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[dict[str, str], Depends(require_user)],
) -> dict[str, object]:
    require_permission(user, "assets.read")
    rows = db.scalars(
        select(SecurityEvent).where(SecurityEvent.organization_id == user["organization"]).order_by(SecurityEvent.created_at.desc())
    ).all()
    items = [
        {
            "id": row.id,
            "title": row.title,
            "severity": row.severity,
            "source": row.source,
            "created_at": row.created_at,
        }
        for row in rows
    ]
    return {"items": items, "total": len(items), "limit": 100, "offset": 0}


@app.get("/api/v1/integrations")
def integration_status(
    user: Annotated[dict[str, str], Depends(require_user)],
) -> dict[str, object]:
    require_permission(user, "integrations.read")
    nuclei_version = nuclei_adapter.version()
    wazuh_url = os.getenv("WAZUH_BASE_URL")
    return {
        "items": [
            {
                "name": "Wazuh",
                "status": "configured" if wazuh_url else "not_configured",
                "base_url": wazuh_url if wazuh_url else None,
                "diagnostic": "Wazuh API configuration is present." if wazuh_url else "WAZUH_BASE_URL is not configured.",
            },
            {
                "name": "Nuclei",
                "status": "available" if nuclei_version else "missing",
                "binary": settings.nuclei_bin if nuclei_version else None,
                "version": nuclei_version,
                "diagnostic": "Nuclei binary detected." if nuclei_version else "Nuclei binary is unavailable.",
            },
        ],
        "total": 2,
        "limit": 100,
        "offset": 0,
    }
