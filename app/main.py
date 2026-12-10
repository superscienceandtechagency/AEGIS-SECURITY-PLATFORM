from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from jose import JWTError, jwt
from passlib.context import CryptContext
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import Base, engine, get_db
from app.intelligence import calculate_risk, normalize_severity
from app.models import Asset, Finding, Organization


settings = get_settings()
password_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")
admin_password_hash = password_context.hash(settings.admin_password)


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
    finally:
        db.close()
    yield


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


def create_access_token(subject: str) -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes=settings.access_token_expire_minutes)
    payload = {"sub": subject, "exp": expire, "organization": "local-org"}
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def require_user(authorization: Annotated[str | None, Header()] = None) -> dict[str, str]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    token = authorization.removeprefix("Bearer ").strip()
    try:
        payload = jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
    except JWTError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid access token") from exc
    subject = payload.get("sub")
    organization = payload.get("organization")
    if not subject or organization != "local-org":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid access token")
    return {"subject": subject, "organization": organization}


@app.get("/health/live")
def liveness() -> dict[str, str]:
    return {"status": "alive"}


@app.get("/health/ready")
def readiness(db: Annotated[Session, Depends(get_db)]) -> dict[str, str]:
    db.execute(select(1))
    return {"status": "ready"}


@app.post("/api/v1/auth/login", response_model=TokenResponse)
def login(payload: LoginRequest) -> TokenResponse:
    if payload.email != settings.admin_email or not password_context.verify(
        payload.password,
        admin_password_hash,
    ):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    return TokenResponse(access_token=create_access_token(payload.email))


@app.get("/api/v1/auth/me")
def auth_me(user: Annotated[dict[str, str], Depends(require_user)]) -> dict[str, str]:
    return {"email": user["subject"], "organization": user["organization"]}


@app.get("/api/v1/assets")
def list_assets(
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[dict[str, str], Depends(require_user)],
) -> dict[str, object]:
    rows = db.scalars(
        select(Asset).where(Asset.organization_id == user["organization"]).order_by(Asset.created_at)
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
    return {"items": items, "total": len(items), "limit": 100, "offset": 0}


@app.post("/api/v1/assets", status_code=status.HTTP_201_CREATED)
def create_asset(
    payload: AssetCreate,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[dict[str, str], Depends(require_user)],
) -> dict[str, object]:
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
    return {
        "id": row.id,
        "name": row.name,
        "kind": row.kind,
        "hostname": row.hostname,
        "ip_address": row.ip_address,
    }


@app.get("/api/v1/findings")
def list_findings(
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[dict[str, str], Depends(require_user)],
) -> dict[str, object]:
    rows = db.scalars(
        select(Finding).where(Finding.organization_id == user["organization"]).order_by(Finding.created_at)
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
        }
        for row in rows
    ]
    return {"items": items, "total": len(items), "limit": 100, "offset": 0}


@app.post("/api/v1/findings", status_code=status.HTTP_201_CREATED)
def create_finding(
    payload: FindingCreate,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[dict[str, str], Depends(require_user)],
) -> dict[str, object]:
    severity = normalize_severity(payload.severity)
    row = Finding(
        organization_id=user["organization"],
        title=payload.title,
        severity=severity,
        source=payload.source,
        source_identifier=payload.source_identifier,
        evidence=payload.evidence,
        risk_score=calculate_risk(severity=severity),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return {
        "id": row.id,
        "title": row.title,
        "severity": row.severity,
        "source": row.source,
        "source_identifier": row.source_identifier,
        "risk_score": row.risk_score,
        "status": row.status,
    }
