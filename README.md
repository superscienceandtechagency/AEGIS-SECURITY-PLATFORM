# AEGIS SECURITY PLATFORM

**Enterprise-oriented security operations and vulnerability management**

AEGIS is a defensive cybersecurity platform for organization-scoped asset visibility, normalized vulnerability findings, explicitly approved scan jobs, operational reporting, integration health, audit history, and tenant administration.

[Documentation](#documentation) · [Architecture](#system-architecture) · [Installation](#installation) · [Testing](#testing-and-verification) · [Project status](#project-status)

<p align="center">
  <img src="docs/screenshots/final/dashboard-desktop.png" alt="AEGIS SECURITY PLATFORM dashboard showing assets, findings, active scans, severity distribution, security events, and integration health" width="100%">
</p>

**Repository status:** implementation is locally verified in source, unit, integration, and browser tests.
**Deployment status:** not production-qualified.
**External integrations:** Wazuh and Nuclei adapters exist; live external verification remains pending.

<p>
  <img alt="Python 3.12" src="https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white">
  <img alt="FastAPI" src="https://img.shields.io/badge/FastAPI-0.167.0-009688?logo=fastapi&logoColor=white">
  <img alt="React" src="https://img.shields.io/badge/React-19.3.1-61DAFB?logo=react&logoColor=0A1929">
  <img alt="TypeScript" src="https://img.shields.io/badge/TypeScript-7.0.2-3178C6?logo=typescript&logoColor=white">
  <img alt="PostgreSQL" src="https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white">
  <img alt="Docker Compose" src="https://img.shields.io/badge/Docker%20Compose-Independent%20Stack-2496ED?logo=docker&logoColor=white">
</p>

## Contents

- [Project overview](#project-overview)
- [Platform screenshot showcase](#platform-screenshot-showcase)
- [Features and capabilities](#features-and-capabilities)
- [System architecture](#system-architecture)
- [Backend and frontend architecture](#backend-and-frontend-architecture)
- [Authentication and authorization](#authentication-and-authorization)
- [Organization and tenant isolation](#organization-and-tenant-isolation)
- [Asset and finding management](#asset-and-finding-management)
- [Scan execution lifecycle](#scan-execution-lifecycle)
- [Database and migrations](#database-and-migrations)
- [API documentation](#api-documentation)
- [Security controls](#security-controls)
- [Technology stack](#technology-stack)
- [Docker architecture](#docker-architecture)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Local development commands](#local-development-commands)
- [Testing and verification](#testing-and-verification)
- [Wazuh and Nuclei integration status](#wazuh-and-nuclei-integration-status)
- [Project status and known limitations](#project-status-and-known-limitations)
- [Repository structure](#repository-structure)
- [Documentation](#documentation)
- [Contribution and Git workflow](#contribution-and-git-workflow)
- [License](#license)

---

## Project overview

AEGIS centralizes defensive security operations around organization-owned data.

The platform combines:

- asset inventory and ownership,
- normalized security findings,
- explicitly approved scan jobs,
- database-backed scan execution,
- persisted reports and CSV export,
- integration health status,
- organization-scoped audit events,
- role-aware operator navigation.

AEGIS is not a rebrand of Wazuh or Nuclei. Wazuh and Nuclei remain external technologies. AEGIS owns the application core around them: tenant boundaries, APIs, persistence, workflow state, normalized records, authorization, result relationships, worker lifecycle, audit history, and operator experience.

The implementation is organized as a modular monolith:

```mermaid
flowchart LR
    Browser[React and TypeScript UI] -->|HTTP JSON| Nginx[Nginx reverse proxy]
    Nginx --> API[FastAPI application]
    API --> DB[(PostgreSQL)]
    API --> Auth[Users memberships and roles]
    API --> Worker[Database-backed scan worker]
    Worker --> Nuclei[Nuclei adapter]
    Nuclei -. loopback subprocess .-> Binary[Installed Nuclei binary]
    API --> Wazuh[Wazuh adapter]
    Wazuh -. external REST API .-> WazuhServer[Wazuh server]
    API --> Audit[Reports and audit records]
```

---

## Platform screenshot showcase

### Main operating views

<p align="center">
  <img src="docs/screenshots/final/login-desktop.png" alt="AEGIS SECURITY PLATFORM login screen" width="49%">
  <img src="docs/screenshots/final/dashboard-desktop.png" alt="AEGIS SECURITY PLATFORM operations dashboard" width="49%">
</p>

| Assets | Findings |
|---|---|
| <img src="docs/screenshots/final/assets-desktop.png" alt="AEGIS asset inventory screen" width="100%"> | <img src="docs/screenshots/final/findings-desktop.png" alt="AEGIS vulnerability findings screen" width="100%"> |

| Scans | Integrations |
|---|---|
| <img src="docs/screenshots/final/scans-desktop.png" alt="AEGIS scan operations screen" width="100%"> | <img src="docs/screenshots/final/integrations-desktop.png" alt="AEGIS integration status screen" width="100%"> |

| Reports | Audit | Users |
|---|---|---|
| <img src="docs/screenshots/final/reports-desktop.png" alt="AEGIS reports screen" width="100%"> | <img src="docs/screenshots/final/audit-desktop.png" alt="AEGIS audit history screen" width="100%"> | <img src="docs/screenshots/final/users-desktop.png" alt="AEGIS organization user administration screen" width="100%"> |

### Responsive layouts

<p align="center">
  <img src="docs/screenshots/final/dashboard-tablet.png" alt="AEGIS dashboard at a tablet viewport" width="49%">
  <img src="docs/screenshots/final/dashboard-mobile.png" alt="AEGIS dashboard at a mobile viewport" width="49%">
</p>

Additional actual browser captures:

- [Settings](docs/screenshots/final/settings-desktop.png)
- [Login](docs/screenshots/final/login-desktop.png)
- [Assets](docs/screenshots/final/assets-desktop.png)
- [Findings](docs/screenshots/final/findings-desktop.png)
- [Scans](docs/screenshots/final/scans-desktop.png)
- [Audit](docs/screenshots/final/audit-desktop.png)
- [Integrations](docs/screenshots/final/integrations-desktop.png)
- [Reports](docs/screenshots/final/reports-desktop.png)
- [Users](docs/screenshots/final/users-desktop.png)

The screenshots come from disposable browser verification environments. They contain local or synthetic records and must not be interpreted as live telemetry or a connected external integration.

---

## Features and capabilities

| Area | Implemented capability |
|---|---|
| Asset inventory | Organization-owned registration, search, detail lookup, updates, deletion, and audit events |
| Findings | Severity normalization, source provenance, asset association, duplicate detection, status updates, filtering, and risk-score calculation |
| Scan operations | Explicit approval, loopback-only scope, queued/running states, worker leases, timeout, cancellation, result persistence, and recovery |
| Reports | Database-backed summaries, real asset/finding counts, and organization-scoped CSV export |
| Audit | Actor, organization, action, target, timestamp, and result-oriented activity records |
| Administration | Database-backed membership and role assignment, user creation, role-aware navigation, and permission-aware action controls |
| Integrations | Independent Wazuh and Nuclei adapter contracts with configuration, health, authentication, normalization, and explicit error handling |

Frontend permissions improve navigation and interaction clarity but do not replace server-side authorization.

---

## System architecture

The Docker deployment contains three application services:

| Service | Responsibility |
|---|---|
| `postgres` | PostgreSQL 16 transactional persistence |
| `backend` | FastAPI API, authentication, authorization, integrations, and scan worker |
| `frontend` | Nginx-served React production build |

The backend and frontend bind to loopback host ports by default:

- frontend: `127.0.0.1:5174`
- backend: `127.0.0.1:8000`
- PostgreSQL: `5432`

PostgreSQL data is retained in the named `aegis-postgres` Compose volume.

---

## Backend and frontend architecture

### Backend

The backend is implemented under `app/`:

- `app/config.py`: typed environment configuration and startup validation,
- `app/database.py`: SQLAlchemy engine, session, and database initialization,
- `app/models.py`: organizations, users, roles, memberships, assets, findings, scan jobs, reports, audit events, and revoked sessions,
- `app/main.py`: FastAPI application, API routes, authentication, authorization, and HTTP middleware,
- `app/authz.py`: organization-membership helpers,
- `app/intelligence.py`: severity normalization and risk scoring,
- `app/integrations.py`: Wazuh and Nuclei adapters,
- `app/scan_worker.py`: durable database job claiming, lease recovery, cancellation, and result persistence.

Backend technologies include FastAPI, SQLAlchemy, Alembic, Pydantic Settings, PyJWT, Passlib, and psycopg.

### Frontend

The frontend is a React 19 and TypeScript application built with Vite:

- hash-routed operational screens,
- cookie-based session requests,
- role-aware primary navigation,
- API-backed loading and error states,
- accessible labels and focus indicators,
- responsive tables and mobile navigation,
- Vitest component tests,
- Playwright browser workflows,
- `@axe-core/playwright` accessibility checks.

---

## Authentication and authorization

Authentication supports:

- password login,
- signed, short-lived JWT access tokens,
- HTTP-only, Strict-SameSite session cookies,
- bearer access tokens for API workflows,
- refresh-session token rotation,
- server-side logout revocation,
- login throttling,
- active-user revalidation,
- current organization membership and role revalidation.

Current roles:

| Role | Scope |
|---|---|
| `organization_admin` | Full organization administration, including user management |
| `security_analyst` | Permitted asset, finding, scan, report, audit, and integration operations |
| `scan_operator` | Asset and finding reads plus permitted scan and integration operations |
| `auditor` | Read-only asset, finding, scan, report, audit, and integration access |

Role claims in a token are not the final authorization source. Protected requests re-read the active account and current membership/role from the database.

---

## Organization and tenant isolation

Tenant-owned database queries derive the organization from authenticated database-backed membership. The implementation applies organization predicates to assets, findings, scans, reports, audit records, events, integrations, and organization users.

Cross-organization behavior is covered for protected resources including assets and findings. The frontend does not accept an organization identifier as a trust boundary.

---

## Asset and finding management

Assets represent organization-owned names, types, hostnames, IP addresses, status, and timestamps.

Findings normalize source-specific vulnerability data into common fields:

- title,
- severity,
- source and source identifier,
- asset identifier or association,
- evidence,
- risk score,
- status,
- optional scan-job origin.

Finding writes detect duplicate source-specific identities. Finding and asset reads enforce organization ownership.

The initial risk model is severity-derived and test-covered; it is not presented as a certified CVSS or compliance score.

---

## Scan execution lifecycle

Queue insertion is not treated as proof of execution.

```text
Authorized API request
        ↓
Approved ScanJob persisted
        ↓
Atomic worker claim and running lease
        ↓
Scope and binary validation
        ↓
Controlled subprocess execution
        ↓
JSON Lines parsing and normalization
        ↓
Finding and scan result persistence
        ↓
Organization-scoped API response
```

The worker:

- claims only approved queued jobs,
- prevents duplicate simultaneous claims,
- requeues expired or abandoned running jobs,
- records worker identity and lease expiry,
- terminates controlled subprocesses on timeout or cancellation,
- persists completed, failed, and cancelled states,
- links findings to scan jobs,
- reports missing binaries and malformed output explicitly.

Configured Nuclei scope accepts only `localhost` and `127.0.0.1` over HTTP or HTTPS. Public-target scanning is not exposed.

Real Nuclei execution requires a trusted binary and an explicitly authorized local target.

---

## Database and migrations

PostgreSQL is the Docker deployment database. SQLite is supported for local and disposable testing.

The source migration chain is:

```text
b36fb2536d81
  └─ b75715e94ed2
       └─ c9d3a84rbac
            └─ d1e7f3finding
                 └─ e2f8b6session
                      └─ f9b37cscan
```

Source migration head: `f9b37cscan`.

The final migration adds scan execution state and an optional finding-to-scan relationship. It was verified on disposable SQLite and PostgreSQL databases.

The currently running PostgreSQL deployment was last observed at `e2f8b6session`. It was not migrated or restarted as part of local verification.

---

## API documentation

FastAPI generates the OpenAPI document. When the backend is running, it is available at:

```text
http://127.0.0.1:8000/docs
```

Primary implemented route families:

| Area | Routes |
|---|---|
| Health | `GET /health/live`, `GET /health/ready` |
| Authentication | `POST /auth/login`, `POST /auth/logout`, `POST /auth/refresh`, `GET /auth/me` |
| Roles and users | `GET /roles`, `GET /users`, `POST /users` |
| Assets | `GET/POST /assets`, `GET/PATCH/DELETE /assets/{asset_id}` |
| Findings | `GET/POST /findings`, `PATCH /findings/{finding_id}` |
| Scans | `GET/POST /scans`, `POST /scans/{scan_id}/cancel` |
| Reports | `GET/POST /reports`, `GET /reports/{report_id}/export` |
| Events | `GET /events` |
| Audit | `GET /audit` |
| Integrations | `GET /integrations` |

These routes are relative to `/api/v1`.

---

## Security controls

Implemented controls include:

- fail-closed required Compose credentials,
- JWT secret minimum length and placeholder rejection,
- database-backed account, membership, role, and revoked-session checks,
- bearer and cookie logout revocation,
- PBKDF2-SHA256 password hashing,
- organization-scoped SQL predicates,
- role-based API permissions,
- login throttling,
- HTTP-only and Strict-SameSite session cookies,
- CORS allowlists,
- security response headers,
- parameterized SQLAlchemy queries,
- shell-free subprocess argument lists,
- loopback-only Nuclei targets,
- explicit scan approval,
- process-group timeout and cancellation,
- bounded scanner output,
- non-root backend Docker execution,
- digest-pinned backend and frontend base images,
- exact Python dependency resolution.

Formal penetration testing, public TLS qualification, live external integration testing, and compliance certification remain outside the verified local scope.

---

## Technology stack

| Layer | Technology |
|---|---|
| Backend | Python 3.12, FastAPI 0.167.0, Uvicorn 0.56.0 |
| Persistence | SQLAlchemy 2.1.10, Alembic 1.20.1, PostgreSQL 16 |
| Authentication | PyJWT 2.15.1, Passlib 1.9.6, PBKDF2-SHA256 |
| Frontend | React 19.3.1, React DOM 19.3.1, TypeScript 7.0.2, Vite 8.4.0 |
| Testing | Pytest 9.2.0, pytest-cov 6.3.0, Vitest 5.1.2, Playwright 1.66.0 |
| Accessibility | `@axe-core/playwright` 4.14.1 |
| Quality | Ruff 0.17.7, Oxlint 1.94.0, pip-audit 2.10.1 |
| Deployment | Docker, Docker Compose, nginx 1.27, Node 24 |
| Integrations | Wazuh REST adapter, ProjectDiscovery Nuclei constrained subprocess adapter |

---

## Docker architecture

`infrastructure/docker-compose.yml` defines the dedicated `aegis-security-platform` project:

| Service | Configuration |
|---|---|
| `postgres` | `postgres:16-alpine`, health check, named volume |
| `backend` | Backend image, Alembic startup upgrade, readiness health check |
| `frontend` | Nginx production image, backend dependency, host loopback port |

Required Compose environment values:

- `POSTGRES_PASSWORD`
- `JWT_SECRET`
- `AEGIS_ADMIN_EMAIL`
- `AEGIS_ADMIN_PASSWORD`

Missing values intentionally cause Compose interpolation to fail.

---

## Prerequisites

- Python 3.12 or newer
- Node.js 24 or newer
- npm
- Docker with Docker Compose
- Git
- GitHub CLI is optional

---

## Installation

### Clone

```bash
git clone https://github.com/superscienceandtechagency/AEGIS-SECURITY-PLATFORM.git
cd AEGIS-SECURITY-PLATFORM
```

### Backend setup

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[test]"
cp .env.example .env
```

Replace placeholder values in `.env`, especially `JWT_SECRET`, database settings, and administrator credentials. Never commit `.env` or real credentials.

```bash
.venv/bin/alembic upgrade head
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Health and API endpoints:

```bash
curl --fail http://127.0.0.1:8000/health/live
curl --fail http://127.0.0.1:8000/health/ready
curl --fail http://127.0.0.1:8000/openapi.json
```

OpenAPI UI:

```text
http://127.0.0.1:8000/docs
```

### Frontend setup

```bash
cd frontend
npm ci
npm run dev -- --host 127.0.0.1 --port 5174 --strictPort
```

Open `http://127.0.0.1:5174/`.

---

## Local development commands

### Backend

```bash
.venv/bin/python -m pytest -q
.venv/bin/python -m pytest --cov=app --cov-report=term-missing --cov-fail-under=80 -q
.venv/bin/ruff check app tests
.venv/bin/python -m pip check
.venv/bin/pip-audit
.venv/bin/alembic heads
.venv/bin/alembic upgrade head
```

### Frontend

```bash
cd frontend
npm test
npm run lint
npm run build
npm run test:e2e
npm audit --omit=dev
```

The Playwright configuration supports `E2E_BASE_URL`, `E2E_ADMIN_EMAIL`, and `E2E_ADMIN_PASSWORD`. Run it only against a disposable database and intentionally controlled workflows.

---

## Docker deployment

Generate a restricted environment file outside the repository:

```bash
./scripts/generate-docker-env.sh
```

The script prints the generated Docker and E2E environment file locations and defaults to `/tmp/aegis-docker.env` and `/tmp/aegis-e2e.env`.

Build and start:

```bash
docker compose --env-file /tmp/aegis-docker.env \
  -p aegis-security-platform \
  -f infrastructure/docker-compose.yml up -d --build
```

Verify:

```bash
docker compose --env-file /tmp/aegis-docker.env \
  -p aegis-security-platform \
  -f infrastructure/docker-compose.yml ps

curl --fail http://127.0.0.1:8000/health/live
curl --fail http://127.0.0.1:8000/health/ready
```

Create a PostgreSQL backup:

```bash
AEGIS_ENV_FILE=/tmp/aegis-docker.env \
AEGIS_BACKUP_FILE=/tmp/aegis-pre-deployment.sql \
./scripts/backup-postgres.sh
```

Stop containers without deleting persistent data:

```bash
docker compose --env-file /tmp/aegis-docker.env \
  -p aegis-security-platform \
  -f infrastructure/docker-compose.yml stop
```

Do not use destructive volume deletion, database reset, or Docker system/network/volume prune commands.

<details>
<summary><strong>Safe migration sequence</strong></summary>

Before applying `f9b37cscan` to persistent PostgreSQL:

1. Create a PostgreSQL backup and checksum it.
2. Restore it into a disposable PostgreSQL instance.
3. Record the current Alembic revision and relevant row counts.
4. Build backend and frontend images without replacing running containers.
5. Replace only application containers after explicit approval.
6. Verify readiness and the final Alembic revision.
7. Preserve the volume until application and data verification are complete.

The existing deployment was not migrated during local verification.

</details>

---

## Testing and verification

### Current automated evidence

| Check | Result |
|---|---|
| Backend suite | 70 Pytest tests passed |
| Backend coverage | 87.20%, above the 80% threshold |
| Ruff | passed |
| `pip check` | passed |
| Frontend unit suite | 12 Vitest tests passed |
| Playwright | 9 Chromium tests passed |
| axe-core | login, dashboard, and eight major routes passed configured WCAG A/AA tag checks |
| Oxlint | passed |
| TypeScript | passed |
| Vite production build | passed |
| npm production audit | 0 vulnerabilities |
| `pip-audit` | no known dependency vulnerabilities; the unpublished local package could not be audited |
| Compose configuration | passed |
| Disposable SQLite migration | reached `f9b37cscan` |
| Disposable PostgreSQL migration | reached `f9b37cscan` |
| PostgreSQL dump/restore | preserved tested organization/asset rows and restored `f9b37cscan` |

Full evidence is maintained in [TEST_EVIDENCE.md](TEST_EVIDENCE.md).

### Verification boundaries

- Source tests and disposable environments do not establish persistent production behavior.
- The existing PostgreSQL deployment remains at `e2f8b6session` until separately approved.
- No live Wazuh service was tested.
- No real Nuclei binary or authorized target was tested.
- Formal screen-reader testing and 200% zoom verification remain manual gaps.
- Public TLS, monitoring, backup operations in production, penetration testing, and operational qualification remain pending.

---

## Wazuh and Nuclei integration status

### Wazuh

The Wazuh adapter implements:

- HTTP basic authentication,
- bearer token acquisition,
- TLS verification configuration,
- retry and timeout handling,
- agent and alert retrieval methods,
- alert normalization,
- severity mapping,
- source and rule provenance.

Mock authentication, unauthorized credentials, timeout/unavailable branches, and alert normalization pass adapter tests.

Live agent inventory and alert retrieval require an authorized Wazuh endpoint and credentials.

### Nuclei

The Nuclei adapter and database worker implement:

- binary detection,
- loopback-only scope validation,
- explicit approval checks,
- atomic job claims,
- lease recovery,
- subprocess timeout and process-group cancellation,
- JSON Lines parsing,
- normalized finding persistence,
- missing-binary and malformed-output errors.

These behaviors are verified with controlled fake executables and disposable databases. The Docker image does not bundle Nuclei.

Real Nuclei verification requires a trusted installed binary and an explicitly authorized local target.

See [docs/INTEGRATION_STATUS.md](docs/INTEGRATION_STATUS.md) and [docs/TECHNICAL-AUDIT.md](docs/TECHNICAL-AUDIT.md).

---

## Project status and known limitations

AEGIS is not production-ready.

| Status | Scope |
|---|---|
| Implemented and source-test verified | Backend APIs, database-backed authorization, role-aware UI, scan worker, controlled subprocess lifecycle, persistence |
| Automated-test verified | Backend, frontend, browser, accessibility, lint, build, and dependency checks |
| Disposable-environment verified | SQLite/PostgreSQL migrations, SQL dump/restore, Docker builds, and browser workflows |
| Integration pending | Live Wazuh and live Nuclei execution |
| Persistent deployment pending | Migration approval, backup/restore operations, public TLS, monitoring, production qualification |
| Manual verification pending | Named screen-reader testing and 200% zoom verification |

Maintained status documents:

- [PROJECT_STATUS.md](PROJECT_STATUS.md)
- [IMPLEMENTATION_TRACKER.md](IMPLEMENTATION_TRACKER.md)
- [IMPLEMENTATION_ROADMAP.md](IMPLEMENTATION_ROADMAP.md)
- [TEST_EVIDENCE.md](TEST_EVIDENCE.md)
- [BLOCKERS.md](BLOCKERS.md)

---

## Repository structure

```text
app/                    FastAPI application and integration modules
alembic/versions/       Database migration chain
frontend/               React, TypeScript, Vitest, and Playwright frontend
infrastructure/         Docker Compose and environment templates
scripts/                Environment generation and PostgreSQL backup helpers
tests/                  Backend unit, API, adapter, and worker tests
docs/                   Architecture, API, database, security, audit, and integration docs
docs/screenshots/       Application screenshot collections
```

This layout reflects the actual repository. It does not use a separate `backend/` directory.

---

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [API design](docs/API_DESIGN.md)
- [Database design](docs/DATABASE_DESIGN.md)
- [Security requirements](docs/SECURITY_REQUIREMENTS.md)
- [UI/UX specification](docs/UI_UX_SPEC.md)
- [Integration status](docs/INTEGRATION_STATUS.md)
- [Technical audit](docs/TECHNICAL-AUDIT.md)
- [Dependency inventory](docs/DEPENDENCY_INVENTORY.md)
- [License compliance](docs/LICENSE_COMPLIANCE.md)
- [Third-party notices](docs/THIRD-PARTY-NOTICES.md)

---

## Contribution and Git workflow

The repository is currently on `main` and stable integration should remain branch-based.

Recommended workflow:

```bash
git switch -c feature/<focused-change>
# implement and test focused changes
git diff --check
git status --short
git add <specific-files>
git diff --cached --stat
git diff --cached --check
git commit -m "feat: describe the change"
```

GitHub operations should follow repository authorization. Do not push, merge, force-push, or commit secrets without explicit approval.

Before committing:

- do not include `.env`, database files, SQL backups, private keys, or credentials,
- include only focused source, tests, migrations, documentation, and intentional screenshot assets,
- verify generated directories and caches remain ignored.

---

## License

No root license file was found in the repository. The repository should not be described as a released, licensed open-source project until an applicable license is added and reviewed.

Third-party integration license notes are documented in [docs/LICENSE_COMPLIANCE.md](docs/LICENSE_COMPLIANCE.md) and [docs/THIRD-PARTY-NOTICES.md](docs/THIRD-PARTY-NOTICES.md).
