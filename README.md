# AEGIS SECURITY PLATFORM

**Enterprise-oriented security operations and vulnerability management.**

AEGIS is a defensive cybersecurity platform for organization-scoped asset visibility, normalized security findings, explicitly approved scan jobs, operational reporting, integration health, and auditable security activity.

[Documentation](#documentation) · [Architecture](#system-architecture) · [Verification](#testing-and-verification) · [Docker deployment](#docker-deployment) · [Project status](#project-status)

<p align="center">
  <img src="docs/screenshots/final/dashboard-desktop.png" alt="AEGIS SECURITY PLATFORM dashboard displaying assets, findings, active scans, severity distribution, security events, and integration health" width="100%">
</p>

**Repository status:** implementation in progress, with backend and browser workflows locally verified.
**Deployment status:** not production-qualified.
**External integrations:** Wazuh and Nuclei adapters exist; live external verification remains pending.

<p>
  <img alt="Python 3.12" src="https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white">
  <img alt="FastAPI" src="https://img.shields.io/badge/FastAPI-0.167.0-009688?logo=fastapi&logoColor=white">
  <img alt="React 19" src="https://img.shields.io/badge/React-19.3.1-61DAFB?logo=react&logoColor=0A1929">
  <img alt="TypeScript" src="https://img.shields.io/badge/TypeScript-7.0.2-3178C6?logo=typescript&logoColor=white">
  <img alt="PostgreSQL" src="https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white">
  <img alt="Docker" src="https://img.shields.io/badge/Docker%20Compose-Independent%20Stack-2496ED?logo=docker&logoColor=white">
</p>

## Contents

- [Executive overview](#executive-overview)
- [Platform overview](#platform-overview)
- [Core capabilities](#core-capabilities)
- [System architecture](#system-architecture)
- [Backend architecture](#backend-architecture)
- [Frontend architecture](#frontend-architecture)
- [Authentication and authorization](#authentication-and-authorization)
- [Organization isolation](#organization-isolation)
- [Asset and finding management](#asset-and-finding-management)
- [Scan execution lifecycle](#scan-execution-lifecycle)
- [Database and migrations](#database-and-migrations)
- [API surface](#api-surface)
- [Security controls](#security-controls)
- [Docker architecture](#docker-architecture)
- [Technology stack](#technology-stack)
- [Testing and verification](#testing-and-verification)
- [Wazuh and Nuclei integrations](#wazuh-and-nuclei-integrations)
- [Installation](#installation)
- [Docker deployment](#docker-deployment)
- [Project status](#project-status)
- [Documentation](#documentation)

---

## Executive overview

AEGIS is built to make defensive security operations understandable from one organization-scoped interface: inventory assets, normalize findings, execute constrained scans, track operational state, generate reports, and preserve actor-visible audit events.

The implementation is not a rebrand of Wazuh or Nuclei. Those engines remain separate external technologies; AEGIS owns the application core, tenant boundaries, workflows, worker lifecycle, persistence model, normalized records, API contracts, and operator experience around them.

The platform is structured as a modular monolith:

- a React and TypeScript operator interface,
- a versioned FastAPI service,
- organization-scoped SQLAlchemy persistence,
- Alembic-managed PostgreSQL migrations,
- a database-backed scan worker,
- independent Wazuh and Nuclei adapter contracts,
- Docker Compose deployment under a dedicated `aegis-security-platform` project name.

---

## Platform overview

### Live application views

<p align="center">
  <img src="docs/screenshots/final/login-desktop.png" alt="AEGIS SECURITY PLATFORM login screen" width="49%">
  <img src="docs/screenshots/final/dashboard-desktop.png" alt="AEGIS SECURITY PLATFORM security operations dashboard" width="49%">
</p>

### Asset and vulnerability operations

| Assets | Findings |
|---|---|
| <img src="docs/screenshots/final/assets-desktop.png" alt="AEGIS asset inventory screen" width="100%"> | <img src="docs/screenshots/final/findings-desktop.png" alt="AEGIS vulnerability findings screen" width="100%"> |

### Scan and intelligence operations

| Authorized scans | Integrations |
|---|---|
| <img src="docs/screenshots/final/scans-desktop.png" alt="AEGIS scan operations and execution status screen" width="100%"> | <img src="docs/screenshots/final/integrations-desktop.png" alt="AEGIS Wazuh and Nuclei integration status screen" width="100%"> |

### Reporting and administration

| Reports | Audit history | Organization users |
|---|---|---|
| <img src="docs/screenshots/final/reports-desktop.png" alt="AEGIS reports screen" width="100%"> | <img src="docs/screenshots/final/audit-desktop.png" alt="AEGIS security audit history screen" width="100%"> | <img src="docs/screenshots/final/users-desktop.png" alt="AEGIS organization user administration screen" width="100%"> |

The screenshots are actual browser captures from a disposable verification environment. They contain local or synthetic records and must not be interpreted as live security telemetry.

### Responsive layout

<p align="center">
  <img src="docs/screenshots/final/dashboard-tablet.png" alt="AEGIS dashboard at a tablet viewport" width="49%">
  <img src="docs/screenshots/final/dashboard-mobile.png" alt="AEGIS dashboard at a mobile viewport" width="49%">
</p>

Additional screen captures:

- [Login](docs/screenshots/final/login-desktop.png)
- [Settings](docs/screenshots/final/settings-desktop.png)
- [Assets](docs/screenshots/final/assets-desktop.png)
- [Findings](docs/screenshots/final/findings-desktop.png)
- [Scans](docs/screenshots/final/scans-desktop.png)
- [Audit](docs/screenshots/final/audit-desktop.png)
- [Integrations](docs/screenshots/final/integrations-desktop.png)
- [Reports](docs/screenshots/final/reports-desktop.png)
- [Users](docs/screenshots/final/users-desktop.png)

---

## Core capabilities

| Capability | Implemented engineering |
|---|---|
| Asset inventory | Organization-owned asset records, registration, filtering, detail lookup, updates, deletion, and audit events |
| Vulnerability findings | Severity normalization, source provenance, asset association, duplicate detection, status updates, filtering, and organization-scoped queries |
| Scan operations | Explicit approval, loopback-only scope, durable queued/running states, worker leases, cancellation, timeout handling, and result persistence |
| Reporting | Database-backed report summaries, real asset and finding counts, and organization-scoped CSV export |
| Auditability | Actor, organization, action, target, and timestamp-oriented audit events |
| Administration | Organization membership, role assignment, current database-backed role checks, user creation, and role-aware navigation |
| Integration boundaries | Independent Wazuh and Nuclei adapters with explicit configuration, health, authentication, normalization, and error contracts |

Capabilities are exposed through FastAPI and a React operator shell. API authorization and tenant boundaries are enforced server-side; frontend permission-aware controls are not the sole authorization mechanism.

---

## System architecture

```mermaid
flowchart LR
    Browser[React and TypeScript UI] -->|HTTP JSON| Proxy[Nginx reverse proxy]
    Proxy --> API[FastAPI application]
    API --> DB[(PostgreSQL)]
    API --> Memberships[Organizations and memberships]
    API --> Worker[Database-backed scan worker]
    Worker --> Nuclei[Nuclei adapter]
    Nuclei -. authorized local subprocess .-> NucleiHost[Installed Nuclei binary]
    API --> Wazuh[Wazuh adapter]
    Wazuh -. external API .-> WazuhServer[Wazuh server]
    API --> Audit[(Audit and report records)]
```

The Docker deployment places PostgreSQL, the backend, and nginx in the dedicated `aegis-security-platform` Compose project. PostgreSQL owns transactional application data. The scan worker shares the application database and claims approved jobs atomically.

### Backend architecture

The backend is implemented in `app/` around:

- typed Pydantic settings,
- FastAPI application and route registration,
- SQLAlchemy 2.1 models and sessions,
- Alembic migrations,
- PBKDF2-SHA256 password hashing,
- JWT access tokens and HTTP-only session cookies,
- database-backed account and membership revalidation,
- organization-scoped CRUD dependencies,
- role and permission enforcement,
- Wazuh and Nuclei adapters,
- a daemon scan worker with worker-specific leases.

### Frontend architecture

The frontend is a React 19 application built with TypeScript and Vite:

- hash-routed operator screens,
- cookie-based session requests,
- API-backed loading, empty, success, and error states,
- role-aware primary navigation,
- writable action controls gated by role,
- responsive tables and mobile navigation,
- skip-link and focus styles,
- component tests in Vitest,
- Chromium workflow and axe checks in Playwright.

---

## Authentication and authorization

Authentication supports:

- password login,
- signed, short-lived JWT access tokens,
- HTTP-only, Strict-SameSite session cookies,
- bearer access tokens for API workflows,
- refresh-session token rotation,
- server-side logout session revocation,
- login throttling,
- active-account revalidation on each protected request,
- organization membership and current role revalidation.

Authorization uses named role permissions. Current implementation roles are:

| Role | Operational scope |
|---|---|
| `organization_admin` | Full organization administration, including user management |
| `security_analyst` | Asset, finding, scan, report, audit, and integration operations permitted by the backend permission map |
| `scan_operator` | Asset and finding reads plus scan operations and integration reads |
| `auditor` | Read-only asset, finding, scan, report, audit, and integration access |

Role claims inside a token are not the final authorization source. Protected requests inspect the active user and current membership/role in the database.

---

## Organization isolation

Every tenant-owned operation is expected to carry the organization derived from authenticated database-backed membership.

The implemented API applies organization predicates to assets, findings, scans, reports, audit records, events, integrations, and organization users. Cross-organization and cross-tenant regression coverage includes asset, finding, scan, report, export, and audit behavior.

Organization ownership remains server-derived rather than accepted as a caller-selected trust boundary.

---

## Asset and finding management

Assets are organization-owned records for names, types, hostnames, IP values, status, and timestamps. Findings normalize source-specific vulnerabilities into a shared representation with severity, source provenance, source identifier, risk score, status, evidence, and optional asset association.

Finding writes apply duplicate-source identity checks. Finding and asset reads use organization predicates. Severity normalization and risk scoring are implemented in AEGIS, with the documented risk model not represented as a CVSS certification.

---

## Scan execution lifecycle

The scan API does not treat queue insertion as proof of execution.

The lifecycle is:

```text
Authorized API request
        ↓
Approved ScanJob persisted
        ↓
Atomic worker claim and running lease
        ↓
NucleiAdapter scope and binary checks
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
- links normalized findings to their scan job,
- leaves missing binaries and malformed output as explicit failures.

The configured scope accepts only `localhost` and `127.0.0.1` over HTTP or HTTPS. Public and arbitrary target scanning is not exposed.

Real Nuclei execution has not been verified against an actual binary and authorized target.

---

## Database and migrations

PostgreSQL is the Docker deployment database. SQLite is supported for local tests and disposable verification.

Alembic migrations currently form this source chain:

```text
b36fb2536d81
  └─ b75715e94ed2
       └─ c9d3a84rbac
            └─ d1e7f3finding
                 └─ e2f8b6session
                      └─ f9b37cscan
```

The source migration head is `f9b37cscan`. The migration only adds scan execution fields and an optional finding-to-scan foreign key for this final step.

The currently running PostgreSQL deployment remained at `e2f8b6session` during verification. It was not migrated or restarted.

A disposable PostgreSQL migration and SQL dump/restore test passed on PostgreSQL 16. The dump/restore preserved one organization and one asset and restored the `f9b37cscan` Alembic version.

---

## API surface

FastAPI exposes `/api/v1` routes plus health endpoints.

| Area | Implemented routes |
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

OpenAPI documentation is generated by FastAPI and is available at `/docs` when the backend is running.

---

## Security controls

Implemented controls include:

- fail-closed required Compose credentials,
- JWT signing-secret minimum length and placeholder rejection,
- database-backed account, membership, role, and revoked-session checks,
- bearer and cookie logout revocation,
- PBKDF2-SHA256 password hashing,
- organization-scoped SQL predicates,
- role-based API permissions,
- login throttling,
- secure cookie options,
- Strict-SameSite cookie behavior,
- CORS allowlists,
- security response headers,
- parameterized SQLAlchemy queries,
- shell-free subprocess argument lists,
- loopback-only Nuclei target validation,
- explicit scan approval,
- process-group timeout and cancellation,
- result output limits,
- write-only integration secret handling in the documented design,
- non-root backend Docker execution,
- digest-pinned backend and frontend base images,
- exact Python and npm dependency resolutions.

Formal penetration testing, public TLS qualification, live external integration testing, and compliance certification remain pending.

---

## Docker architecture

The Compose project defines three application services:

| Service | Runtime |
|---|---|
| `postgres` | PostgreSQL 16 Alpine with a named `aegis-postgres` volume |
| `backend` | Python 3.12 backend with Alembic startup migration and health checks |
| `frontend` | Node build stage and nginx runtime |

All host port bindings are loopback-only:

- frontend: `127.0.0.1:5174`
- backend: `127.0.0.1:8000`
- PostgreSQL: `5432`

The backend container runs Alembic upgrade before starting Uvicorn. The persistent volume must be backed up before a migration or container replacement.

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

## Testing and verification

### Automated verification

| Check | Current evidence |
|---|---|
| Backend | 70 Pytest tests passed |
| Backend coverage | 87.20%, above the 80% gate |
| Ruff | passed |
| `pip check` | passed |
| Frontend unit tests | 12 Vitest tests passed |
| Playwright | 9 Chromium tests passed |
| axe-core | login, dashboard, and eight major routes passed configured WCAG A/AA tag checks |
| Oxlint | passed |
| TypeScript | passed |
| Vite production build | passed |
| npm production audit | 0 vulnerabilities |
| `pip-audit` | no known dependency vulnerabilities; the unpublished local project package could not be audited |
| Compose configuration | passed |
| Disposable SQLite migration | reached `f9b37cscan` |
| Disposable PostgreSQL migration | reached `f9b37cscan` |
| Disposable PostgreSQL dump/restore | preserved organization and asset rows and restored `f9b37cscan` |

### Verification boundaries

- Source tests and disposable environments do not establish persistent production behavior.
- The existing PostgreSQL deployment was preserved at `e2f8b6session`.
- No live Wazuh service was tested.
- No real Nuclei binary or authorized target was tested.
- Formal screen-reader testing and 200% zoom testing remain manual verification gaps.
- Production TLS, monitoring, penetration testing, backup operations in production, and release qualification remain pending.

Full evidence is maintained in [TEST_EVIDENCE.md](TEST_EVIDENCE.md).

---

## Wazuh and Nuclei integrations

### Wazuh

AEGIS contains a Wazuh adapter with:

- basic authentication,
- bearer token acquisition,
- TLS verification configuration,
- retry and timeout handling,
- agent and alert retrieval methods,
- alert normalization,
- severity mapping,
- source and rule provenance.

Verified adapter behavior includes mock authentication, unauthorized credentials, unavailable services, timeout branches, alert normalization, and response handling.

Live agent inventory and alert retrieval require an authorized Wazuh endpoint and credentials.

### Nuclei

AEGIS contains a constrained Nuclei execution adapter and a database-backed worker.

Verified in controlled tests:

- binary detection,
- loopback-only scope validation,
- explicit approval enforcement,
- atomic job claims,
- worker lease recovery,
- subprocess timeout and process-group cancellation,
- JSONL parsing and normalization,
- persisted findings,
- organization-scoped scan and finding behavior,
- missing binary failure reporting.

The Docker image does not bundle Nuclei. Real Nuclei execution requires a trusted installed binary and an explicitly authorized local target.

Mock adapter tests and fake executable lifecycle tests do not prove live external integration.

See [docs/INTEGRATION_STATUS.md](docs/INTEGRATION_STATUS.md) for the integration boundary.

---

## Installation

### Prerequisites

- Python 3.12+
- Node.js 24+
- npm
- Docker and Docker Compose
- Git

### Clone

```bash
git clone https://github.com/superscienceandtechagency/AEGIS-SECURITY-PLATFORM.git
cd AEGIS-SECURITY-PLATFORM
```

### Local backend

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[test]"
cp .env.example .env
```

Replace placeholder values in `.env`, including `JWT_SECRET`, database settings, and demo administrator credentials. Do not commit real secrets.

```bash
.venv/bin/alembic upgrade head
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Backend health:

```bash
curl --fail http://127.0.0.1:8000/health/live
curl --fail http://127.0.0.1:8000/health/ready
```

OpenAPI documentation:

```text
http://127.0.0.1:8000/docs
```

### Local frontend

```bash
cd frontend
npm ci
npm run dev -- --host 127.0.0.1 --port 5174 --strictPort
```

Open `http://127.0.0.1:5174/`.

---

## Docker deployment

AEGIS uses one dedicated Compose project and one named PostgreSQL volume.

Generate an environment file outside the repository:

```bash
./scripts/generate-docker-env.sh
```

The script creates restricted files under `/tmp` by default and prints their paths. It does not commit generated credentials.

Build and start:

```bash
docker compose --env-file /tmp/aegis-docker.env \
  -p aegis-security-platform \
  -f infrastructure/docker-compose.yml up -d --build
```

Verify services:

```bash
docker compose --env-file /tmp/aegis-docker.env \
  -p aegis-security-platform \
  -f infrastructure/docker-compose.yml ps
```

Health endpoints:

```bash
curl --fail http://127.0.0.1:8000/health/live
curl --fail http://127.0.0.1:8000/health/ready
```

Create a pre-operation PostgreSQL backup:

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

Do not use destructive volume or system cleanup commands. The persistent PostgreSQL volume must remain intact unless an explicit data lifecycle decision has been approved.

<details>
<summary><strong>Database migration deployment sequence</strong></summary>

The source migration head is `f9b37cscan`. Before applying it to the existing deployment:

1. Create and checksum a PostgreSQL backup.
2. Verify the backup in a disposable PostgreSQL instance.
3. Record the current Alembic revision and relevant row counts.
4. Build backend and frontend images separately.
5. Replace only the application containers after explicit approval.
6. Verify readiness and the final `alembic current` value.
7. Keep the persistent volume until application and data verification are complete.

The existing deployment was not migrated during local implementation verification.

</details>

---

## Project status

AEGIS is not production-ready. The following labels describe the actual evidence boundary:

| Status | Scope |
|---|---|
| Implemented and source-test verified | Backend APIs, database-backed authorization, role-aware UI, scan worker, controlled subprocess lifecycle, and persistence |
| Automated-test verified | 70 backend tests, 87.20% coverage, 12 Vitest tests, 9 Playwright tests, axe route checks, lint, build, and dependency audits |
| Disposable-environment verified | SQLite and PostgreSQL migrations, dump/restore behavior, Docker builds, and browser workflows |
| Integration pending | Live Wazuh service and live Nuclei binary/authorized target |
| Production deployment pending | Persistent migration approval, public TLS, monitoring, backup operations, penetration testing, and operational qualification |
| Manual verification pending | Named screen-reader testing and 200% browser zoom |

Maintained status documents:

- [PROJECT_STATUS.md](PROJECT_STATUS.md)
- [IMPLEMENTATION_TRACKER.md](IMPLEMENTATION_TRACKER.md)
- [TEST_EVIDENCE.md](TEST_EVIDENCE.md)
- [BLOCKERS.md](BLOCKERS.md)
- [Implementation roadmap](IMPLEMENTATION_ROADMAP.md)

---

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [API design](docs/API_DESIGN.md)
- [Database design](docs/DATABASE_DESIGN.md)
- [Security requirements](docs/SECURITY_REQUIREMENTS.md)
- [Integration status](docs/INTEGRATION_STATUS.md)
- [Technical audit](docs/TECHNICAL-AUDIT.md)
- [UI/UX specification](docs/UI_UX_SPEC.md)
- [Dependency inventory](docs/DEPENDENCY_INVENTORY.md)
- [License compliance](docs/LICENSE_COMPLIANCE.md)
- [Third-party notices](docs/THIRD-PARTY-NOTICES.md)

## Repository

- Branch: `feature/phase5-9-implementation`
- Latest pushed commit observed locally: `ddd32c5`
- Repository: [superscienceandtechagency/AEGIS-SECURITY-PLATFORM](https://github.com/superscienceandtechagency/AEGIS-SECURITY-PLATFORM)

Do not commit real credentials, private keys, database files, backups, or generated `.env` secrets.
