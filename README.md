# AEGIS Security Platform

AEGIS is an independent defensive cybersecurity operations platform for authorized asset inventory, normalized vulnerability findings, controlled security scan jobs, reporting, integrations, and auditability.

> **Current status:** Agency demo implementation. Wazuh and Nuclei are adapter-level integrations; live external verification remains blocked until a real authorized service or target is available.

## Why AEGIS

AEGIS is designed to provide a single operational workspace for security teams and agency evaluators:

- Organization-scoped asset inventory
- Vulnerability finding normalization and remediation state
- Explicitly authorized scan job lifecycle
- Persisted reports and CSV export
- Security audit history
- Independent Wazuh and Nuclei adapter contracts
- Containerized backend, frontend, and PostgreSQL deployment

## Product Preview

The screenshots below are captured from the actual running AEGIS application.

<p align="center">
  <img src="docs/screenshots/dashboard.png" alt="AEGIS security operations dashboard" width="900">
</p>

<p align="center">
  <img src="docs/screenshots/assets.png" alt="AEGIS asset inventory" width="900">
</p>

| Login | Findings | Scans |
|---|---|---|
| ![AEGIS login](docs/screenshots/login.png) | ![AEGIS findings](docs/screenshots/findings.png) | ![AEGIS scans](docs/screenshots/scans.png) |

| Reports | Audit logs | Integrations |
|---|---|---|
| ![AEGIS reports](docs/screenshots/reports.png) | ![AEGIS audit logs](docs/screenshots/audit.png) | ![AEGIS integrations](docs/screenshots/integrations.png) |

## Final Browser-Verified Screenshots

Actual disposable-browser captures are available in [docs/screenshots/final/](docs/screenshots/final/):

- [Dashboard desktop](docs/screenshots/final/dashboard-desktop.png)
- [Dashboard tablet](docs/screenshots/final/dashboard-tablet.png)
- [Dashboard mobile](docs/screenshots/final/dashboard-mobile.png)
- [Login](docs/screenshots/final/login-desktop.png)
- [Assets](docs/screenshots/final/assets-desktop.png)
- [Findings](docs/screenshots/final/findings-desktop.png)
- [Scans](docs/screenshots/final/scans-desktop.png)
- [Audit](docs/screenshots/final/audit-desktop.png)
- [Integrations](docs/screenshots/final/integrations-desktop.png)
- [Reports](docs/screenshots/final/reports-desktop.png)
- [Settings](docs/screenshots/final/settings-desktop.png)
- [Users](docs/screenshots/final/users-desktop.png)

The screenshots may contain synthetic demonstration records. Integration status panels never imply that a real external connection exists.

## Architecture

```mermaid
flowchart LR
    Browser[AEGIS React UI] -->|HTTP/JSON| Nginx[Nginx Reverse Proxy]
    Nginx --> API[FastAPI Backend]
    API --> DB[(PostgreSQL)]
    API --> Wazuh[Wazuh Adapter]
    API --> Nuclei[Nuclei Adapter]
    Wazuh -. "External service unavailable by default" .-> WazuhServer[(Wazuh Server)]
    Nuclei -. "Authorized local execution only" .-> Scanner[(Nuclei Process)]
```

### Core Components

- **Frontend:** React 19, TypeScript, Vite
- **Backend:** Python 3.12, FastAPI
- **Database:** PostgreSQL in Docker; SQLite supported for local/test use
- **Migrations:** Alembic
- **Authentication:** Password hashing, signed JWT access tokens, HTTP-only session cookie, login throttling
- **Authorization:** Organization-scoped queries and role/permission checks
- **Containerization:** Docker Compose with explicit AEGIS project identity
- **Browser verification:** Vitest and Playwright

## Implemented Workflows

### Authentication and authorization

- HTTP-only session cookie
- Secure logout
- Organization and role claims
- Organization admin, security analyst, scan operator, and auditor permissions
- Role-aware navigation and write controls aligned with API permissions
- Organization admins can create users using the roles exposed by the API
- 401 and 403 response handling
- Cross-tenant asset, finding, scan, report, export, and audit isolation tests

### Asset management

- Register assets
- Search assets
- View organization-owned inventory
- Update and delete assets
- Organization ownership constraints
- Audit event generation

### Findings

- Severity normalization
- Finding status updates
- Asset association
- Duplicate source finding rejection
- Severity filtering
- Source provenance

### Scan jobs

- Explicit approval confirmation
- Localhost and loopback-only target scope
- Durable database-backed worker with atomic job claims and expired-lease recovery
- Nuclei subprocess execution with timeout and process-group cancellation
- Persisted normalized scan results and organization-owned finding records
- Organization-checked scan history and cancellation
- Missing scanner and execution failures remain explicit; they never become synthetic results
- No public internet scan interface

### Reports and audit

- Persisted report summaries
- Real asset and finding counts
- CSV export
- Actor and timestamp audit events
- Organization-scoped audit history

## Integration Status

| Integration | Implementation | Verification |
|---|---|---|
| Wazuh | Adapter, authentication and normalized alert contract | Contract and mock tests pass; real server verification blocked |
| Nuclei | Local-only scope controls, durable worker, subprocess cancellation, result and finding persistence | End-to-end lifecycle tests use a controlled fake executable; the real Nuclei binary and authorized target remain unavailable |

Mock and contract tests are not evidence that a real external service is connected.

## Quick Start

### Prerequisites

- Python 3.12+
- Node.js 24+
- Docker with Docker Compose
- Git

### Local backend

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[test]"
cp .env.example .env
.venv/bin/alembic upgrade head
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Replace placeholders in `.env`. Never commit real credentials.

### Local frontend

```bash
cd frontend
npm ci
npm run dev -- --host 127.0.0.1 --port 5174 --strictPort
```

Frontend: `http://127.0.0.1:5174/`

Backend: `http://127.0.0.1:8000/`

API documentation: `http://127.0.0.1:8000/docs`

## Independent Docker Deployment

AEGIS uses the dedicated Compose project `aegis-security-platform`. It has its own PostgreSQL volume and network and is independently deployed.

Generate random local Docker and demo credentials outside the repository:

```bash
./scripts/generate-docker-env.sh
```

Start:

```bash
docker compose -p aegis-security-platform \
  --env-file /tmp/aegis-docker.env \
  -f infrastructure/docker-compose.yml up -d --build
```

Verify:

```bash
docker compose -p aegis-security-platform \
  -f infrastructure/docker-compose.yml ps
```

Stop without deleting persistent data:

```bash
docker compose -p aegis-security-platform \
  -f infrastructure/docker-compose.yml down
```

Do not use `docker compose down -v`.

Create a PostgreSQL backup:

```bash
./scripts/backup-postgres.sh
```

## Agency Demo Walkthrough

1. Start AEGIS with Docker Compose.
2. Open `http://127.0.0.1:5174/`.
3. Sign in using credentials provisioned through `scripts/generate-docker-env.sh`.
4. Review the dashboard and integration states.
5. Register a demonstration asset.
6. Review the asset inventory.
7. Create an explicitly approved scan for a local target.
8. Review the real worker status and cancellation. The Docker image does not bundle Nuclei; without a provisioned executable the job ends as `failed` with `binary_missing`.
9. Generate a report and export CSV.
10. Review audit events and logout.

The generated demo account is local-only and must not be reused outside the demonstration environment.

## Security Summary

Verified controls include:

- HTTP-only, SameSite session cookies
- Signed JWT validation
- PBKDF2 password hashing
- Login throttling
- Server-side organization and permission checks
- Tenant-isolated database queries
- Input validation
- Security response headers
- CORS allowlists
- CSV export access checks
- Audit event persistence
- Docker non-root backend execution
- Secret-free source and environment templates

Formal penetration testing, public TLS qualification, and production compliance certification remain external work.

## Verification

Run the backend suite:

```bash
.venv/bin/python -m pytest -q
.venv/bin/python -m pytest --cov=app --cov-report=term-missing --cov-fail-under=80 -q
```

Run frontend checks:

```bash
cd frontend
npm test
npm run lint
npm run build
npm run test:e2e
npm audit --omit=dev
```

Infrastructure and repository checks:

```bash
.venv/bin/alembic current
docker compose -p aegis-security-platform \
  -f infrastructure/docker-compose.yml config
git diff --check
```

## Project Status

Current evidence is maintained in:

- [PROJECT_STATUS.md](PROJECT_STATUS.md)
- [IMPLEMENTATION_TRACKER.md](IMPLEMENTATION_TRACKER.md)
- [TEST_EVIDENCE.md](TEST_EVIDENCE.md)
- [BLOCKERS.md](BLOCKERS.md)
- [INTEGRATION_STATUS.md](docs/INTEGRATION_STATUS.md)

## Limitations

- Real Wazuh verification requires an authorized server and credentials.
- The worker is verified with controlled local subprocess tests; the Docker image does not include Nuclei, and real scanning remains blocked until a trusted binary and explicitly authorized local target are provisioned.
- Scan approval is a user confirmation combined with a localhost/loopback allowlist; it does not independently verify asset ownership or expire.
- Public deployment TLS, DNS, monitoring, and formal production operations are not verified.
- No public production credentials are included.

## Repository

- Branch: `feature/phase5-9-implementation`
- Repository: [superscienceandtechagency/AEGIS-SECURITY-PLATFORM](https://github.com/superscienceandtechagency/AEGIS-SECURITY-PLATFORM)

Do not commit real secrets or operational database files.
