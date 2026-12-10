# AEGIS-SECURITY-PLATFORM

A unified defensive cybersecurity platform for authorized vulnerability assessment, threat detection, asset visibility, and security operations—integrating open-source tools through a centralized interface.

## Development status

The repository is in Phase 0 foundation setup. Progress is tracked in `PROJECT_STATUS.md` and `IMPLEMENTATION_TRACKER.md`.

## Repository layout

- `backend/` - FastAPI application and backend services.
- `frontend/` - React/TypeScript dashboard.
- `infrastructure/` - container and deployment assets.
- `docs/` - architecture, compliance, and operational documentation.
- `tests/` - cross-component test assets.

## Prerequisites

- Python 3.12 or newer
- Node.js 24 or newer
- Docker with Docker Compose
- Git
- GitHub CLI (optional for repository operations)

## Local setup

1. Copy `.env.example` to `.env`.
2. Replace placeholder values, especially `JWT_SECRET`.
3. Do not commit `.env` or credentials.

```bash
cp .env.example .env
```

## Backend development

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[test]"
.venv/bin/alembic upgrade head
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Backend verification:

```bash
.venv/bin/python -m pytest --cov=app --cov-report=term-missing --cov-fail-under=80 -q
.venv/bin/python -m compileall -q app alembic
```

## Git workflow

- `main` is the stable integration branch.
- Create work branches under `feature/`, `fix/`, or `docs/`.
- Commit focused changes and add a Copilot co-author trailer when applicable.
- Never push to GitHub without explicit authorization.
