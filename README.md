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

Backend and frontend development commands will be documented after their project scaffolds are implemented.

## Git workflow

- `main` is the stable integration branch.
- Create work branches under `feature/`, `fix/`, or `docs/`.
- Commit focused changes and add a Copilot co-author trailer when applicable.
- Never push to GitHub without explicit authorization.
