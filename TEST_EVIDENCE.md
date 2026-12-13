# Test Evidence

## Resume verification

| Date | Command | Result | Evidence |
|---|---|---|---|
| 2026-12-11 | `.venv/bin/python -m pytest -q` | PASS | 30 backend tests passed |
| 2026-12-11 | `npm test` | PASS | 3 frontend tests passed |
| 2026-12-11 | `npm run lint && npm run build` | PASS | Lint and Vite production build passed |
| 2026-12-11 | Live report, audit, assets, findings, scan, settings, integrations, and logout browser workflow | PASS | Persisted state and route behavior verified |
| 2026-12-11 | `alembic upgrade head` | PASS | Database reached `b75715e94ed2`; existing row counts preserved |
| 2026-12-11 | Docker Compose config | PASS | Compose document validates |
| 2026-12-11 | Docker image build | BLOCKED | Docker credential/WSL metadata access failed |

## Phase 0 evidence

| Date | Command | Result | Evidence |
|---|---|---|---|
| 2026-12-11 | `git status --short --branch` | Historical snapshot only | `## main...origin/main`; this does not describe the current dirty feature-branch worktree |
| 2026-12-11 | `git remote -v` | Origin verified | `superscienceandtechagency/AEGIS-SECURITY-PLATFORM` |
| 2026-12-11 | `gh repo view ...` | Public repository metadata verified | Default branch `main` |
| 2026-12-11 | `git diff --check` | PASS | No whitespace errors |
| 2026-12-11 | Secret-pattern scan | PASS | No API key, GitHub token, private key, password, or secret patterns found |
| 2026-12-11 | Wazuh official release/license query | PASS | `v4.14.11`; tagged GPL-2.0-class license text with stated OpenSSL exception |
| 2026-12-11 | Nuclei official release/license query | PASS | `v3.11.1`; MIT license text verified |
| 2026-12-11 | Nuclei templates release/license query | PASS | `v10.5.4`; MIT repository license metadata |
| 2026-12-11 | Phase 2 specification presence check | PASS | Product, architecture, API, database, security, and UI documents present |
| 2026-12-11 | `.venv/bin/python -m pytest -q` | PASS | 12 tests passed |
| 2026-12-11 | Backend coverage gate | PASS | 90.29% app coverage; required 80% threshold passed |
| 2026-12-11 | Alembic upgrade/downgrade/upgrade | PASS | Core tables created and dropped/recreated correctly |
| 2026-12-11 | Live Uvicorn health verification | PASS | `/health/live`, `/health/ready`, and `/openapi.json` returned expected responses |
| 2026-12-11 | Frontend Vitest suite | PASS | 2 component tests passed |
| 2026-12-11 | Frontend lint/build | PASS | Oxlint passed; Vite production build passed |
| 2026-12-11 | Integrated preview and login check | PASS | Vite preview and `/health/ready` responded; login returned an access token |
| 2026-12-11 | Integration adapter suite | PASS | 6 Wazuh/Nuclei mock and scope tests passed |
| 2026-12-11 | Full backend suite after workflow expansion | PASS | 29 tests passed |
| 2026-12-11 | Frontend suite/lint/build after workflow expansion | PASS | 3 tests passed; Oxlint passed; Vite build passed |
| 2026-12-11 | Live browser workflow | PASS | Login, dashboard, asset persistence, report history, audit, settings, integrations, logout, and protected route verified |
| 2026-12-11 | Alembic upgrade and preserved row counts | PASS | Head `b75715e94ed2`; 1 asset, 1 scan, 3 audit events, 2 reports preserved |
| 2026-12-11 | `npm audit --omit=dev` | PASS | 0 production vulnerabilities |
| 2026-12-11 | `pip check` | PASS | No broken requirements |
| 2026-12-11 | Docker Compose config | PASS | Compose document renders successfully |
| 2026-12-11 | Docker image builds | BLOCKED | Credential/WSL metadata access failed before image metadata or build could complete |
| 2026-12-11 | Backend suite with RBAC and tenant isolation | PASS | 33 tests passed |
| 2026-12-11 | Docker credential-root-cause workaround | PASS | Backend and frontend images built with isolated `/tmp/aegis-docker-config`; existing Docker credentials unchanged |
| 2026-12-11 | Independent AEGIS Compose startup | PASS | Postgres, backend, and frontend healthy under `aegis-security-platform` |
| 2026-12-11 | Container restart persistence | PASS | AEGIS asset remained after restarting all AEGIS containers |
| 2026-12-11 | Playwright critical workflow | PASS | 1 test passed for login, asset, scan, report, audit, and logout |
| 2026-12-11 | Local migration to RBAC head | PASS | `c9d3a84rbac`; existing organization, asset, scan, audit, and report row counts preserved |
| 2026-12-11 | PostgreSQL container migration head | PASS | `c9d3a84rbac` confirmed with `alembic current` |
| 2026-12-12 | HTTP-only cookie login and logout | PASS | Cookie session and logout regression tests passed |
| 2026-12-12 | Expanded Wazuh/Nuclei adapters | PASS | 15 adapter tests passed |
| 2026-12-12 | Finding duplicate and cross-asset tests | PASS | Duplicate 409 and cross-tenant asset 404 behavior passed |
| 2026-12-12 | Asset search/pagination test | PASS | Filtered totals and matched items passed |
| 2026-12-12 | Container rebuild with secure env | PASS | Random env-file deployment reached backend and frontend |
| 2026-12-12 | Container cookie Playwright E2E | PASS | 1 critical workflow passed through nginx and PostgreSQL |
| 2026-12-12 | Browser responsive check | PASS | AEGIS login had no overflow at 320px; no DEVFORGE branding found |
| 2026-12-12 | Container migration head | PASS | PostgreSQL reached `d1e7f3finding` |
| 2026-12-12 | Final frontend unit suite | PASS | 3 Vitest tests passed |
| 2026-12-12 | Final frontend Playwright suite | PASS | 2 tests passed: critical workflow and 320px overflow |
| 2026-12-12 | Frontend TypeScript check | PASS | `npx tsc -b --pretty false` passed from `frontend/` |
| 2026-12-12 | Final backend suite | PASS | 55 pytest tests passed |
| 2026-12-12 | Final backend coverage | PASS | 81.54% coverage with 80% threshold |
| 2026-12-12 | Ruff | PASS | All backend checks passed |
| 2026-12-12 | pip-audit | PASS | No known vulnerabilities found |
| 2026-12-12 | README local-link verification | PASS | All README local links resolve |
| 2026-12-12 | Screenshot verification | PASS | 9 real PNGs captured from the running AEGIS frontend |
| 2026-12-12 | DEVFORGE branding scan | PASS | No DEVFORGE branding in README or AEGIS frontend/source |
| 2026-12-12 | Final backend coverage gate | PASS | 51 tests passed; 81.82% coverage |
| 2026-12-12 | HTTP-only session cookie and logout regressions | PASS | Cookie login and logout behavior passed |
| 2026-12-12 | Wazuh/Nuclei expanded mock adapters | PASS | 15 adapter tests passed, including auth, retry, timeout, binary, and output controls |

## Scan lifecycle final audit (2026-12-13)

| Check | Result | Evidence |
|---|---|---|
| Backend suite and coverage | PASS | 64 tests passed; 86.50% total coverage (80% gate) |
| Scanner and worker lifecycle | PASS | Controlled local subprocess covered success, missing binary, timeout with child termination, actual cancellation, persisted results/findings, queued and expired-running recovery, and duplicate claims |
| API lifecycle and tenant controls | PASS | Scan creation reached the lifespan worker and `NucleiAdapter.execute()`; results appeared in scan history and findings; authentication, write permissions, cross-tenant list/cancel/finding isolation passed |
| Ruff and Python dependency consistency | PASS | Ruff passed; `pip check` reported no broken requirements |
| Dependency vulnerability checks | PASS WITH SCOPE NOTE | `npm audit --omit=dev` found 0 vulnerabilities; `pip-audit` found no known dependency vulnerabilities but could not audit the local unpublished project package |
| Frontend | PASS | 4 Vitest tests; Oxlint, TypeScript build, Vite production build, and production dependency tree passed |
| Playwright | DISCOVERY PASS; EXECUTION DEFERRED | Both E2E cases are discovered; execution was deferred because the configured workflow writes demo assets/reports to the currently running persistent database |
| Alembic chain | PASS | Disposable SQLite migration from `e2f8b6session` to `f9b37cscan`; existing scan/finding rows and values were preserved |
| Docker | PASS | Compose config validated; updated backend/frontend images built without replacing running services |
| Existing deployment | PRESERVED, NOT UPGRADED | Running AEGIS services remained healthy; PostgreSQL revision remained `e2f8b6session`; the new scan migration was not applied to that database |
| Repository diff | PASS | `git diff --check` passed; this audit added no staging, commit, or push |

## Security and role-aware UI verification (2026-12-13)

| Check | Result | Evidence |
|---|---|---|
| Backend regression suite and coverage | PASS | 70 tests passed; 87.20% total coverage met the 80% gate |
| Authentication and authorization regressions | PASS | Required signing secret, active-user/current-membership/current-role checks, and bearer-token logout revocation are covered |
| Backend static/dependency checks | PASS | Ruff passed; `pip check` reported no broken requirements |
| Organization-user listing runtime | PASS | Browser-discovered SQLAlchemy row-unpacking 500 was fixed; direct API test added; disposable-browser list/create/logout workflows passed |
| Frontend role-aware action tests | PASS | 12 Vitest tests passed, including admin user creation, auditor read-only asset actions/report export, and scan-operator scan controls |
| Frontend static/build checks | PASS | Oxlint, TypeScript build, and Vite production build passed |
| Docker Compose configuration | PASS | Compose config passed with the example env file |
| README local links | PASS | 12 local links and screenshot paths resolved |
| Running Compose services | PRESERVED, NOT UPDATED | Existing services remained running; backend and PostgreSQL reported healthy; image builds did not replace containers or run migrations |
| Worktree hygiene | PASS | Staged and unstaged diff checks passed; existing staged/unstaged/untracked work was preserved |

## Frontend and accessibility browser verification (2026-12-13)

| Check | Result | Evidence |
|---|---|---|
| Playwright route and workflow suite | PASS | 9 tests passed in Chromium: login/logout, dashboard, assets, findings, scans, audit, integrations, reports, settings, users, desktop/tablet/mobile overflow, role navigation, and keyboard focus |
| Automated axe WCAG audit | PASS | Login, dashboard, and eight major routes passed WCAG 2 A/AA, 2.1 A/AA, and 2.2 AA tag checks with zero reported violations |
| Screenshots | PASS | 12 actual browser screenshots were written under `docs/screenshots/final/` |
| Manual screen-reader verification | NOT RUN | No named NVDA/VoiceOver and application pair was available |
| 200% zoom verification | NOT RUN | Viewport and page-overflow checks passed; browser 200% zoom was not performed |

## Disposable PostgreSQL migration and backup verification (2026-12-13)

| Check | Result | Evidence |
|---|---|---|
| Disposable PostgreSQL migration | PASS | Full chain upgraded successfully on PostgreSQL 16 to `f9b37cscan` |
| Disposable SQL dump and restore | PASS | Restore preserved 1 organization and 1 asset and restored `alembic_version` `f9b37cscan` |
| Persistent PostgreSQL read-only backup | PASS | Repository backup script wrote `/tmp/aegis-persistent-pre-deployment.sql`, mode `600`, SHA-256 `6916e80bc5225a72e0ae98aa418a8dc5d0aa8488dc0361a2ebbd4d1f0f5f397e` |
| Persistent migration state | UNCHANGED | Running PostgreSQL remained at `e2f8b6session`; no persistent migration was applied |

## Approved deployment plan — execute only after explicit authorization

1. Verify the persistent backup:
   ```bash
   sha256sum /tmp/aegis-persistent-pre-deployment.sql
   stat -c '%n %s bytes mode=%a' /tmp/aegis-persistent-pre-deployment.sql
   ```
2. Recreate an independent backup at a secure retention location:
   ```bash
   AEGIS_ENV_FILE=/tmp/aegis-docker.env \
   AEGIS_BACKUP_FILE=/secure/retention/aegis-pre-f9b37cscan.sql \
   ./scripts/backup-postgres.sh
   ```
3. Build without changing running containers:
   ```bash
   docker compose --env-file /tmp/aegis-docker.env \
     -p aegis-security-platform \
     -f infrastructure/docker-compose.yml build backend frontend
   ```
4. Confirm current revision and row counts, preserving them before migration:
   ```bash
   docker exec aegis-security-platform-backend-1 alembic current
   docker exec aegis-security-platform-postgres-1 \
     psql -U aegis -d aegis -c 'SELECT count(*) FROM organizations;'
   ```
5. After backup and review approval, replace backend/frontend only. The backend entrypoint runs `alembic upgrade head`, migrating the existing PostgreSQL volume non-destructively:
   ```bash
   docker compose --env-file /tmp/aegis-docker.env \
     -p aegis-security-platform \
     -f infrastructure/docker-compose.yml up -d --build backend frontend
   ```
6. Verify without destructive cleanup:
   ```bash
   docker compose --env-file /tmp/aegis-docker.env \
     -p aegis-security-platform \
     -f infrastructure/docker-compose.yml ps
   curl --fail http://127.0.0.1:8000/health/ready
   docker exec aegis-security-platform-backend-1 alembic current
   ```

Do not use `down -v`, volume/network prune, or database reset commands.
