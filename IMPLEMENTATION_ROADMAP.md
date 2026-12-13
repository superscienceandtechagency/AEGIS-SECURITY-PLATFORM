# Implementation Roadmap

## Execution scope

This roadmap covers phase 0 through phase 5. Overall product scope remains 100%; phases 0-5 account for 67 weighted percentage points.

## Phase 0 - Foundation

1. Repository and GitHub baseline.
2. Local toolchain baseline.
3. Repository conventions and environment template.
4. Directory structure and project documentation.
5. Verification evidence.

## Phase 1 - Research and compliance

1. Select exact Wazuh and Nuclei releases.
2. Audit source, architecture, licenses, and operational risks.
3. Create the required compliance documents.
4. Decide keep/integrate/customize/extend/reject boundaries.

## Phase 2 - Requirements and architecture

1. Approve MVP modules and data boundaries.
2. Specify API, database, security, and architecture.
3. Define UI system and screen specifications.

## Phase 3 - Backend core

1. Scaffold FastAPI application.
2. Add PostgreSQL migrations and core models.
3. Implement authentication, RBAC, and normalized findings.
4. Add APIs and tests.

## Phase 4 - Frontend

1. Scaffold React/TypeScript application.
2. Implement authentication and protected layouts.
3. Build API-backed core screens.
4. Add component and routing tests.

## Phase 5 - Integrations

1. Implement adapter contracts.
2. Add Wazuh health, agent, and event workflows.
3. Add Nuclei authorization, scope, execution, and ingestion.
4. Verify mocks and any authorized real services.

## Remaining phases

- Phase 6: Deployment hardening and independent operations — Docker isolation implemented; production qualification remains.
- Phase 7: Production observability and release controls — NOT STARTED.
- Phase 8: Operational integrations and automation — partially represented by adapters; external verification blocked.
- Phase 9: Final external validation and production qualification — BLOCKED - EXTERNAL DEPENDENCY.
