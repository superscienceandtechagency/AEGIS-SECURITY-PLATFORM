# Architecture

## Deployment shape

AEGIS starts as a modular monolith:

- React/TypeScript frontend.
- Python/FastAPI backend.
- PostgreSQL for transactional persistence.
- Optional Redis and worker queue only after measured need.
- Wazuh accessed as an external service through an adapter.
- Nuclei executed through an isolated worker process.

## Backend modules

- `app.config`: typed environment configuration and startup validation.
- `app.api`: versioned routers and request/response contracts.
- `app.auth`: password hashing, sessions/tokens, and authorization dependencies.
- `app.organizations`: organizations and membership.
- `app.assets`: asset inventory and ownership.
- `app.events`: normalized security events.
- `app.findings`: normalized findings, deduplication, and risk scoring.
- `app.scans`: scan approvals, jobs, scopes, and execution state.
- `app.integrations`: Wazuh and Nuclei adapter lifecycle.
- `app.reports`: report generation and exports.
- `app.audit`: immutable audit records.

## Adapter contract

Adapters expose configuration validation, health, authentication, retrieval or execution, normalization, version information, and explicit errors. Wazuh and Nuclei implementations remain independently replaceable.

## Data flow

1. External adapter retrieves or executes source data.
2. Source payload passes schema validation.
3. AEGIS normalizes and preserves source provenance.
4. Asset association and duplicate detection run inside transactions.
5. Risk scoring updates derived values.
6. The API and dashboard expose the normalized record.
7. Security-relevant actions append audit records.

## Cross-cutting concerns

- Structured JSON logs with correlation IDs.
- UTC timestamps with timezone-aware database types.
- Transactional persistence and migration control.
- Explicit HTTP errors and stable problem responses.
- Health endpoints independent of external integration health.
- Least-privilege service credentials.
- No secret values in logs or API responses.
