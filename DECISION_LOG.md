# Decision Log

## Accepted baseline decisions

| Date | Decision | Rationale | Consequence |
|---|---|---|---|
| 2026-12-11 | Preserve `main` and implement on a feature branch | Protects the stable public branch and existing work | Phase work will remain on `feature/phase0-foundation` until verified |
| 2026-12-11 | Use FastAPI, PostgreSQL, SQLAlchemy, Alembic as the proposed backend baseline | Baseline is valid for typed APIs and migrations | Final adoption still subject to Phase 2 architecture verification |
| 2026-12-11 | Use React, TypeScript, Vite as the proposed frontend baseline | Widely supported and compatible with API-first modular development | Final adoption still subject to environment and implementation validation |
| 2026-12-11 | Keep Wazuh and Nuclei isolated from the AEGIS core | Preserves source attribution and independent failure boundaries | Requires adapter and normalization layers |
