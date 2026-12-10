# Dependency Inventory

## Proposed application dependencies

No application dependencies are installed yet. Dependency files do not exist.

| Dependency | Proposed role | License status | Version status |
|---|---|---|---|
| FastAPI | Backend HTTP API | UNVERIFIED until package metadata is pinned | Proposed, not installed |
| SQLAlchemy | ORM | UNVERIFIED until package metadata is pinned | Proposed, not installed |
| Alembic | Database migrations | UNVERIFIED until package metadata is pinned | Proposed, not installed |
| PostgreSQL | Persistent database | UNVERIFIED until exact distribution is selected | Proposed, not installed |
| React | Frontend UI | UNVERIFIED until package metadata is pinned | Proposed, not installed |
| TypeScript | Typed frontend | UNVERIFIED until package metadata is pinned | Proposed, not installed |
| Vite | Frontend build | UNVERIFIED until package metadata is pinned | Proposed, not installed |

## External integration components

| Component | Exact audited version | Repository | License classification |
|---|---|---|---|
| Wazuh | `v4.14.11` | https://github.com/wazuh/wazuh | YELLOW |
| Nuclei | `v3.11.1` | https://github.com/projectdiscovery/nuclei | GREEN |
| Nuclei templates | `v10.5.4` | https://github.com/projectdiscovery/nuclei-templates | YELLOW |

## Dependency control requirements

- Pin exact versions or immutable hashes in manifests or deployment files.
- Generate lockfiles and a machine-readable SBOM.
- Record transitive licenses and security advisories.
- Review GPL-related redistribution conditions before packaging Wazuh components.
- Do not install an integration dependency until its manifest and destination are reviewed.
