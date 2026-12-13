# Database Design

## Core tables

- `organizations`: workspace identity and lifecycle.
- `users`: authentication and profile.
- `roles`: named permissions.
- `organization_memberships`: organization, user, and role assignments.
- `assets`: organization-owned addresses, hostnames, types, and criticality.
- `integrations`: adapter type, configuration, health, and write-only secret reference.
- `security_events`: normalized external events and source provenance.
- `findings`: normalized vulnerabilities, state, risk, and provenance.
- `finding_assets`: asset/finding association.
- `finding_sources`: source-specific identifiers and evidence.
- `scan_authorizations`: owner, scope, approvals, and expiration.
- `scan_jobs`: organization, approved local target, queued/running/terminal state, JSON result summary, error reason, worker lease, and completion timestamps.
- `findings.scan_job_id`: optional foreign key linking a normalized finding to its originating scan.
- `reports`: report metadata and content reference.
- `audit_events`: actor, organization, action, target, result, and request context.

## Data rules

- Every tenant-owned record includes `organization_id`.
- UUID primary keys are used for public identifiers.
- Foreign keys enforce valid relationships.
- Unique constraints cover membership and source-specific finding identity.
- `created_at`, `updated_at`, `first_seen_at`, and `last_seen_at` are UTC-aware.
- Soft delete is used for operational records only where lifecycle requirements justify it.
- Integration secrets are encrypted or externalized; plaintext is never stored in API fields or logs.

## Risk model

Initial score is a documented additive or capped formula based on normalized severity, asset criticality, evidence confidence, internet exposure, and finding recency. The formula is implementation-defined and test-covered; risk labels must not imply a certified CVSS substitute.
