# Product Requirements

## MVP goal

AEGIS provides one authorized workspace for assets, security events, vulnerability findings, controlled scan jobs, integrations, risk prioritization, audit records, and reports.

## MVP modules

1. Authentication and session management.
2. Organizations and workspace isolation.
3. Users and role-based permissions.
4. Asset inventory and asset ownership.
5. Security event ingestion and normalized event history.
6. Vulnerability findings from approved sources.
7. Scan target registration and controlled scan job management.
8. Duplicate detection and finding lifecycle.
9. Risk prioritization based on severity, exposure, asset criticality, source confidence, and evidence recency.
10. Integration configuration and health.
11. Report generation and export.
12. Audit logs and security settings.

## MVP workflows

- An administrator creates an organization, invites users, and assigns roles.
- An integration imports Wazuh agents or alerts.
- A technician registers an asset and associates evidence to it.
- An authorized operator submits a Nuclei scan for an approved in-scope target.
- AEGIS normalizes results into findings, detects duplicates, calculates risk, and preserves source provenance.
- Users filter findings, assign remediation status, and generate a report.

## Roles

- `organization_admin`: organization settings, users, integrations, and reports.
- `security_analyst`: assets, events, findings, reports, and scan approval.
- `scan_operator`: approved scan creation and scan status only.
- `auditor`: read-only audit and report access.

## Acceptance requirements

- No organization can read or mutate another organization's records.
- Every finding retains source, source identifier, first seen, and last seen.
- Arbitrary public scan targets are denied unless explicit authorization and scope checks pass.
- API responses use stable pagination and error formats.
- Demo data is clearly labeled and never mixed with real operational data.
