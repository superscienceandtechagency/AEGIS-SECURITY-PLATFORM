# Security Requirements

## Authentication

- Password credentials use an established adaptive password hashing library.
- Access tokens are short-lived.
- Refresh or session handling requires secure rotation and revocation.
- Failed login behavior does not reveal account existence.

## Authorization

- Deny-by-default permission checks at API dependencies.
- Organization membership and role permissions are both required.
- Administrative operations require organization-admin or stronger scope.
- Scan operations require target ownership and scan authorization.

## Nuclei controls

- Explicit target ownership record.
- Strict scheme, host, port, and CIDR scope validation.
- Explicit approval and expiration.
- Deny private service ranges unless a separate controlled lab policy is enabled.
- Disabled code, headless, and fuzz features unless separately authorized.
- Worker isolation, timeout, output limits, and immutable audit records.

## Wazuh controls

- TLS verification enabled by default.
- Least-privilege API credentials.
- Secret values omitted from read APIs and logs.
- Connection timeout and malformed response handling.

## General controls

- Input validation at API and integration boundaries.
- Parameterized database queries.
- Security headers and CORS allowlists.
- Audit logs for authentication, access changes, configuration, and scans.
- Dependency and secret scanning in verification.
- Least-privilege Docker and worker execution.
