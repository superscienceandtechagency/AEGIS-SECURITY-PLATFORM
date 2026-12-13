# Integration Status

## Wazuh

- Status: **PARTIALLY VERIFIED**
- Verified: adapter health response handling, unauthorized credentials, timeout/unavailable branches, alert normalization, severity mapping, source and rule provenance.
- Not verified: live agent inventory, live alert retrieval, and persistence against an authorized Wazuh server.
- Blocker: no Wazuh endpoint or API credentials are available in this environment.

## Nuclei

- Status: **LOCAL EXECUTION PATH VERIFIED; REAL INTEGRATION BLOCKED**
- Verified: scan creation reaches `NucleiAdapter.execute()` through the lifespan-managed database worker; atomic claims prevent concurrent duplicate execution; queued and expired running jobs recover; subprocess timeout and process-group cancellation terminate the controlled child process; normalized results and findings persist under the scan's organization.
- Scope: the application worker only accepts `localhost` and `127.0.0.1`; explicit approval is required.
- Test boundary: lifecycle tests use a controlled fake executable and never send scan traffic to a network target.
- Not verified: execution by the real Nuclei binary against an authorized local service.
- Blocker: Nuclei is not bundled in the backend image and no authorized target is available.

## Local UI status

- Wazuh and Nuclei status are derived from environment configuration and binary detection.
- Nuclei configuration uses the same `NUCLEI_BIN` and `NUCLEI_TIMEOUT_SECONDS` names in the Python settings and Docker Compose environment.
- The Integrations page does not display mock findings or fabricated connection health.

## Real integration status

- Wazuh: `BLOCKED — EXTERNAL DEPENDENCY`; no real server or credentials were available.
- Nuclei worker, process management, persistence, recovery, and API authorization: locally implemented and deterministically tested.
- Real Nuclei binary and authorized target: `BLOCKED — EXTERNAL DEPENDENCY`.
- Adapter contract and controlled subprocess tests do not establish a real external connection.

## Unified normalization

- Wazuh and Nuclei findings share source, source identifier, asset identifier, title, severity, and risk fields.
- Nuclei findings also retain the `scan_job_id` relationship and organization ownership.
- External source and provenance remain independently identifiable.
