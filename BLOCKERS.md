# Blockers

Local scan lifecycle work is implemented and verified. External integration and production qualification blockers remain.

## External verification requirements

- Real Wazuh verification requires accessible authorized Wazuh endpoints and credentials.
- Real Nuclei verification requires an explicitly authorized controlled target and a safe execution environment.
- The Docker backend image does not include a Nuclei binary; real scanner execution remains unavailable until one is provisioned and its local target is authorized.
- Scan authorization is currently an operator confirmation plus a loopback-only allowlist; there is no asset-ownership authorization record or approval expiry. External targets must remain disabled.
- License review may require qualified legal judgment for ambiguous obligations.
- Phase 1 trademark guidance is UNVERIFIED; no commercial logo use is authorized until a definitive official policy is confirmed.
- Wazuh real-service verification is blocked by unavailable endpoints and credentials.
- Nuclei worker, process cancellation, recovery, result persistence, and tenant authorization are verified with controlled local tests; real Nuclei verification is blocked by the unavailable binary and authorized target.
- Docker image builds were resolved with an isolated Docker credential config for public-registry access. No existing Docker credentials were changed.
- Public TLS, DNS, cloud credentials, and external monitoring are not configured.
- Formal penetration testing and real Wazuh/Nuclei verification remain blocked by external authorization and infrastructure.
