# Integration Status

## Wazuh

- Status: **PARTIALLY VERIFIED**
- Verified: adapter health response handling, unauthorized credentials, timeout/unavailable branches, alert normalization, severity mapping, source and rule provenance.
- Not verified: live agent inventory, live alert retrieval, and persistence against an authorized Wazuh server.
- Blocker: no Wazuh endpoint or API credentials are available in this environment.

## Nuclei

- Status: **PARTIALLY VERIFIED**
- Verified: strict host allowlist scope, explicit approval gate, template identifier validation, timeout/recovery branches, malformed JSON handling design, and result normalization.
- Not verified: real subprocess execution and ingestion against an authorized controlled target.
- Blocker: no Nuclei binary or authorized target is available in this environment.

## Unified normalization

- Wazuh and Nuclei findings share source, source identifier, asset identifier, title, severity, and risk fields.
- External source and provenance remain independently identifiable.
