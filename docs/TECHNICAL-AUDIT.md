# Technical Audit

Audit date: 2026-12-11

## Wazuh

- Official repository: https://github.com/wazuh/wazuh
- Audited latest release returned by GitHub: `v4.14.11`
- Publication date: `2026-11-25T15:19:41Z`
- Release URL: https://github.com/wazuh/wazuh/releases/tag/v4.14.11
- Architecture: agent, Wazuh server, Wazuh indexer, and Wazuh dashboard.
- Integration: authenticated REST API; JWT authentication; HTTPS; Wazuh RBAC; Wazuh Query Language filtering.
- Relevant workflows: agent inventory/status, alerts and security events, manager control, FIM, MITRE ATT&CK, users and roles.
- License: Wazuh source tag `v4.14.11` contains a GPL-2.0-class license text with an OpenSSL linking exception subject to the stated source-file conditions.
- Maintenance: latest release data is available from the official GitHub repository.
- Integration decision: **INTEGRATE** through an isolated adapter. AEGIS will not redistribute or fork Wazuh core for the initial platform.
- Security model: credentials must remain server-side; TLS verification must be enabled; API access must use least-privilege credentials.
- Blocker: no real Wazuh server or credentials are present in this environment.

## Nuclei

- Official engine repository: https://github.com/projectdiscovery/nuclei
- Audited latest release returned by GitHub: `v3.11.1`
- Publication date: `2026-08-08T12:21:41Z`
- Release URL: https://github.com/projectdiscovery/nuclei/releases/tag/v3.11.1
- Official templates repository: https://github.com/projectdiscovery/nuclei-templates
- Audited templates tag: `v10.5.4`
- Execution model: local CLI, URL/list inputs, template and severity/tag filters, isolated subprocess or worker process.
- JSON output: the implementation must validate JSON Lines or JSON document output before ingestion.
- License: MIT for the nuclei engine repository license text at release `v3.11.1`.
- Templates: MIT according to the GitHub license metadata for the official templates repository.
- Security implications: unrestricted target input can enable unauthorized scanning; code templates, headless mode, and fuzzing must remain disabled unless separately approved.
- Integration decision: **INTEGRATE** through a highly constrained adapter with authorization, target ownership, scope validation, explicit approval, isolation, timeout, and audit requirements.
- Local application execution is verified through the durable worker and controlled fake executable tests. The Docker backend does not bundle Nuclei; real-binary verification and an explicitly authorized local target remain blocked.

## Integration decisions

| Component | Decision | AEGIS ownership |
|---|---|---|
| Wazuh core | EXTERNAL SERVICE | AEGIS owns adapter, normalization, persistence, correlation, and UI |
| Wazuh API | INTEGRATE | AEGIS owns credential validation and retrieval workflows |
| Nuclei CLI | INTEGRATE | AEGIS owns constrained execution, scope, and audit |
| Nuclei templates | CUSTOMIZE / EXTEND with approval | AEGIS will prefer approved templates and preserve template provenance |
| AEGIS normalized findings | BUILD | Original AEGIS core |
| AEGIS risk scoring | BUILD | Original AEGIS core |
| AEGIS asset/finding mapping | BUILD | Original AEGIS core |
| AEGIS cross-source correlation | BUILD | Original AEGIS core |
| Arbitrary public-target scanner endpoint | REJECT | No unrestricted user-controlled execution |
