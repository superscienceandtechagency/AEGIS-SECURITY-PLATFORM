# License Compliance

This document is an engineering compliance baseline, not legal advice. Ambiguous obligations require qualified review.

## Classification summary

| Item | Classification | Basis |
|---|---|---|
| Wazuh `v4.14.11` source | YELLOW | GPL-2.0 license text and an OpenSSL linking exception; redistribution and derivative-work obligations require case-specific review |
| Nuclei `v3.11.1` source | GREEN | MIT license text verified from the release tag |
| Nuclei templates `v10.5.4` | YELLOW | Official repository reports MIT, but templates can include third-party material and individual provenance must be retained |
| Wazuh logos and trademarks | UNVERIFIED | No definitive official trademark policy was located during the current audit |
| ProjectDiscovery/Nuclei trademarks | UNVERIFIED | Separate branding approval should be confirmed before commercial logo use |

## Wazuh

- Repository: https://github.com/wazuh/wazuh
- Release: `v4.14.11`
- License text URL: https://github.com/wazuh/wazuh/blob/v4.14.11/LICENSE
- Engineering interpretation:
  - AEGIS may call Wazuh APIs without copying Wazuh source for the proposed modular integration.
  - If AEGIS forks or redistributes Wazuh source/components, Wazuh's GPL-2.0 terms and source-disclosure obligations require review.
  - Preserve component license notices and do not imply Wazuh endorsement.

## Nuclei

- Engine repository: https://github.com/projectdiscovery/nuclei
- Engine release: `v3.11.1`
- License text URL: https://github.com/projectdiscovery/nuclei/blob/v3.11.1/LICENSE.md
- Templates repository: https://github.com/projectdiscovery/nuclei-templates
- Templates release: `v10.5.4`
- Engineering interpretation:
  - Retain the MIT copyright notice and license text for redistributed Nuclei source or binaries as applicable.
  - Retain template source URLs and attribution in findings and exported reports.
  - Review any custom or third-party templates individually.

## Attribution strategy

- Use text-only product names unless written brand approval is obtained.
- Preserve source URL, version/tag, template ID, author field, and license metadata in normalized findings.
- Do not copy Wazuh or ProjectDiscovery logos into AEGIS assets until trademark status is verified.
