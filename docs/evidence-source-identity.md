# NEXUS collector source identity configuration

NEXUS can optionally associate its built-in evidence pipelines with stable local
source labels. Configure these values in the runtime environment, not in source
control:

| Evidence category | Environment variable |
| --- | --- |
| DNS answer records | `NEXUS_SOURCE_ID_DNS_ANSWER` |
| Authorised LAN discovery | `NEXUS_SOURCE_ID_LAN_DISCOVERY` |
| Derived service exposure | `NEXUS_SOURCE_ID_SERVICE_EXPOSURE` |
| Saved health alerts | `NEXUS_SOURCE_ID_HEALTH_ALERT` |

Each value is an operator-chosen label of 1–120 characters. Missing, blank,
overlong, or control-character values are ignored. NEXUS does not generate
identities automatically. The caller-supplied `security_event` category is
intentionally excluded from this mapping.

To receive an `operator_attested_match` assessment, register the exact label
under the corresponding source category in the local trusted-source registry,
then complete the operator review and validity-window requirements. Registry
matching uses the same configured SQLite database as the investigation.

These labels provide local configuration consistency, not authentication.
They can be changed by anyone who controls the process environment. They do
not prove the originating system's identity or the integrity or accuracy of
records. A matching registry entry is only an operator attestation. Do not
place real identifiers, credentials, IP addresses, hostnames, or other
sensitive values in these labels. Use synthetic examples in documentation and
tests.

No source IDs are enabled by default. Unconfigured collectors remain
unmatched and untrusted. The feature does not add public registry endpoints,
perform network probes, capture packet payloads, or change network settings.
