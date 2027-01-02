# NEXUS evidence integrity seals

NEXUS can optionally attach a local HMAC-SHA256 integrity seal to each
cross-layer evidence record. The seal covers the canonical JSON representation
of the evidence item, including its collection provenance and registry-match
assessment. Changing any covered field causes verification to fail.

Configure the secret outside source control:

- `NEXUS_EVIDENCE_SIGNING_KEY`: a randomly generated secret of at least 32
  UTF-8 bytes.
- `NEXUS_EVIDENCE_SIGNING_KEY_ID`: an optional non-secret label (default
  `local-hmac-v1`) used to identify the configured key version.

Do not commit the secret, place it in examples, or expose it through API
responses or logs. Use a secret manager or protected runtime environment in
deployment. Back up and rotate keys deliberately: records sealed with an old
key cannot be verified using a different key unless the old key remains
available through a controlled verification process. The current implementation
verifies only against the one active configured key; a key-ID mismatch fails
closed.

Without a valid key, evidence is explicitly marked unsealed. Keys shorter than
32 bytes and invalid key labels are rejected. Verification reports missing
seals, unavailable/invalid configuration, unsupported algorithms, key mismatch,
and content mismatch distinctly.

This is a **symmetric HMAC integrity seal**, not an asymmetric digital
signature. Anyone who possesses the shared secret can create valid seals.
It does not independently authenticate the collector, prove when evidence was
created, prevent deletion/replay, or protect against an attacker who can alter
both the data and access the secret. A seal verifies only that the current
record matches a record sealed by a holder of the same secret. Keep database
access and signing secrets protected separately.

The seal is attached to evidence during cross-layer investigation and follows
that evidence into the resulting correlations and saved case snapshots.
No secret or real network identifier is included in repository fixtures.
