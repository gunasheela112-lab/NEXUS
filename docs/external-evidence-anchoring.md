# NEXUS external evidence anchoring

NEXUS can prepare a privacy-minimised anchor package for an operator to store
outside the NEXUS database.

The package is generated only when the saved snapshot matches its existing
local provenance manifest. It contains only:

- Format and hash algorithm identifiers.
- SHA-256 digest of the saved snapshot.
- Manifest version and original capture timestamp.
- A deterministic anchor reference derived from those fields.

It deliberately excludes case IDs, titles, notes, IP addresses, entity
identifiers, source details, and evidence payloads. Package generation does
not send data to any external service and does not claim that an external
anchor exists.

## Operator workflow

1. Generate the package from a locally verified case.
2. Copy the exact payload to an independently administered immutable or
   append-only store (for example, a separately controlled object-lock store
   or external audit archive).
3. Retain the external system's own timestamp and immutable object/version
   reference alongside the payload.
4. Later retrieve the payload directly from that external store and compare it
   with the current case using `verify_external_anchor_payload`.

A matching payload is useful only when retrieved independently. Do not verify
against a copy stored only in the same NEXUS database.

## Limitations

- This milestone prepares and compares anchor payloads; it does not integrate
  with or upload to a specific provider.
- The external system must have separate administration and access controls.
- Payload equality does not authenticate the provider or prove when the
  provider received the record. Preserve the provider's own receipt and
  immutable version metadata.
- SHA-256 digest equality does not prove source authenticity, event accuracy,
  or completeness of evidence.
- An attacker able to replace both the local database and the external record
  can defeat the control.
- No external network requests are made by NEXUS as part of this feature.

All tests use synthetic records. Never export original evidence snapshots or
case notes merely to establish an integrity anchor.


## External receipt consistency checks

NEXUS can validate a provider/operator receipt supplied as JSON through
`verify_external_anchor_receipt`. The expected receipt format is
`nexus-external-anchor-receipt-v1` and includes:

- Provider label and object reference/version.
- Timezone-aware ISO 8601 storage timestamp.
- SHA-256 digest of the exact canonical anchor payload.
- Retention mode (`immutable`, `append_only`, or `unspecified`).
- Optional timezone-aware retention-until timestamp.

The verifier checks required fields, supported values, timestamp syntax, and
that the receipt digest matches the package generated from the current
locally verified case. A consistent receipt is labelled
`receipt_consistent_unverified`, never authenticated.

This is deliberately not cryptographic provider verification. A JSON receipt
can be fabricated or altered. Provider signatures, authenticated API
responses, independently trusted timestamps, object-lock configuration, and
retention enforcement require a provider-specific integration and trust
configuration. NEXUS makes no network requests in this milestone.
