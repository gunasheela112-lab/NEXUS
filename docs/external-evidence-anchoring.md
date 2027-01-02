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


## Cryptographically authenticated receipt signatures

NEXUS now provides a provider-neutral Ed25519 detached-signature verifier:
`verify_external_anchor_receipt_signature(receipt, trusted_public_keys)`.

The verifier:

- Accepts Ed25519 signatures encoded as Base64.
- Uses a key ID to select a Base64-encoded 32-byte raw Ed25519 public key.
- Verifies a deterministic canonical JSON representation of all receipt fields,
  excluding only the detached signature; the algorithm and key ID are themselves signed.
- Rejects unsupported algorithms, missing/untrusted keys, malformed key/signature
  lengths, invalid Base64, and modified receipt content.
- Returns `signature_verified` only after cryptographic verification succeeds.

### Trust configuration

The `trusted_public_keys` mapping must be supplied by trusted local operator
configuration, for example:

```python
trusted_public_keys = {
    "archive-key-2027": "<base64-encoded raw Ed25519 public key>"
}
```

Do not accept the public key from the receipt itself as a trust anchor. The
public key must be obtained and verified out-of-band, then protected against
unauthorised changes. The provider or external archive must sign the canonical
receipt with its corresponding private key. The private key must remain with
the provider and must never be committed to NEXUS.

A verified signature proves that the signed receipt content was produced by
whoever controls the private key corresponding to the configured public key.
It does not by itself prove the provider actually stored the object, enforce
retention, or provide a trustworthy timestamp. Those claims require an
authenticated provider integration, trusted timestamping, and independent
retention verification.

Signature verification is separate from receipt consistency checking:
first validate the receipt fields and payload digest against the current local
anchor package, then verify the signature against the trusted keyring. Both
checks are required before treating a receipt as consistent and signed.


## Trusted public-key lifecycle

NEXUS now includes `app/services/trusted_external_anchor_keys.py` for a local,
operator-managed Ed25519 public-key registry.

- Register a Base64-encoded raw Ed25519 public key with a key ID and a
  timezone-aware validity window. Registration always starts as
  `pending_review`; it does not make the key trusted.
- Before activation, an operator must obtain the key fingerprint through an
  independent channel and compare it with the registry's SHA-256 fingerprint.
  The operator can then activate, reject, or return the key to review.
- Only activated keys inside their validity windows are supplied to the
  receipt signature verifier.
- Revocation immediately removes a key from the active verification keyring.
  For rotation, register and independently verify the replacement key, then
  activate it and revoke the old key.
- Listing returns key IDs, fingerprints, status, and validity metadata, but
  does not expose the stored Base64 public-key material.
- Registration, review, and revocation events are recorded in an append-only
  SQLite audit table under normal SQL operations.

Use `verify_external_anchor_receipt_with_registry` to verify a receipt using
only active registry keys. Key lifecycle operations are currently service-level
functions, not public API endpoints. Do not expose them through an API until
authentication, authorisation, and operator-role controls exist.

The registry stores public keys only. It never stores or generates provider
private keys. The audit triggers are not tamper-proof against an administrator
who can modify the SQLite database or schema. Activation is an operator
attestation that the key fingerprint was checked out-of-band; it is not an
independent certificate authority or automatic proof of provider identity.


## End-to-end external anchor verification

Use `verify_external_anchor_end_to_end(case_id, receipt, db_path=None)` when
an operator retrieves a receipt from an independently administered archive.
The function combines the three required checks in order:

1. **Local provenance:** the current saved case snapshot must still match its
   local provenance manifest.
2. **Receipt consistency:** the receipt must have the supported format and
   required metadata, and its payload SHA-256 must match the exact digest-only
   anchor package generated for the current case.
3. **Trusted signature:** the receipt's Ed25519 signature must verify using an
   active, currently valid public key in the operator-managed registry.

The result distinguishes:

- `local_integrity_not_verified`: local snapshot provenance is unavailable or
  does not match.
- `receipt_inconsistent`: receipt fields or payload digest do not match.
- `receipt_consistent_signature_unverified`: local provenance and digest
  consistency pass, but no trusted valid signature was established.
- `external_anchor_verified`: all three checks pass.

Only the last status sets `external_anchor_verified` to true. A valid signature
alone is not enough, and a matching digest alone is not enough.

This result means the receipt content is signed by the key that an operator
approved out-of-band and that it describes the expected anchor payload. It
still does not independently prove the provider physically retained the object,
enforced immutability, or supplied an accurate timestamp. Those claims require
provider-specific authenticated integration or independent audit evidence.
No external network request or storage operation is performed by this function.


## Authenticated external anchor API

The following endpoints are available under
`/api/v1/security/external-anchors`:

- `POST /cases/{case_id}/verify` — analyst or admin role; verifies a supplied
  receipt and returns a privacy-minimised result.
- `GET /keys` — admin role; lists key IDs, fingerprints, validity and trust
  status without returning encoded key material.
- `POST /keys` — admin role; registers a public key in `pending_review`.
- `POST /keys/{key_id}/review` — admin role; activates, rejects, or returns
  a key to review.
- `POST /keys/{key_id}/revoke` — admin role; revokes a key immediately.

### Authentication and roles

Configure two separate bearer secrets in the deployment secret manager:

- `NEXUS_ANCHOR_ANALYST_TOKEN`: may verify receipts only.
- `NEXUS_ANCHOR_ADMIN_TOKEN`: may verify receipts and manage trusted public
  keys.

Both values must be at least 32 characters. Admin credentials inherit analyst
verification access. Analyst credentials cannot access key-management routes.
If neither credential is configured, the endpoints fail closed with HTTP 503.
Missing credentials return HTTP 401; insufficient role returns HTTP 403.

Generate high-entropy random values, keep them out of source control and logs,
and rotate them through the deployment secret manager. Use HTTPS at the
deployment edge; bearer tokens must never be sent over plaintext HTTP.
Do not expose these endpoints publicly until HTTPS, secret storage, network
access policy, operational monitoring, and token rotation are configured.

The verification response intentionally omits provider labels and external
object references. It returns only verification status, booleans, signature
metadata, a digest-derived anchor reference, and limitations. The API does not
return saved case snapshots, notes, or evidence payloads.

Key registration, review and revocation are admin-only. Activation remains an
explicit operator attestation after independently checking the public-key
fingerprint; possession of an admin token alone must not replace that
out-of-band verification procedure. Private signing keys are never accepted.

This is a minimal bearer-token role boundary, not a full identity provider.
It does not provide per-user identities, SSO, fine-grained audit attribution,
or rate limiting. Those controls should be added before production exposure.


## Individual operator identity foundation

NEXUS now provides an initial local operator-account system under
`/api/v1/identity`:

- `POST /bootstrap` creates the first administrator exactly once, using
  `NEXUS_IDENTITY_BOOTSTRAP_TOKEN`. Remove that bootstrap secret after setup.
- `POST /login` verifies an account password and issues an opaque bearer
  session token with an eight-hour lifetime.
- `POST /logout` revokes the presented session.
- `GET /operators` lists account metadata (admin only).
- `POST /operators` creates an admin or analyst account (admin only).
- `PATCH /operators/{operator_id}` changes role or active status (admin only).

Passwords are stored as salted PBKDF2-HMAC-SHA256 hashes, never plaintext.
Session tokens are generated randomly; only SHA-256 token digests are stored.
Disabled accounts have their existing sessions revoked, and role changes take
effect on the next authenticated request. The final active administrator
cannot be demoted or disabled.

Individual operator sessions are accepted by the existing role-protected
external-anchor endpoints. The previous shared bearer-token mechanism remains
available temporarily for backward compatibility; deployments should migrate
to individual accounts and then retire shared tokens.

### Deployment precautions

Set a high-entropy, one-time `NEXUS_IDENTITY_BOOTSTRAP_TOKEN` in the deployment
secret manager before creating the first administrator. Use HTTPS for all
authentication requests. Remove the bootstrap token after successful setup.
Do not place passwords, bootstrap tokens, or session tokens in source control,
screenshots, URLs, or logs.

This is an initial single-instance SQLite identity foundation, not a complete
enterprise identity provider. It does not yet include SSO/MFA, password reset
or change workflows, login rate limiting/lockout, per-user audit attribution,
or multi-factor recovery. Protect the database and backups, restrict network
access, configure rate limiting at the deployment edge, and review account
access regularly before production use.
