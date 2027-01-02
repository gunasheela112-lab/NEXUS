# NEXUS operator authentication

Network API routes require a live NEXUS operator session. Static external-anchor tokens are not accepted by the network API.

## First administrator setup

1. Start NEXUS with a strong, unique `NEXUS_IDENTITY_BOOTSTRAP_TOKEN` environment variable (at least 32 characters).
2. Keep that value in the local environment or deployment secret store. Do not commit it, paste it into issues, or place it in screenshots.
3. Call the one-time bootstrap endpoint from a trusted local terminal:

```bash
curl -X POST http://127.0.0.1:8000/api/v1/identity/bootstrap \
  -H "Content-Type: application/json" \
  -d '{"username":"<admin-username>","password":"<strong-password>","bootstrap_token":"<bootstrap-token>"}'
```

The bootstrap endpoint creates the first administrator only. It refuses subsequent bootstrap attempts. Once the administrator is created, remove `NEXUS_IDENTITY_BOOTSTRAP_TOKEN` from the runtime environment.

## Sign-in abuse protection

The sign-in endpoint allows up to five attempts from the same direct client address in a rolling 15-minute window. A further attempt receives HTTP 429 with a `Retry-After` header. A successful sign-in clears that source's attempt window.

The limiter is process-local and keeps source addresses in memory only; it does not write them to the NEXUS database or application logs. Attempt reservation is atomic within a process. It is a basic local-use safeguard, not a distributed rate limiter. When running multiple workers or behind a reverse proxy, deploy an appropriately shared rate limiter and configure trusted proxy handling before relying on source-based limits. Forwarded client-address headers are deliberately ignored.

## Dashboard sign-in

Open the local dashboard and sign in with the operator username and password. The dashboard keeps the returned bearer token in JavaScript memory only. It is not written to localStorage, sessionStorage, cookies, URLs, or logs. Refreshing the page ends the browser-side session and requires another sign-in.

Sign out to revoke the current server-side session. Sessions expire after the configured eight-hour lifetime. Deactivated operator accounts have their sessions revoked.

Operator session rows that have been expired or revoked for more than 30 days are pruned opportunistically during successful sign-in. Recent revoked/expired rows are retained for the short retention window; session tokens themselves are stored only as hashes.\n\n## Operator administration

An administrator can create analyst or administrator accounts through the identity API:

```bash
curl -X POST http://127.0.0.1:8000/api/v1/identity/operators \
  -H "Authorization: Bearer <admin-session-token>" \
  -H "Content-Type: application/json" \
  -d '{"username":"<analyst-username>","password":"<strong-password>","role":"analyst"}'
```

Do not put real usernames, passwords, tokens, device identifiers, or network observations in repository examples or tests.

## Authorization policy

- All `/api/v1/network/*` endpoints require a live operator session with at least the analyst role.
- Administrator sessions inherit analyst access.
- `POST /api/v1/network/security/threat-intelligence/import` additionally requires the administrator role.
- Missing, invalid, expired, revoked, or deactivated sessions receive HTTP 401.
- A valid analyst session attempting the administrator-only import receives HTTP 403.
- The external evidence-anchor API retains its separate authorization policy.

NEXUS should remain bound to trusted local use until the deployment has been reviewed for its intended network exposure, TLS, secret management, and operational controls.
