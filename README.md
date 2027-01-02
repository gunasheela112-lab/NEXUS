# NEXUS

**Integrated Network Reliability and Cybersecurity Intelligence Platform**

NEXUS is a modular, evidence-oriented platform for understanding network health, observing authorised network changes, correlating security-relevant signals, and supporting structured investigations.

It combines network monitoring and cybersecurity investigation workflows in one extensible Python application. The project is under active development; capabilities and limitations are documented rather than presented as confirmed attack detection.

## Current capability areas

- **Network visibility:** local interface inventory, IPv4/IPv6 and link metadata, traffic counters, authorised private-subnet discovery, and historical observations.
- **Reliability intelligence:** connectivity and health history, traffic comparisons, baselines, behavioural anomalies, performance/degradation indicators, and gateway/DNS context.
- **Security intelligence:** heuristic service-exposure profiles, device-role hints, threat-indicator matching, DNS behaviour analysis, network/security event correlation, and investigation recommendations.
- **Investigation workflow:** analyst signal reviews, network/DNS/cross-layer cases, activity history, prioritisation, outcome tracking, and consolidated reports.
- **Evidence integrity:** source provenance, evidence-to-registry matching, local cryptographic integrity seals, and optional external evidence anchoring with receipt verification.
- **Operator access:** one-time first-admin bootstrap, individual operator accounts, admin/analyst roles, expiring and revocable bearer sessions, sign-in throttling, bounded session-record retention, logout, and account deactivation.
- **Dashboard and API:** browser-based monitoring interface and FastAPI/OpenAPI documentation.

See [Development Status](docs/development-status.md) for the implementation record, [Operator Authentication](docs/operator-authentication.md) for account setup and sign-in, and [Evidence Integrity](docs/evidence-integrity.md) for evidence-handling constraints.

## Quick start — Windows 11

NEXUS supports a local Python workflow and does not require Docker or WSL for the basic application.

1. Install Python 3.12.
2. Open Command Prompt in the NEXUS project directory.
3. Create and activate a virtual environment:

```bat
py -3.12 -m venv .venv
.venv\Scripts\activate
```

4. Install development dependencies and start the application:

```bat
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
python -m uvicorn app.main:app --reload
```

5. Open the local interface:

- Dashboard: http://127.0.0.1:8000/dashboard
- API documentation: http://127.0.0.1:8000/docs
- Health check: http://127.0.0.1:8000/health

Keep the terminal open while using NEXUS. Press `Ctrl+C` to stop the development server.

## Configuration

Copy `.env.example` as a reference for the available settings. The application does not automatically load a `.env` file; configure environment variables in your shell or deployment environment.

The local SQLite database defaults to `data/nexus.db`. You can override it with `NEXUS_DATABASE_PATH`.

Periodic connectivity monitoring is disabled by default. To enable it for the current PowerShell session:

```powershell
$env:NEXUS_MONITORING_ENABLED = "true"
$env:NEXUS_MONITORING_INTERVAL_SECONDS = "60"
```

The first operator administrator is created through the one-time identity bootstrap endpoint. Set a unique, high-entropy `NEXUS_IDENTITY_BOOTSTRAP_TOKEN` (at least 32 characters) in the environment before calling `POST /api/v1/identity/bootstrap`. Remove the bootstrap secret after initial setup. Never commit real credentials or private keys.

## Tests and code quality

Run the automated test suite and lint checks locally:

```bat
python -m pytest -q
python -m ruff check .
```

GitHub Actions validates Python compilation and tests, runs Ruff, and audits Python dependencies. Dependency updates should be merged only after their pull-request checks pass.

## Safe-use boundaries

- Only run LAN discovery on networks and address ranges you are explicitly authorised to assess.
- NEXUS is designed for observation and analyst support. It does not automatically block hosts or change network configuration.
- A responding IP address, open TCP port, DNS anomaly, or heuristic service label is an observation—not proof of device identity, vulnerability, compromise, or attack.
- Threat indicators and DNS evidence must have a documented source and suitable context. Imported indicators are not automatically trustworthy.
- Avoid collecting or committing real personal information, credentials, private keys, raw packet payloads, or identifying network data. Use synthetic fixtures in tests and documentation.
- **Current API access boundary:** every `/api/v1/network/*` route requires a live operator session. Analyst sessions can use the network API; administrator sessions inherit analyst access. Threat-indicator imports additionally require administrator access. Static external-anchor tokens do not grant network API access.
- Operator login is throttled to five attempts per direct client address in a rolling 15-minute window. The limiter is process-local and does not trust forwarded address headers; multi-worker or reverse-proxy deployments need a shared limiter and deliberate trusted-proxy configuration.
- The dashboard keeps its bearer token in JavaScript memory only. Refreshing the page requires signing in again. Operator session records older than the 30-day retention window are pruned during successful sign-in.
- NEXUS remains intended for trusted local use. Do not bind the development server to a public or untrusted interface. Before shared-network or production use, complete independent authorization review, HTTPS, secret management, access restrictions, backups, monitoring, and operational recovery testing.

## Project status

NEXUS is an evolving engineering project, not a certified security product or a replacement for a managed SIEM, NDR, vulnerability scanner, or incident-response team. Current limitations and future hardening work are recorded in [docs/development-status.md](docs/development-status.md).
