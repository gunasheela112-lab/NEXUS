# Network API authorization matrix

This is the proposed least-privilege baseline for the `/api/v1/network` router. It inventories the current route surface and defines the role required once enforcement is implemented.

## Policy

- Every route in this matrix requires an authenticated operator session; no network API route is intentionally public.
- **Analyst** is the baseline role for network visibility, bounded analysis, evidence import, and investigation workflow operations.
- **Admin** inherits analyst permissions and is additionally required for importing or changing trusted threat-intelligence source data.
- Identity bootstrap and login remain the only unauthenticated identity operations; logout requires the caller's bearer session. Operator account administration remains admin-only.
- A route's HTTP method alone does not determine its privilege: some GET routes perform bounded checks or persist history. The matrix documents the intended permission, not merely the verb.
- The dashboard must be updated to authenticate and attach bearer credentials before network-route enforcement is enabled. Do not add a bypass query parameter, public fallback, or insecure default.
- Until implementation and tests are complete, keep NEXUS bound to trusted local use only.

## Route inventory

| Method | Route | Required role | Purpose / access rationale |
|---|---|---|---|
| `POST` | `/discovery` | **analyst** | Performs explicitly authorised private-subnet discovery and stores results. |
| `GET` | `/discovery/history` | **analyst** | Reads discovery history. |
| `GET` | `/context` | **analyst** | Reads local gateway/DNS context. |
| `GET` | `/health/context` | **analyst** | Runs bounded gateway/DNS health checks. |
| `POST` | `/security/network-integrity/history` | **analyst** | Persists supplied integrity observations. |
| `GET` | `/security/network-integrity/history` | **analyst** | Reads saved integrity assessments. |
| `POST` | `/security/network-integrity` | **analyst** | Analyses supplied integrity metadata. |
| `GET` | `/performance` | **analyst** | Runs bounded network performance checks. |
| `GET` | `/interfaces` | **analyst** | Reads local interface information. |
| `GET` | `/inventory` | **analyst** | Reads local interface inventory. |
| `POST` | `/inventory/scan` | **analyst** | Persists a local inventory observation. |
| `GET` | `/inventory/device-intelligence` | **analyst** | Reads device intelligence. |
| `GET` | `/inventory/history` | **analyst** | Reads inventory history. |
| `GET` | `/connectivity` | **analyst** | Runs connectivity checks and may persist history. |
| `GET` | `/diagnostics` | **analyst** | Reads diagnostic recommendations. |
| `GET` | `/diagnostics/history` | **analyst** | Reads diagnostic outcomes. |
| `POST` | `/diagnostics/outcomes` | **analyst** | Persists an operator-recorded diagnostic outcome. |
| `GET` | `/correlation` | **analyst** | Reads correlated network evidence. |
| `GET` | `/alerts` | **analyst** | Reads alert history. |
| `GET` | `/risk/priorities` | **analyst** | Reads risk priorities. |
| `GET` | `/anomalies/quality` | **analyst** | Reads anomaly signal quality. |
| `GET` | `/anomalies/quality/review-summary` | **analyst** | Reads analyst review summaries. |
| `GET` | `/anomalies/quality/review-intelligence` | **analyst** | Reads review-aware signals. |
| `POST` | `/anomalies/quality/reviews` | **analyst** | Records an analyst signal disposition. |
| `GET` | `/anomalies/quality/reviews` | **analyst** | Reads analyst signal reviews. |
| `GET` | `/anomalies` | **analyst** | Reads behavioural anomalies. |
| `GET` | `/health/baselines` | **analyst** | Reads health baselines. |
| `GET` | `/health/behaviour-trends` | **analyst** | Reads health behaviour trends. |
| `GET` | `/health/degradation` | **analyst** | Reads degradation analysis. |
| `GET` | `/health/root-cause` | **analyst** | Reads root-cause hypotheses. |
| `GET` | `/health/history` | **analyst** | Reads health history. |
| `POST` | `/snapshots` | **analyst** | Persists a network snapshot. |
| `GET` | `/snapshots` | **analyst** | Reads network snapshots. |
| `GET` | `/events` | **analyst** | Reads network events. |
| `GET` | `/events/combined` | **analyst** | Reads combined network events. |
| `POST` | `/dns/events` | **analyst** | Imports bounded DNS metadata. |
| `POST` | `/dns/cases` | **analyst** | Creates a DNS investigation case. |
| `GET` | `/dns/cases` | **analyst** | Lists DNS cases. |
| `PATCH` | `/dns/cases/{case_id}` | **analyst** | Updates DNS case status. |
| `GET` | `/dns/cases/intelligence/trends` | **analyst** | Reads DNS case trends. |
| `GET` | `/dns/cases/intelligence/priorities` | **analyst** | Reads DNS case priorities. |
| `GET` | `/dns/cases/{case_id}/report` | **analyst** | Reads DNS case report. |
| `GET` | `/dns/cases/{case_id}/recommendation-reviews` | **analyst** | Reads DNS recommendation reviews. |
| `POST` | `/dns/cases/{case_id}/recommendation-reviews` | **analyst** | Records DNS recommendation review. |
| `GET` | `/dns/cases/{case_id}/activity` | **analyst** | Reads DNS case activity. |
| `POST` | `/dns/cases/{case_id}/activity` | **analyst** | Adds a DNS case note. |
| `GET` | `/dns/investigation` | **analyst** | Reads DNS investigation recommendations. |
| `GET` | `/dns/correlation` | **analyst** | Reads DNS intelligence correlation. |
| `GET` | `/dns/profile` | **analyst** | Reads DNS behaviour profile. |
| `GET` | `/dns/diagnosis` | **analyst** | Reads DNS diagnosis. |
| `GET` | `/dns/reliability` | **analyst** | Reads DNS reliability. |
| `GET` | `/dns/history` | **analyst** | Reads DNS query history. |
| `GET` | `/dns/intelligence` | **analyst** | Reads DNS threat intelligence. |
| `POST` | `/security/threat-intelligence/import` | **admin** | Imports threat indicators; privileged intelligence-source operation. |
| `GET` | `/security/threat-intelligence` | **analyst** | Reads active threat indicators. |
| `POST` | `/security/threat-intelligence/match-events` | **analyst** | Analyses supplied events against local indicators. |
| `GET` | `/security/threat-intelligence/matches` | **analyst** | Reads indicator matches. |
| `POST` | `/security/event-intelligence` | **analyst** | Analyses supplied security events. |
| `POST` | `/security/behaviour-intelligence` | **analyst** | Analyses supplied network behaviour events. |
| `POST` | `/security/event-correlation` | **analyst** | Correlates supplied security events. |
| `POST` | `/security/cross-layer-cases` | **analyst** | Creates a cross-layer case. |
| `GET` | `/security/cross-layer-cases` | **analyst** | Lists cross-layer cases. |
| `GET` | `/security/cross-layer-cases/{case_id}/provenance` | **analyst** | Reads case provenance. |
| `GET` | `/security/cross-layer-cases/{case_id}/report` | **analyst** | Reads cross-layer report. |
| `PATCH` | `/security/cross-layer-cases/{case_id}` | **analyst** | Updates cross-layer case status. |
| `GET` | `/security/cross-layer-cases/{case_id}/activity` | **analyst** | Reads cross-layer activity. |
| `POST` | `/security/cross-layer-cases/{case_id}/activity` | **analyst** | Adds cross-layer case activity. |
| `GET` | `/security/cross-layer-cases/intelligence/activity-trends` | **analyst** | Reads case activity trends. |
| `GET` | `/security/cross-layer-cases/intelligence/evidence-quality` | **analyst** | Reads evidence quality. |
| `GET` | `/security/cross-layer-cases/intelligence/dashboard` | **analyst** | Reads cross-layer dashboard summary. |
| `GET` | `/security/cross-layer-cases/intelligence/priorities` | **analyst** | Reads case priorities. |
| `GET` | `/security/cross-layer-cases/intelligence/trends` | **analyst** | Reads case trends. |
| `GET` | `/security/cross-layer-cases/intelligence/recommendation-outcomes` | **analyst** | Reads recommendation outcomes. |
| `GET` | `/security/cross-layer-cases/{case_id}/consolidated-report` | **analyst** | Reads consolidated case report. |
| `GET` | `/security/cross-layer-cases/{case_id}/recommendation-reviews` | **analyst** | Reads recommendation reviews. |
| `POST` | `/security/cross-layer-cases/{case_id}/recommendation-reviews` | **analyst** | Records recommendation review. |
| `POST` | `/security/cross-layer-investigation/recommendations` | **analyst** | Builds recommendations from supplied event data. |
| `GET` | `/security/cross-layer-cases/{case_id}/recommendations` | **analyst** | Reads saved case recommendations. |
| `POST` | `/security/cross-layer-investigation` | **analyst** | Builds cross-layer investigation analysis. |
| `GET` | `/security/exposure-intelligence` | **analyst** | Reads service exposure intelligence. |
| `GET` | `/security/assessment` | **analyst** | Reads security assessment. |
| `GET` | `/topology/intelligence` | **analyst** | Reads topology intelligence. |
| `GET` | `/topology` | **analyst** | Reads network topology. |
| `GET` | `/security/device-roles` | **analyst** | Reads device-role hints. |
| `GET` | `/security/service-profiles` | **analyst** | Reads service profiles. |
| `GET` | `/traffic` | **analyst** | Reads traffic comparisons. |
| `GET` | `/traffic/intelligence` | **analyst** | Reads traffic intelligence. |
| `GET` | `/traffic/behaviour` | **analyst** | Reads traffic behaviour. |
| `GET` | `/security/investigation-assistant` | **analyst** | Reads investigation recommendations. |
| `POST` | `/infrastructure/intelligence/history` | **analyst** | Persists infrastructure assessment history. |
| `GET` | `/infrastructure/intelligence/history` | **analyst** | Reads infrastructure assessment history. |
| `GET` | `/infrastructure/intelligence` | **analyst** | Reads infrastructure intelligence. |
| `GET` | `/security/incidents` | **analyst** | Reads incident intelligence. |
| `GET` | `/security/investigation-report` | **analyst** | Reads investigation report. |
| `POST` | `/security/cases` | **analyst** | Creates an investigation case. |
| `GET` | `/security/cases` | **analyst** | Lists investigation cases. |
| `GET` | `/security/cases/{case_id}/activity` | **analyst** | Reads case activity. |
| `POST` | `/security/cases/{case_id}/activity` | **analyst** | Adds a case note. |
| `PATCH` | `/security/cases/{case_id}` | **analyst** | Updates case status. |

## Implementation and test requirements

1. Add a shared operator-session dependency for network routes and a distinct admin dependency for the privileged threat-indicator import route.
2. Ensure admin sessions inherit analyst access. Reject missing, expired, revoked, deactivated, and malformed credentials with consistent 401 responses; return 403 for insufficient role.
3. Update the dashboard login/session flow before enabling enforcement, keeping tokens in memory rather than persistent browser storage.
4. Add route-level tests covering unauthenticated, analyst, and admin access, including representative GET, POST, and PATCH routes and the admin-only import route.
5. Verify that existing identity and external-anchor tests continue to pass and that no route remains unintentionally public.
6. Keep all fixtures synthetic. Never place real usernames, passwords, tokens, addresses, MACs, hostnames, or captured traffic in tests or documentation.

## Implementation status

The initial enforcement implementation is proposed in [PR #7](https://github.com/gunasheela112-lab/NEXUS/pull/7): shared operator-session protection for the network router, an administrator-only threat-indicator import, dashboard sign-in using an in-memory bearer token, and authorization regression tests. The matrix remains the route inventory and permission rationale; merge and CI status must be verified separately.
