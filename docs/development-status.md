# NEXUS Development Status

## Current implementation summary

NEXUS has progressed beyond the initial interface-monitoring foundation. The current codebase includes these implemented capability groups:

- Local interface inventory, authorised private-subnet discovery, historical observations, and correlated network-change events.
- Connectivity and network-health history, traffic comparisons, baselines, behavioural anomaly signals, performance/degradation analysis, and infrastructure context.
- Service-exposure and device-role hints, threat-indicator matching, DNS intelligence, network-behaviour analysis, and cross-layer security-event correlation.
- Network, DNS, and cross-layer investigation cases with activity timelines, analyst reviews, prioritisation, reporting, and outcome/trend analysis.
- Evidence provenance, source registry matching, local cryptographic integrity seals, and privacy-minimised external evidence anchoring with receipt/signature verification.
- Individual operator accounts with one-time administrator bootstrap, salted password hashes, expiring/revocable bearer sessions, admin/analyst role checks, account deactivation, and bounded retention of old session records.
- A browser dashboard and FastAPI endpoints for the implemented workflows.

The detailed sections below preserve the implementation history and describe individual components and their limitations.

## Important interpretation and safety boundaries

- NEXUS findings are triage signals and hypotheses, not proof of a vulnerability, compromise, or attack.
- IP addresses and MAC addresses are observations; they do not independently prove physical-device identity or ownership.
- Service labels inferred from TCP ports are heuristic and do not establish service versions or exploitability.
- LAN discovery must be explicitly authorised and scoped. Monitoring and discovery do not automatically block hosts or change network configuration.
- Threat indicators and imported DNS/security evidence require source provenance and analyst validation.
- External evidence anchoring depends on the configured provider and trust keys; local integrity verification is distinct from proof that an external event occurred.

## Current API authorization boundary

- The 99 current network API routes have been inventoried in the [Network API Authorization Matrix](network-api-authorization-matrix.md).
- PR #7 implements a shared local-operator-session requirement for all `/api/v1/network/*` routes. Administrator sessions inherit analyst access; threat-indicator imports additionally require administrator access.
- The dashboard now provides operator sign-in and sign-out. Its bearer token is held in JavaScript memory only; reloading the page requires signing in again.
- Static external-anchor tokens are not accepted for network API access. Missing, expired, revoked, or deactivated operator sessions are rejected.
- Operator sign-in is throttled to five attempts per direct client in a rolling 15-minute window, with HTTP 429 and `Retry-After` after the limit. The limiter is process-local; multi-worker deployments need a shared limiter and deliberate proxy configuration.
- Sessions older than the 30-day retention window are pruned during successful sign-in; recent expired/revoked rows are retained for the short window.
- Continue to treat NEXUS as trusted-local-use only; authentication does not replace TLS, deployment hardening, or independent security review.

## Priority next milestones

1. **Identity production hardening:** password change/recovery, MFA or SSO integration, stronger session-management controls, and user-attributed audit trails.
2. **Authorization review:** independently review route-by-route read/write permissions and expand regression tests for every route and role.
3. **Collector and ingestion hardening:** documented schemas, strict input limits, source validation, replay/duplicate handling, and safe import paths for additional network/security telemetry.
4. **Detection quality and operations:** evaluate false positives with synthetic/lab datasets; then address deployment, HTTPS/secrets, backups/retention, metrics, and recovery.

Production exposure is not recommended until the outstanding security and operational controls are implemented and independently reviewed.

## Historical inventory tracking

- Added persistent inventory scan and observation tables to the existing SQLite database.
- Added `POST /api/v1/network/inventory/scan` to record currently visible local interfaces.
- Added `GET /api/v1/network/inventory/history` to report first seen, last seen, observed IP addresses, latest status, and whether an interface appeared in the latest scan.
- Added a dashboard action and history table for inventory observations.

Presence is based on the latest recorded scan, not continuous monitoring. An interface marked "not seen" may simply be disconnected or unavailable during that scan. Identity uses a MAC address when available and otherwise falls back to the local interface name.


## Authorised LAN discovery history

- Completed, explicitly authorised private-subnet discovery scans are now stored in SQLite.
- Added `GET /api/v1/network/discovery/history` to report recent scans and first/last sightings of responding IP addresses.
- The dashboard now displays discovered IPs, observed TCP ports, first/last seen timestamps, and whether each IP responded in the latest scan.
- History records IP addresses and selected open TCP ports only; it does not store packet payloads or claim a confirmed physical-device identity.
- A host marked "not seen" may be offline, filtered, or no longer responding on the selected ports. It is not proof that the device has been removed.



## Correlated network and LAN discovery events

- Added `GET /api/v1/network/events/combined` to combine local interface changes with authorised LAN discovery changes.
- Discovery comparisons use only the two latest scans of the same subnet; comparisons across different subnets are withheld.
- Signals include newly observed IPs, IPs that did not respond in the latest scan, and changes in TCP ports accepting connections.
- The dashboard's event panel now displays both event sources.
- A missing response is an observation, not proof of device removal or malicious activity. No automated blocking or configuration changes are performed.

## Evidence-based security assessment

- Added `app/services/security_assessment.py` to prioritise selected changes from authorised LAN discovery.
- Newly observed hosts are informational; newly responding common remote-access/file-service ports (SSH, Telnet, SMB, RDP, VNC, FTP and alternate HTTP) are flagged for human review.
- Assessment output includes observed evidence, confidence, rationale, and a safe recommended investigation step.
- Hosts or ports that stop responding do not automatically create security findings.
- Added `GET /api/v1/network/security/assessment` and a dashboard panel.
- The assessment does not establish service versions, vulnerabilities, compromise, or confirmed attacks. It performs no blocking or configuration changes.

## Heuristic service exposure profiles

- Added `app/services/service_profiles.py` to map observed TCP ports to possible common services and broad categories.
- Added `GET /api/v1/network/security/service-profiles`, using only the latest completed authorised LAN discovery scan.
- Service labels carry low confidence because a port number alone cannot verify which service is running.
- Unknown ports remain unclassified; no banners, payloads, service versions, or operating-system fingerprints are collected.
- These profiles are exposure clues for human review, not proof of vulnerabilities, compromise, or malicious activity.


## Tentative device role classification

- Added `classify_device_roles` and `get_latest_device_roles` to derive cautious host-role hints from the latest service profiles.
- Added `GET /api/v1/network/security/device-roles`.
- Role hints include possible web, file-sharing, file-transfer, remote-access, database, mail, and name-service hosts; mixed-service and unknown hosts are also represented.
- Every role is low confidence and includes supporting services and an explanation.
- The dashboard displays the role hints beside the existing security assessment.
- These hints do not identify physical device type, ownership, or operating system and must be verified against trusted asset records.


## Logical network topology view

- Added `app/services/topology.py` to build a graph from the latest completed authorised LAN discovery scan.
- Added `GET /api/v1/network/topology`, returning subnet, responding-host, and observed-TCP-port nodes with evidence-labelled relationships.
- Added a dashboard SVG view for the logical scan graph.
- The graph is rebuilt from the latest scan only; historical scans are not merged into a potentially misleading current topology.
- Edges mean "responded in scan" or "TCP port responded". They do not represent physical links, switch connections, routing paths, or direct host-to-host communication.
- The view cannot infer network equipment, VLAN boundaries, wireless associations, or hosts that did not respond on selected ports.


## Consolidated network investigation report

- Added `app/services/investigation_report.py` to combine evidence from the latest completed authorised LAN discovery scan.
- Added `GET /api/v1/network/security/investigation-report`.
- The report summarises responding hosts, possible services, unclassified ports, tentative device roles, security review findings, and logical topology counts.
- Host-level rows retain observed TCP ports, heuristic service labels, and low-confidence role hints.
- Security comparisons are included only when the two latest scans cover the same subnet.
- Added an investigation report panel to the dashboard.
- The report is read-only and does not confirm attacks, vulnerabilities, physical device identities, or operating systems.


## Investigation case tracking

- Added a persistent SQLite-backed case register in `app/services/investigation_cases.py`.
- Added API endpoints to create, list, and update investigation case status.
- Each case stores a point-in-time copy of the investigation report so later scans do not silently rewrite earlier evidence.
- Case statuses are explicitly managed as open, acknowledged, or resolved.
- Added dashboard controls for creating cases, recording notes, and changing case status.
- Cases require an existing authorised discovery report; no automatic blocking or remediation is performed.


## Network health history and trends

- Connectivity checks now record timestamped reachability and latency measurements in SQLite.
- Added `GET /api/v1/network/health/history` with a bounded history limit.
- The health history reports sample count, availability percentage, average latency, and latest reachability per monitored target.
- The dashboard now displays the historical health summary.
- Each connectivity check remains a bounded TCP connection attempt; it does not prove end-to-end application health.
- Checks are recorded when `GET /api/v1/network/connectivity` is called; no background scheduler or continuous monitoring has been enabled yet.


## Opt-in scheduled network health monitoring

- Added an asynchronous in-process monitoring worker in `app/services/monitoring.py`.
- Monitoring is disabled by default and starts only when `NEXUS_MONITORING_ENABLED=true`.
- The interval is configured by `NEXUS_MONITORING_INTERVAL_SECONDS`, bounded between 15 seconds and 24 hours.
- The FastAPI lifespan starts and gracefully stops the worker.
- Each scheduled check records existing bounded TCP reachability and latency results to SQLite.
- Added `GET /health/monitoring` and a dashboard status panel.
- The worker is in-process: multiple application workers or replicas can each run their own loop. A dedicated singleton worker service is a future deployment improvement.
- This feature does not automatically block hosts, change firewall rules, or send notifications outside the application.

## Historical network baseline intelligence

- Added `app/services/baselines.py` to compare each latest health observation with earlier recorded samples.
- Added `GET /api/v1/network/health/baselines` with bounded minimum-sample and history-limit parameters.
- Availability baselines use earlier reachability observations; latency baselines use the median and median absolute deviation to reduce sensitivity to isolated historical spikes.
- The latest observation is excluded from its own baseline. At least five earlier samples are required by default; targets without sufficient history are reported separately.
- The dashboard displays baseline availability, median latency, latest measurements, and any deviations requiring review.
- Deviation detection is deterministic and descriptive, not a predictive machine-learning model. A deviation does not prove an outage cause, compromise, or attack.
- Baselines are calculated from locally stored health history and improve as scheduled monitoring or manual connectivity checks collect more samples.

## Behavioural anomaly intelligence

- Added `app/services/anomalies.py` to combine authorised LAN discovery changes with historical health-baseline deviations.
- Added `GET /api/v1/network/anomalies` and a dashboard panel for new host observations, newly responding TCP ports, and health-baseline deviations.
- Each signal includes its entity, category, source, evidence, severity, and a suggested human review step.
- The analysis is deterministic and uses existing recorded history; it does not train a predictive model or continuously inspect traffic.
- Two latest discovery scans must cover the same subnet for discovery comparisons. Health deviations require sufficient earlier samples.
- An anomaly is an unusual recorded observation, not proof of malicious activity, an unauthorised device, a vulnerability, or an attack. NEXUS remains read-only and does not collect packet payloads or change network settings.

## Threat intelligence and risk prioritisation

- Added `app/services/risk.py` to assign deterministic, explainable review scores to entities with recorded behavioural anomalies.
- New host observations add a small informational weight; newly responding TCP ports receive bounded weights based on common service exposure; health baseline deviations add a separate signal.
- Correlated independent observations add a limited prioritisation weight. Scores are capped at 100 and grouped into low, moderate, and high review priorities.
- Added `GET /api/v1/network/risk/priorities` and a dashboard panel showing score, category, evidence, scoring explanation, and recommended human review.
- This is local evidence prioritisation, not an external threat-intelligence feed, attack probability, CVSS score, vulnerability scanner, or proof of compromise. A TCP response does not verify service version or exploitability.
- NEXUS remains read-only: it does not collect packet payloads, block hosts, or modify network configuration.


## Incident intelligence timeline

- Added `app/services/incident_intelligence.py` to assemble a unified chronological view of saved investigation cases, health-alert lifecycle events, manually recorded diagnostic outcomes, and current behavioural anomaly/risk-priority snapshots.
- Added `GET /api/v1/network/security/incidents` with a bounded timeline limit (1–200).
- The dashboard now displays timestamp, entity, event type, source, severity/priority, detail, and source reference for each timeline item.
- Historical records retain their source timestamps. Current anomaly and risk entries are explicitly marked as snapshots generated at request time; they are not represented as historical detections.
- The timeline is read-only. Shared identifiers or timestamps do not prove a common cause, attack, vulnerability, root cause, or remediation.

## Incident investigation workflow

- Added `app/services/case_activity.py` with append-only analyst notes and case activity history stored in SQLite.
- Added `GET /api/v1/network/security/cases/{case_id}/activity` and `POST /api/v1/network/security/cases/{case_id}/activity`.
- Case status changes made through the existing PATCH endpoint are also recorded as activity entries.
- The dashboard now supports adding investigation notes and reviewing case activity.
- Activity entries do not modify the original point-in-time investigation report snapshot. Notes are manually authored; NEXUS does not perform response actions or claim that a case is resolved without an explicit analyst decision.
- Added tests for ordered activity, invalid notes, missing cases, and missing databases.
## Local gateway and DNS network context

- Added `app/services/network_context.py` to read the default IPv4 gateway and configured DNS server addresses from Windows or Linux operating-system configuration.
- Added `GET /api/v1/network/context` and a dashboard panel for gateway and DNS settings.
- The implementation uses fixed read-only operating-system queries with a short timeout; it does not probe, modify, or authenticate to the listed infrastructure.
- DNS parsing is configuration-based. VPNs, multiple routing tables, virtual adapters, and per-interface policies may affect the active settings.
- Added tests for Windows parsing, Linux parsing, and unsupported platforms.

## Gateway and DNS health intelligence

- Added `app/services/network_health.py` to check the configured IPv4 default gateway with one bounded ICMP echo request and each configured DNS server with one bounded UDP A-record query.
- Added `GET /api/v1/network/health/context`; the optional `domain` query parameter defaults to `example.com`.
- Added dashboard results for gateway response and per-server DNS resolution.
- Checks are read-only and time-bounded. ICMP filtering can make a reachable gateway appear unresponsive; DNS results cover only the selected hostname and A-record query.
- DNS response matching checks the transaction identifier and response flag. This is not DNSSEC validation, resolver authentication, a complete DNS diagnostic, or proof that all applications can resolve names.
- No gateway, DNS, firewall, or routing settings are modified.
- Added automated tests for successful and failed gateway checks, DNS responses and timeouts, invalid domains, and configured-context integration.


## Advanced traffic intelligence

- Added `app/services/traffic_intelligence.py` to estimate per-interface sent and received Mbps from two timestamped operating-system counter snapshots.
- Added estimated utilisation percentage when the operating system reports a positive interface link speed.
- Added review signals for high estimated utilisation, increased interface error counters, increased drop counters, and counter resets/unavailable values.
- Added `GET /api/v1/network/traffic/intelligence` with a configurable utilisation review threshold (1–100%, default 80%).
- Dashboard displays rates, estimated utilisation, counter signals, and limitations.
- A high utilisation estimate is not proof of congestion. The calculation uses the maximum of sent/received rates against the reported link speed; virtual and wireless interface speeds may be unavailable or dynamic.
- This feature does not inspect packet contents, identify applications, prove malicious activity, or modify network settings.
- Added tests for throughput calculation, utilisation threshold, error/drop counters, counter resets, and timestamp validation.


## Traffic behaviour intelligence

- Added `app/services/traffic_behaviour.py` to compare the latest per-interface sent and received rates with earlier adjacent-snapshot rate samples.
- Uses a per-interface median and median absolute deviation (MAD) to form an explainable baseline; the latest interval is excluded from baseline samples.
- Requires at least three earlier valid samples per direction by default. The minimum can be set from 2 to 20 using the API query parameter.
- Added `GET /api/v1/network/traffic/behaviour` and a dashboard panel showing current rates, baseline medians, sample sufficiency, and deviations.
- Signals identify unusual traffic growth for human review; they do not identify applications, prove data exfiltration, or confirm malicious activity.
- Baselines can be affected by irregular snapshot intervals, changing workloads, missing counters, interface renames, and counter resets.
- Analysis uses saved operating-system counters only; it does not capture packet payloads or change network settings.
- Added tests for insufficient history, baseline sample exclusion, unusual growth, and parameter validation.


## Service exposure change intelligence

- Added `app/services/exposure_intelligence.py` to identify newly responding selected TCP ports associated with common remote-access and file-sharing services.
- Added `GET /api/v1/network/security/exposure-intelligence` and a dashboard panel with per-host evidence and recommended analyst review.
- Compares only the two latest completed authorised scans of the same subnet; no conclusion is drawn when comparable scans are unavailable.
- Review priority is a deterministic triage label based on the newly responding port category, not an attack probability or vulnerability score.
- A TCP response does not verify the running service, version, access controls, exploitability, or compromise.
- This is not a port-scan detector: it analyses changes in the bounded authorised discovery records. It does not capture payloads or modify network settings.
- Added tests for newly observed remote-access services, unlisted ports, insufficient history, and Telnet exposure prioritisation.


## Passive security event intelligence

- Added `app/services/security_event_intelligence.py` to analyse supplied structured authentication-failure and connection-attempt records.
- Detects repeated authentication failures (five or more records for a source/target pair), port-scan-like connection patterns (eight or more distinct destination ports for one source/target), and broad target connection patterns (eight or more distinct targets for one source).
- Added `POST /api/v1/network/security/event-intelligence` with a maximum batch size of 500 events and strict event type, IP address, timestamp, and destination-port validation.
- Added a dashboard JSON input to submit an authorised audit-event batch and display evidence, priority, and recommended analyst review.
- The endpoint analyses submitted records in memory and does not persist them. No live network probing, packet capture, account lockout, host blocking, or configuration changes are performed.
- Indicators are deterministic pattern matches, not proof of attack, successful access, malicious intent, or compromise. Approved scanners and monitoring systems may create similar patterns.
- Added tests for repeated failures, distinct-port patterns, broad-target patterns, threshold behaviour, invalid input, and batch-size limits.


## External threat intelligence foundation

- Added `app/services/threat_intelligence.py` for validated storage, expiry handling, source attribution, confidence metadata, and local indicator matching.
- Supports public IP and DNS hostname indicators; private, loopback, and otherwise non-global IPs are rejected for imported threat-feed entries.
- Added APIs to import up to 500 indicators, list active indicators, and match active IP indicators against supplied security event records.
- Added a dashboard JSON import panel and local matching of event source/target IPs against imported indicators.
- IP matching is performed locally; no local addresses or event records are sent to an external provider. No feed is fetched automatically.
- Domain indicators are stored and validated, but domain matching is deferred until NEXUS has trustworthy DNS query history.
- A match is an indicator overlap requiring analyst review; it does not prove communication, compromise, or malicious intent.
- Imported feed confidence is source-supplied metadata, not a NEXUS-calculated probability. Expired indicators are excluded from active results.
- Added tests for normalisation, validation, expiry, upsert behaviour, local discovery matching availability, and event-log IP matching.


## DNS intelligence and domain threat matching

- Added `app/services/dns_intelligence.py` for validated DNS query metadata ingestion, history, and local domain-indicator matching.
- Added `POST /api/v1/network/dns/events`, `GET /api/v1/network/dns/history`, and `GET /api/v1/network/dns/intelligence`.
- Supports bounded batches of up to 500 records; validates DNS names, query types, response codes, resolver/answer IPs, timestamps, and source labels.
- Stores query metadata only: query name/type, response code, resolver address, bounded response IP list, timestamp, and source. No packet payloads are captured.
- Matches exact queried domain names against active, locally stored domain indicators and reports repeated NXDOMAIN responses as an informational signal.
- Added dashboard controls to import authorised DNS audit exports and view query history and findings.
- No automatic DNS interception or external reputation lookups are enabled. DNS observations and repeated NXDOMAIN responses are not proof of malicious activity.
- Added tests for metadata history, domain indicator matches, repeated NXDOMAIN observations, validation, and batch/limit bounds.


## Time-window DNS behaviour intelligence

- DNS analysis now groups timestamped observations into rolling 60-second windows instead of counting unrelated events across the entire imported history.
- Added an informational high-query-rate signal when one queried domain has at least 20 recorded queries in a 60-second window.
- Repeated NXDOMAIN observations are now counted within a 60-second window (threshold: five).
- Added a resolver-error burst signal for at least five SERVFAIL, REFUSED, or TIMEOUT responses from the same resolver within 60 seconds.
- Added tests for burst detection, events spread over time, and resolver error bursts.
- These are deterministic review signals based only on explicitly imported DNS metadata. High query volume may be normal application behaviour; resolver errors may reflect outages or configuration problems. No attack is confirmed and no automatic DNS capture or external lookup occurs.

## DNS and security-event correlation

- Added `app/services/security_dns_correlation.py` and `POST /api/v1/network/security/event-correlation`.
- Correlates a bounded, operator-supplied batch of structured security events with successful DNS answer metadata already stored locally.
- A match requires an exact IP address match and a DNS observation no more than five minutes before the supplied event.
- If the queried domain also matches an active locally imported domain indicator, the correlation is elevated for human review; this remains an indicator match, not proof of malicious activity.
- The supplied security-event batch is analysed in memory and is not persisted by this feature. Output excludes usernames, passwords, raw log lines, and packet payloads.
- Dashboard control added to run DNS correlation beside passive security-event analysis.
- Shared IP addresses, CDNs, proxies, NAT, address reuse, and incomplete DNS history can produce ambiguous or missed matches. Temporal and address overlap does not prove causation, communication, compromise, or an attack.
- The endpoint is read-only and performs no account lockout, host blocking, or network configuration changes.

## Advanced DNS behaviour detection

- Extended `app/services/dns_intelligence.py` with two explainable review signals:
  - `long_high_entropy_dns_label`: flags a DNS label at least 40 characters long with Shannon entropy of at least 3.5 bits per character.
  - `dns_txt_query_burst`: flags at least 10 TXT queries for one domain in a rolling 60-second window.
- Added deterministic tests for positive signals, low-entropy long labels, and TXT events spread outside the burst window.
- Dashboard DNS findings now display the signal, priority, observed domain, event count or label length, and evidence.
- These heuristics can also match legitimate software, verification records, and automated services. They do not confirm DNS tunnelling, malware, exfiltration, or compromise.
- Analysis uses only DNS metadata explicitly imported by an operator. No packet payloads are captured, no external reputation request is made, and no automatic response is performed.

## Network attack-pattern intelligence

- Extended `app/services/security_event_intelligence.py` with bounded rolling-window analysis of supplied structured events.
- Port-diversity signal: at least eight distinct destination ports for one target within 60 seconds.
- Target-diversity signal: at least eight distinct targets from one source within 60 seconds.
- Connection-burst signal: at least ten attempts from one source to the same target and destination port within 60 seconds.
- Repeated authentication failures are now evaluated using the densest 60-second window rather than the full batch.
- Findings include the observed window and supporting counts. The dashboard displays this evidence.
- Tests cover positive patterns, events spread outside the window, and validation boundaries. All test fixtures use documentation-only IP ranges.
- These patterns can be produced by approved scanners, monitoring tools, service retries, NAT, and shared proxies. They are review indicators, not proof of scanning intent, brute force, compromise, or attack.
- Submitted event batches are analysed in memory; no raw logs or packet payloads are retained and no account, host, or network setting is changed.

## Unified network behaviour intelligence

- Added `app/services/network_behaviour.py` to combine supplied structured security events, locally stored DNS findings, DNS-to-event exact-IP correlations, and historical network anomalies.
- Added `POST /api/v1/network/security/behaviour-intelligence` and a dashboard workflow using the existing structured security-event input.
- The endpoint returns evidence by source, entity, priority, and correlation; DNS records are not attributed to client devices because the stored schema does not include a client address.
- Optional trusted-source annotations are applied only to findings from the submitted event batch. They are explicitly labelled as expected activity, not deleted or hidden; stored DNS and historical anomaly findings are never suppressed.
- Trusted-source annotations are operator-provided context, not identity verification. They do not prove that a scanner or monitoring system is authorised.
- DNS/event links require an exact IP match and the existing five-minute temporal rule. Shared addresses, NAT, proxies, CDNs, and address reuse remain ambiguous.
- Submitted event batches are analysed in memory. The feature does not persist them, collect packet payloads, contact external services, or perform blocking or configuration changes.
- All tests use synthetic documentation-only IP addresses. No attack or common cause is inferred from coincident signals.

## False-positive reduction and detection confidence

- Security-event pattern findings now include a qualitative confidence label, an explanation of the evidence basis, and plausible benign explanations.
- Repeated authentication-failure patterns are labelled low confidence by default and moderate only at a higher observed count; the source log completeness and authentication outcome remain unverified.
- Port-diversity and broad-target patterns are labelled moderate confidence because the event shape is observed but operator intent and approved scope are unknown.
- Repeated connection-attempt bursts are labelled low confidence because ordinary client retries and monitoring can produce the same pattern.
- Unified network behaviour findings carry these annotations through to the dashboard so analysts can review evidence and benign alternatives together.
- Confidence describes the strength of the observed pattern only; it is not an attack probability, identity verification, or proof of compromise. No finding is silently removed, and trusted-source annotations remain explicit context.
- Added synthetic tests for confidence metadata and benign explanations. Submitted event batches remain in-memory only; no packet payloads or personal data are added.

## Gateway, DHCP, and ARP integrity intelligence

- Added a passive analysis service for operator-supplied gateway, DHCP offer, and ARP binding observations.
- Detects multiple MAC addresses associated with one IP in the supplied batch as a possible ARP inconsistency.
- Identifies DHCP servers absent from an operator-provided trusted-server list as unrecognised, not automatically rogue.
- Compares supplied gateway observations with an operator-provided expected gateway and flags additional or differing gateway addresses for review.
- Added a bounded API endpoint: POST /api/v1/network/security/network-integrity.
- Added synthetic tests for conflicts, matching observations, unexpected DHCP servers, extra gateway observations, and invalid input.
- No packet capture, active network probing, automatic trust decisions, or configuration changes are performed by this feature. Findings do not prove spoofing or malicious intent.

## Device identity and behaviour intelligence

- Added local device profiles derived from existing inventory scan history.
- Tracks first seen, last seen, latest-scan presence, and number of recorded sightings.
- Compares consecutive sightings for IP-address, interface-status, and reported link-speed changes.
- Classifies the MAC address first-octet local-administered bit as locally administered/randomised or universally administered. This is a bit-level classification, not proof of device identity.
- Vendor remains unresolved unless a trusted local OUI registry is configured; no MAC address is sent to an external lookup service.
- Added GET /api/v1/network/inventory/device-intelligence and a dashboard panel.
- Added synthetic tests for profile history, observed changes, MAC bit classification, missing databases, and interface-name fallback.
- MAC randomisation, spoofing, virtual interfaces, and incomplete scan history can affect identity continuity. Observations do not establish a physical device or its owner.

## Directional traffic imbalance intelligence

- Extended `app/services/traffic_behaviour.py` to compare sent and received interface throughput in the latest measured interval.
- Adds a review signal when the dominant direction is at least five times the opposite direction and reaches at least 1 Mbps.
- Reports the ratio and dominant direction as explicit evidence; the existing historical baseline and latest-interval exclusion remain unchanged.
- Added synthetic tests for a high-volume directional imbalance and for low-volume traffic that must not trigger the signal.
- The dashboard displays the imbalance result alongside per-direction rates and historical deviations.
- Asymmetric traffic is common in backups, streaming, downloads, uploads, and normal application workloads. This heuristic does not attribute traffic to a device or application and is not a data-exfiltration detector.
- Analysis uses locally saved operating-system counters only; no packet payload capture, external lookup, or configuration changes.

## Network performance quality intelligence

- Extended the existing bounded TCP performance measurement with a nearest-rank 95th-percentile latency estimate and a jitter estimate.
- Jitter is reported as the median absolute difference between consecutive successful TCP connection-establishment samples; it is unavailable when fewer than two successful samples exist.
- The dashboard now displays average, median, P95, jitter estimate, latency range, and failed-connection ratio for each configured endpoint.
- Added synthetic tests for percentile and jitter calculations and for insufficient successful samples.
- These short-window statistics are not a long-term baseline. TCP connection-establishment failures are not equivalent to packet loss across the network, and this jitter estimate is not an ICMP/RTP jitter measurement.
- Checks remain bounded to the configured endpoints, send no application payload, and do not change network settings.

## Advanced network degradation intelligence

- Added `app/services/network_degradation.py` to combine recent health history with the existing robust per-target baseline.
- Detects repeated connectivity failures across consecutive recorded checks and persistent latency elevation when each of the configured recent successful samples exceeds the historical deviation threshold.
- Reports per-target recent availability, consecutive failure count, baseline and recent average latency, explicit signals, and possible diagnostic checks.
- Added `GET /api/v1/network/health/degradation` with bounded history and persistence parameters.
- Added a dashboard panel for per-target degradation evidence and diagnostic suggestions.
- Added synthetic tests for persistent latency elevation, repeated failures, normal observations, missing history, and invalid parameters.
- Severity is a deterministic triage label, not a root-cause or attack assessment. TCP connection measurements are not equivalent to end-to-end packet loss or ICMP latency.
- No automatic remediation, active probing beyond existing health checks, external data sharing, or configuration changes are performed by this analysis.

## Evidence-based network root-cause hypotheses

- Added `app/services/root_cause.py` to generate explainable hypotheses from saved health history and the existing network degradation analysis.
- Distinguishes patterns affecting all monitored targets from patterns affecting only a subset, producing cautious shared-path, target/path-specific, and latency-related hypotheses.
- Every hypothesis includes a qualitative evidence-coverage label, supporting observations, explanation, and recommended manual checks.
- Added `GET /api/v1/network/health/root-cause` with bounded history and persistence parameters.
- Added a dashboard panel that displays hypotheses, evidence, confidence labels, and recommended checks.
- Added synthetic tests for shared failures, target-specific failures, normal history, and missing history.
- The engine does not infer gateway, DNS, routing, packet-loss, or device evidence from endpoint results. It does not confirm a root cause or attack and does not execute diagnostic actions.

## Intelligent investigation assistant

- Added `app/services/investigation_assistant.py` to assemble root-cause hypotheses, diagnostic recommendations, open investigation cases, manually recorded diagnostic outcomes, and the incident timeline into one analyst-guided workflow.
- Added `GET /api/v1/network/security/investigation-assistant` with a bounded timeline/history limit.
- Deduplicates identical root-cause checks and ranks analyst actions using the existing diagnostic priority and qualitative hypothesis evidence coverage.
- Returns open cases, recent diagnostic outcomes, evidence-source descriptions, and explicit limitations.
- The assistant does not execute diagnostics, change case status, suppress evidence, or perform response actions. Case notes and status changes remain separate explicit analyst actions.
- A recorded diagnostic outcome is user-supplied and is not independently verified. Root-cause hypotheses remain unconfirmed; correlation does not prove causation.
- Added synthetic unit tests for aggregation, deduplication, priority ordering, and empty evidence sources.

## Gateway and infrastructure health intelligence

- Added `app/services/infrastructure_intelligence.py` to combine local gateway/DNS configuration, bounded gateway and resolver health checks, device intelligence, and historical health records.
- Added `GET /api/v1/network/infrastructure/intelligence` with a bounded history limit and optional test domain.
- Reports review signals for missing gateway configuration, unsuccessful gateway ICMP response, DNS resolver test failures, and degraded historical target availability.
- Added a dashboard panel showing gateway configuration, resolver results, device observations, historical health runs, and evidence-backed review signals.
- Added synthetic unit tests for combined degraded observations and healthy observations.
- The endpoint performs only bounded read-only checks. ICMP or DNS failures may be caused by filtering, policy, or transient conditions; they do not establish infrastructure failure or compromise.

## Advanced network topology intelligence

- Added `app/services/topology_intelligence.py` to combine the latest authorised logical topology, discovery history, comparable scan changes, and local gateway/DNS configuration context.
- Added `GET /api/v1/network/topology/intelligence` as a read-only summary endpoint.
- Reports subnet, responding-host, observed TCP-port and recent-change counts, with explicit evidence limitations.
- Added a dashboard panel for topology summaries, recent discovery changes, and gateway context.
- Added synthetic unit tests for current topology aggregation and the no-scan state.
- Historical comparisons are limited to the latest comparable scans of the same subnet. TCP responses and subnet membership do not establish physical links, routing paths, device ownership, VLAN paths, or wireless associations.
- No additional discovery probes are initiated by the intelligence endpoint; it reads previously recorded scan results and local configuration context.

## Opt-in network integrity assessment history

- Added `app/services/network_integrity_history.py` to persist operator-requested ARP, DHCP, and gateway integrity assessments in local SQLite.
- Added `POST /api/v1/network/security/network-integrity/history` to analyse and explicitly save a bounded batch of supplied observations.
- Added `GET /api/v1/network/security/network-integrity/history` to retrieve recent saved assessments with a bounded history limit.
- Added a dashboard panel with a JSON observation editor, optional expected gateway and trusted DHCP server values, an explicit save action, and recent assessment history.
- Persistence is opt-in: the existing stateless `POST /api/v1/network/security/network-integrity` endpoint remains available without saving history.
- Saved records retain supplied observation metadata, which may include IP and MAC identifiers. The dashboard warns users not to submit sensitive real network data unless they intend local storage. Synthetic fixtures are used in automated tests.
- This feature does not capture packets, perform ARP/DHCP probing, prove spoofing or malicious intent, transmit observations externally, or change network settings.

## Comparative network behaviour trends

- Added `app/services/network_behaviour_trends.py` to compare two consecutive, non-overlapping windows of saved health-check observations for each target.
- Compares reachability availability and median successful-check latency; classifies each target as degrading, improving, stable, or insufficient history.
- Added `GET /api/v1/network/health/behaviour-trends` with bounded history, window-size, and minimum-sample parameters.
- Added a dashboard panel showing classifications, availability and latency changes, sample sufficiency, and limitations.
- Uses deterministic thresholds and locally stored observations only. It does not train a predictive model, infer malicious activity, collect packet payloads, add active probes, or change network configuration.

## Anomaly signal quality and duplicate reduction

- Added `app/services/signal_quality.py` to group exact matches by entity, anomaly category, and source.
- Repeated records are labelled for analyst review, and unique evidence is retained without silently discarding observations.
- Severity is not escalated merely because a signal repeats; the report does not claim that repeated records are independent corroboration.
- Added `GET /api/v1/network/anomalies/quality` and a dashboard panel showing unique signals, repeated observations, duplicate counts, evidence, and limitations.
- Added synthetic tests for duplicate grouping, distinct entity/source separation, empty input, and non-escalation of severity.
- This is explainable signal organisation, not a definitive false-positive classifier. It cannot establish malicious intent, common cause, or independent recurrence from identical records.


## Analyst-reviewed anomaly dispositions

- Added `app/services/signal_reviews.py` with append-only SQLite history for analyst dispositions tied to exact entity, category, and source keys.
- Supported dispositions: expected activity, false positive, needs investigation, and confirmed issue. These are human-entered review labels, not independently verified conclusions.
- Added `POST /api/v1/network/anomalies/quality/reviews` and `GET /api/v1/network/anomalies/quality/reviews` with bounded history.
- Latest disposition is exposed per exact signal key while every prior review remains in the audit history.
- Review labels never suppress, delete, or automatically change anomaly severity. New observations remain visible for fresh review.
- Added synthetic tests for append-only history, separate signal keys, invalid input, and bounded retrieval.
- No external service is contacted and no network configuration or response action is performed.


## Review-aware anomaly intelligence

- Added `app/services/signal_review_intelligence.py` to join grouped current anomaly signals with the latest analyst disposition for the exact entity, category, and source.
- Added `GET /api/v1/network/anomalies/quality/review-intelligence`.
- The response retains every current signal, includes the latest review context when an exact match exists, and reports reviewed/unreviewed counts.
- Analyst review does not alter severity, suppress a finding, or assert that a new observation shares the cause of a previous one.
- Added synthetic tests for latest-review selection, exact-source matching, visibility preservation, and empty history.


## Analyst review effectiveness reporting

- Added `app/services/signal_review_summary.py` and `tests/test_signal_review_summary.py`.
- Added `GET /api/v1/network/anomalies/quality/review-summary` with a bounded history limit.
- Reports review-record totals, unique exact signal keys, disposition counts, per-category counts, and the most recent review timestamp.
- These are descriptive workflow metrics only. They are not false-positive rates, model accuracy, precision, or recall; those require a defined evaluation set and independently labelled ground truth.
- Repeated reviews are counted as separate records, so the summary does not imply independent signal occurrences.


## Analyst review history integrity

- SQLite triggers now reject direct updates and deletes to `anomaly_signal_reviews`, enforcing append-only behaviour at the database layer as well as through the API.
- Tests verify that both operations fail and the original disposition remains unchanged.
- This protects records from ordinary application-level mutation; it is not tamper-proof against an administrator who can alter the database schema or file.


## Analyst review dashboard analytics

- Added an Analyst Review Effectiveness Summary panel to the dashboard.
- The panel displays disposition totals, unique reviewed signal count, per-category breakdowns and the latest review timestamp from `GET /api/v1/network/anomalies/quality/review-summary`.
- Dashboard refresh now retrieves the grouped signal-quality report and the review summary explicitly, keeping the signal-quality data aligned with its corresponding dashboard variable.
- Metrics remain descriptive counts of analyst-entered labels, not detection accuracy or false-positive rates.


## Analyst review summary API verification

- Added API-level coverage for the review summary response contract and query-limit forwarding.
- Added boundary checks confirming the endpoint rejects limits below 1 and above 500 with HTTP 422.
- Service tests continue to cover disposition totals, category aggregation, unique signal counts and empty history.


## Analyst review input validation

- API validation trims surrounding whitespace from entity, category, source, disposition, and notes before applying field constraints.
- Required signal identifiers reject blank values and remain limited to 200 characters; dispositions must match the four documented labels; notes remain optional and limited to 2,000 characters.
- Whitespace-only notes are normalised to an empty string. Non-string values are rejected by API validation, and the service independently checks types and bounds for direct callers.
- Added service and API tests for trimming, blank required fields, invalid dispositions, overlong values, optional notes, and incorrect data types.
- Validation failures at the API boundary return HTTP 422. Review history remains append-only and no review label suppresses or changes anomaly severity.
- All test data uses synthetic, non-identifying values.


## Offline MAC/OUI vendor intelligence

- Added `app/services/oui_registry.py` to load operator-provided IEEE MA-L, MA-M, and MA-S assignment CSV data from a local file.
- Device intelligence now resolves the registered organisation using longest-prefix matching (36-bit MA-S, 28-bit MA-M, then 24-bit MA-L) and reports the matched assignment and lookup status.
- The default registry path is `data/oui_registry.csv`; operators may set `NEXUS_OUI_REGISTRY_PATH` to another local CSV path.
- The registry is not bundled with NEXUS. Obtain the public listing from the official [IEEE Registration Authority](https://standards.ieee.org/products-programs/regauth/) and place the selected CSV locally. This avoids redistributing a third-party registry snapshot and keeps lookups offline.
- Locally administered/randomised, multicast, and invalid MAC addresses are not assigned a vendor. Unmatched entries remain unresolved rather than being guessed.
- A registry assignment identifies the registered address-block organisation only. It does not prove device model, owner, physical identity, or current manufacturer; registry snapshots can be incomplete or outdated.
- No MAC address or lookup query is sent externally. Tests use synthetic assignments and non-identifying sample addresses.


## Gateway and DNS infrastructure change history

- Added `app/services/infrastructure_history.py` to save explicitly requested gateway/DNS assessment snapshots in the local SQLite database.
- Added `POST /api/v1/network/infrastructure/intelligence/history` to run the existing bounded read-only assessment and save a compact gateway/DNS state snapshot.
- Added `GET /api/v1/network/infrastructure/intelligence/history` to retrieve recent snapshots and compare consecutive assessments.
- Detects gateway address changes, gateway ICMP reachability changes, DNS server-list changes, and per-resolver test-result changes.
- Persistence is opt-in through the POST endpoint; ordinary infrastructure intelligence GET requests remain non-persistent. The saved records can contain real local gateway and DNS addresses, so they remain in the configured local database and should not be published.
- Comparisons describe observed state changes only. ICMP/DNS failures may reflect filtering or transient conditions and do not prove infrastructure failure or malicious activity.
- Added synthetic tests for first-snapshot behaviour, configuration changes, reachability changes, bounded history, and API validation. No packet payloads are stored, no external lookup is made, and no network settings are changed.


## DNS resolver reliability and response-code trends

- Added `app/services/dns_reliability.py` to summarise imported DNS response codes by resolver and compare adjacent time windows anchored to the newest observed event.
- Reports query totals, NOERROR successes, NXDOMAIN negative responses, resolver errors (SERVFAIL, REFUSED, TIMEOUT), and per-code counts.
- Flags a resolver error-rate increase of at least 20 percentage points only when both adjacent windows contain at least three observations.
- Added `GET /api/v1/network/dns/reliability` with bounded event history and window-size parameters.
- Sparse history is explicitly labelled insufficient rather than healthy. NXDOMAIN is not counted as a resolver outage.
- This is analysis of operator-imported metadata only; automatic DNS capture and active resolver probes are not enabled. Changes can reflect normal application behaviour, resolver policy, filtering, or transient conditions and do not establish root cause or malicious activity.
- Added synthetic tests for response-code categorisation, resolver error-rate changes, insufficient samples, empty history, and API parameter validation. No payloads are stored or external DNS lookups performed.


## Evidence-based DNS failure diagnosis

- Added `app/services/dns_diagnosis.py` to compare DNS response patterns by resolver and queried domain within a bounded recent window.
- Distinguishes likely resolver-specific patterns (one resolver errors across multiple domains while another resolver succeeds for those domains) from likely domain-specific patterns (multiple resolvers error on one domain while succeeding on other domains).
- Reports NXDOMAIN separately as a negative DNS answer, not as proof of resolver failure. Insufficient samples and mixed outcomes remain inconclusive.
- Added `GET /api/v1/network/dns/diagnosis` with bounded event history and window-size parameters.
- Each finding includes the observed comparison and explicitly states that root cause is not confirmed.
- Analysis uses only operator-imported DNS metadata. Different resolvers can have distinct policies, caches, filters, and upstream paths; missing observations can change the interpretation.
- Added synthetic tests for resolver-specific and domain-specific patterns, NXDOMAIN separation, insufficient samples, empty history, and API bounds. No active probes, external lookups, packet payload capture, or configuration changes occur.


## DNS query behaviour profiling

- Added `app/services/dns_profile.py` to summarise imported DNS query metadata within a bounded recent time window.
- Reports query-type and response-code distributions, top queried domains, per-resolver activity and error rates, import-source counts, and domains with NXDOMAIN responses.
- Resolver error rates include SERVFAIL, REFUSED, and TIMEOUT; NXDOMAIN remains a negative answer and is not counted as a resolver transport error.
- Added `GET /api/v1/network/dns/profile` with bounded event-history and time-window parameters.
- The profile is descriptive: high query volume or concentrated domain activity is not automatically labelled suspicious. It does not infer user identity, device ownership, malicious intent, or root cause.
- Added synthetic tests for distributions, resolver error rates, time-window filtering, empty history, and API validation. No active DNS probes, external lookups, packet payload capture, or configuration changes occur.


## Combined DNS intelligence correlation

- Added `app/services/dns_intelligence_correlation.py` to combine the DNS behaviour profile, cross-resolver/domain failure diagnosis, and adjacent-window resolver reliability analysis.
- Corroborates a resolver-specific issue only when the same resolver has both a resolver-specific failure pattern across multiple domains and an increased error rate between comparable windows.
- Returns component evidence alongside the combined assessment so the underlying observations remain inspectable.
- Added `GET /api/v1/network/dns/correlation` with bounded event-history and time-window parameters.
- Corroboration prioritises analyst review; it does not confirm root cause, compromise, or malicious activity. Different resolver policies, caches, filters, and upstream paths remain possible explanations.
- Added synthetic tests for a corroborated resolver pattern, empty history, parameter bounds, and the API endpoint. No active DNS probes, external lookups, packet payload capture, or configuration changes occur.


## DNS investigation recommendations

- Added `app/services/dns_investigation.py` to translate DNS diagnosis, resolver reliability, and query-profile evidence into prioritised manual investigation steps.
- Resolver-specific patterns recommend comparing approved resolver configuration, forwarding, filtering, service logs, and controlled queries.
- Domain-specific patterns recommend checking hostname spelling, DNS records, delegation, and resolver policy differences.
- Resolver reliability changes recommend reviewing service health, time-correlated logs, upstream paths, and recent authorised changes.
- Repeated NXDOMAIN answers are handled separately as negative responses, not resolver transport errors.
- Added `GET /api/v1/network/dns/investigation` with bounded history and time-window parameters.
- The endpoint is guidance-only: it does not execute DNS queries, change resolver settings, or modify infrastructure. All recommendations require an authorised operator and do not confirm root cause or attack.
- Added synthetic tests for resolver-specific recommendations, empty-history guidance, parameter validation, and API response behaviour.


## DNS investigation case management

- Added `app/services/dns_investigation_cases.py` to save a point-in-time snapshot of combined DNS evidence and its generated investigation recommendations.
- DNS cases have explicit `open`, `acknowledged`, and `resolved` statuses.
- Added an append-only activity timeline for case creation, status changes, and analyst notes. SQLite triggers reject ordinary UPDATE and DELETE operations on activity records; this is not protection against an administrator modifying the database file or schema.
- Added API routes:
  - `POST /api/v1/network/dns/cases` captures the current imported DNS evidence and recommendations.
  - `GET /api/v1/network/dns/cases` lists saved snapshots.
  - `PATCH /api/v1/network/dns/cases/{case_id}` changes status after an explicit analyst decision.
  - `GET /api/v1/network/dns/cases/{case_id}/activity` reads the timeline.
  - `POST /api/v1/network/dns/cases/{case_id}/activity` appends an analyst note.
- Case creation requires imported DNS observations and stores the evidence/recommendation snapshots rather than silently refreshing them later.
- Cases do not confirm root cause or malicious activity and do not execute DNS checks or modify infrastructure.
- Added synthetic tests for snapshot persistence, status changes, append-only activity, missing evidence, validation, and API behaviour.


## DNS investigation resolution verification

- Added append-only recommendation review records to DNS cases, including the recommendation ID, analyst-recorded outcome, notes, timestamp, and optional after-check evidence.
- Supported outcomes are `issue_resolved`, `no_issue_found`, `issue_still_present`, `inconclusive`, and `not_performed`.
- Added `POST /api/v1/network/dns/cases/{case_id}/recommendation-reviews` to record a manual check result and `GET /api/v1/network/dns/cases/{case_id}/recommendation-reviews` to retrieve review history.
- A DNS case can be marked `resolved` only when every recommendation in its saved snapshot has a latest review of `issue_resolved` or `no_issue_found`. Unperformed, inconclusive, or still-present results prevent resolution.
- Review records are append-only under ordinary SQLite operations. A resolved case must be explicitly reopened before adding further recommendation reviews.
- These outcomes are analyst-supplied records, not independently verified measurements. NEXUS does not execute the recommended checks, assert root cause, or make infrastructure changes.
- Added synthetic tests for resolution gating, recommendation matching, review history, append-only protections, and API validation.


## DNS investigation case reporting

- Added `build_dns_investigation_case_report` to assemble a consolidated report from a saved DNS case.
- The report includes the original evidence snapshot, original recommendations, latest review per recommendation, review history, outcome counts, activity timeline, case status, and generation timestamp.
- Added `GET /api/v1/network/dns/cases/{case_id}/report`.
- Recommendation verification is derived from the latest analyst-recorded outcome. Only `issue_resolved` and `no_issue_found` count as completed; other outcomes remain pending or inconclusive.
- The report explicitly states that evidence snapshots are historical, analyst outcomes are not independently verified, and a resolved workflow status is not proof of remediation or root cause.
- Added synthetic service and API tests for report contents and missing-case handling.


## Recurring DNS investigation case intelligence

- Added `app/services/dns_case_trends.py` to compare saved DNS case snapshots and summarise repeated diagnosis labels, finding types, resolver-reliability signals, and recommendation categories.
- Added `GET /api/v1/network/dns/cases/intelligence/trends` with a bounded case limit of 1–100.
- A pattern is reported as recurring only when it appears in at least two saved cases. Results include case IDs, status counts, and the first/last case creation timestamps.
- Review outcomes are aggregated descriptively; they are analyst-supplied and are not independently verified.
- The trend response intentionally omits resolver IP addresses and queried domain names. It reports pattern labels and local case IDs for traceability.
- Recurrence does not establish a shared root cause, compromise, or attack. Cases may overlap or use the same imported DNS observations.
- Added synthetic tests for recurring labels, identifier omission, review outcome aggregation, insufficient case history, parameter validation, and API behaviour.



## DNS investigation case prioritisation

- Added `app/services/dns_case_prioritisation.py` to rank saved DNS cases using explainable factors: saved evidence breadth, unresolved recommendations, analyst outcomes still marked issue-present, recurring labels, and workflow status.
- Added `GET /api/v1/network/dns/cases/intelligence/priorities` with a bounded case limit of 1–100.
- Each result includes a deterministic score, priority band, factor points, and plain-language reasons. Scores are workflow triage aids, not calibrated risk or attack probabilities.
- The response omits resolver addresses, queried domains, case titles, and analyst notes. It uses saved snapshots and review records only.
- Analyst outcomes are not independently verified; recurring labels may reflect overlapping observations. No root cause or attack is confirmed, no live DNS probes run, and no infrastructure is changed.
- Added synthetic tests for ranking, explanations, identifier omission, empty history, and input bounds.




## Unified cross-layer cybersecurity investigation

- Added `app/services/cross_layer_investigation.py` to join exact IP observations across imported DNS answer metadata, authorised LAN discovery changes, newly responding service ports, active health alerts, and structured security-event patterns supplied with the request.
- Added `POST /api/v1/network/security/cross-layer-investigation`. Security event input is optional and bounded to 500 records; supplied events are analysed in memory and are not persisted.
- Correlations require at least two distinct evidence sources to reference the same canonical IP. Each result retains source labels, evidence signals, and severity for analyst review.
- The response reports source coverage and data availability so missing evidence is not mistaken for a clean result.
- Matching IPs are investigation leads only. NAT, proxies, CDNs, shared hosting, address reuse, overlapping observations, and incomplete logs can produce ambiguous results.
- No packet payloads are inspected, no active probes are launched, no account or network setting is changed, and no root cause or attack is confirmed.
- Saved DNS/discovery/exposure/alert history may include real local network identifiers; keep the local database private. Tests and examples use synthetic reserved IP addresses.




## Unified cross-layer investigation case management

- Added `app/services/cross_layer_cases.py` to persist point-in-time snapshots from the unified DNS, authorised discovery, service exposure, health-alert, and supplied security-event correlation workflow.
- Added APIs to create and list cases, retrieve a saved report, change workflow status, and read/append analyst activity:
  - `POST /api/v1/network/security/cross-layer-cases`
  - `GET /api/v1/network/security/cross-layer-cases`
  - `GET /api/v1/network/security/cross-layer-cases/{case_id}/report`
  - `PATCH /api/v1/network/security/cross-layer-cases/{case_id}`
  - `GET /api/v1/network/security/cross-layer-cases/{case_id}/activity`
  - `POST /api/v1/network/security/cross-layer-cases/{case_id}/activity`
- Cases use explicit `open`, `acknowledged`, and `resolved` workflow states. Status is an analyst decision; it does not independently verify remediation.
- The original evidence snapshot is preserved in the local SQLite database. Case activity records are append-only under ordinary SQLite operations; this is not tamper-proof against database administrators or direct file/schema changes.
- Case listing omits the detailed snapshot. Reports return the original evidence and warn that saved identifiers may be sensitive local network data; keep the database private.
- Creation requires available cross-layer evidence. Supplied security events are analysed for the snapshot and are not separately persisted by the event-analysis service.
- Added synthetic tests for snapshot persistence, reporting, status changes, append-only activity, missing evidence, and API validation. No live probes, packet capture, automatic blocking, or infrastructure changes are performed.




## Cross-layer investigation recommendations

- Added `app/services/cross_layer_recommendations.py` to convert correlated evidence into deterministic, prioritised manual verification steps.
- Recommendations are tailored to DNS answers, authorised discovery/service exposure changes, active health alerts, and supplied security-event patterns. They include source coverage, rationale, expected observations, and authorisation requirements.
- Evidence severity maps to triage priority (critical/high to high, warning/review to medium, otherwise informational); this is a workflow aid, not calibrated risk or attack probability.
- When evidence exists without a multi-source correlation, the engine recommends improving time alignment and independent source coverage rather than inventing a cause. Empty investigations return no recommendations.
- Added `POST /api/v1/network/security/cross-layer-investigation/recommendations` for fresh analysis and `GET /api/v1/network/security/cross-layer-cases/{case_id}/recommendations` for guidance based on a saved snapshot.
- Guidance is non-executing. NEXUS does not launch probes, inspect payloads, block traffic, or change network settings. Suggested checks must be performed by authorised operators.
- Added synthetic tests for source-specific guidance, priority mapping, uncorrelated/empty evidence, API responses, and missing cases.


## Cross-layer recommendation verification

- Added append-only analyst verification records for recommendations generated from a saved cross-layer case.
- Supported outcomes are `issue_resolved`, `no_issue_found`, `issue_still_present`, `inconclusive`, and `not_performed`. Each record stores the recommendation ID, notes, timestamp, and up to 50 after-check evidence items.
- Added `POST /api/v1/network/security/cross-layer-cases/{case_id}/recommendation-reviews` to record a manual result and `GET /api/v1/network/security/cross-layer-cases/{case_id}/recommendation-reviews` to retrieve review history.
- Recommendation IDs are checked against guidance regenerated from the case's original evidence snapshot. Reviews cannot be added while a case is marked resolved; an analyst must reopen it first.
- SQLite triggers reject ordinary UPDATE and DELETE operations on review records. This is not tamper-proof against database administrators or direct file/schema changes.
- Outcomes and after-check evidence are analyst-supplied and are not independently verified. NEXUS does not execute checks, assert root cause, confirm attacks, or change infrastructure.
- Added synthetic tests for outcomes, evidence persistence, recommendation matching, validation, missing cases, append-only protections, and API behaviour.


## Consolidated cross-layer case reports

- Added a consolidated report builder combining the original point-in-time evidence snapshot, regenerated recommendations, latest analyst review per recommendation, full review history, outcome counts, and case activity timeline.
- Added `GET /api/v1/network/security/cross-layer-cases/{case_id}/consolidated-report`.
- A recommendation is labelled `verified_complete` only when its latest analyst-supplied outcome is `issue_resolved` or `no_issue_found`; later inconclusive or not-performed reviews return it to pending/inconclusive.
- The report explicitly states that verification labels and case resolution are workflow records, not independent proof of remediation, root cause, or compromise. It performs no live checks or infrastructure changes.
- Added synthetic service and API tests for report composition, latest-review precedence, evidence/history inclusion, and missing cases.


## Cross-layer investigation case prioritisation

- Added `app/services/cross_layer_case_prioritisation.py` to rank saved cross-layer cases using explainable factors: evidence breadth (maximum 35), unresolved recommendations (maximum 20), latest analyst outcomes still marked issue-present (maximum 24), recurring source/signal patterns (10), and workflow status (maximum 15).
- Added `GET /api/v1/network/security/cross-layer-cases/intelligence/priorities` with a bounded case limit of 1–100.
- Each result includes a deterministic score, priority band, factor points, and plain-language reasons. The response omits case titles, analyst notes, entity identifiers, and evidence payloads.
- Recurrence compares source/signal labels only, not IP addresses or other entity identifiers. Repeated patterns may still reflect overlapping observations.
- Scores are analyst workflow triage aids, not calibrated risk or attack probabilities. Analyst outcomes are not independently verified; no root cause or attack is confirmed.
- The service reads saved snapshots and review records only. It performs no live checks, probes, external lookups, or infrastructure changes.
- Added synthetic tests for ranking, score explanations, review outcome handling, recurrence, identifier omission, empty history, and input bounds.


## Recurring cross-layer investigation case intelligence

- Added `app/services/cross_layer_case_trends.py` to compare bounded saved cross-layer case snapshots and identify repeated source/signal combinations and recurring signal labels.
- A pattern is reported as recurring only when it appears in at least two distinct saved cases. Results include distinct case counts, observation counts, workflow status totals, and descriptive analyst review outcome counts.
- Added `GET /api/v1/network/security/cross-layer-cases/intelligence/trends` with a bounded case limit of 1–100.
- The response omits case titles, analyst notes, IP addresses, domains, and evidence payloads. Pattern matching uses source/signal labels only, not entity identifiers.
- Recurrence can reflect overlapping observations or benign common conditions; it does not establish shared root cause, compromise, or attack. Analyst review outcomes are not independently verified.
- Analysis uses saved snapshots and review records only. It performs no live checks, probes, external lookups, or infrastructure changes.
- Added synthetic tests for minimum recurrence, case-based counts, identifier omission, review outcome aggregation, empty history, differing patterns, and API bounds.


## Cross-layer analyst outcome intelligence

- Added `app/services/cross_layer_case_outcomes.py` to summarise analyst-recorded recommendation outcomes across the newest bounded set of saved cross-layer cases.
- Recommendations are regenerated from their original saved evidence snapshots. Results group counts by recommendation category and priority, including reviewed versus pending items.
- Latest outcome counts use the most recent review per recommendation. Separate review-attempt counts preserve the history of repeated attempts without counting them as multiple completed recommendations.
- Added `GET /api/v1/network/security/cross-layer-cases/intelligence/recommendation-outcomes` with a bounded case limit of 1–100.
- The response omits case titles, analyst notes, entity identifiers, and evidence payloads.
- Outcomes are analyst-entered and not independently verified. Labels such as `issue_resolved` and `no_issue_found` are not proof of remediation; counts are not success rates or model-accuracy measurements.
- Analysis uses saved snapshots and review records only. It performs no live checks, probes, external lookups, or infrastructure changes.
- Added synthetic tests for pending/reviewed counts, latest outcome precedence, repeated attempts, category aggregation, identifier omission, empty history, and API bounds.


## Cross-layer intelligence dashboard summary API

- Added `app/services/cross_layer_dashboard.py` to combine saved-case priorities, recurring source/signal patterns, and analyst recommendation outcomes into one bounded summary.
- Added `GET /api/v1/network/security/cross-layer-cases/intelligence/dashboard` with a case limit of 1–100.
- The response includes workflow-status and priority-band counts, the ten highest-priority case summaries, up to five recurring patterns/signals, and recommendation review totals/category summaries.
- Case titles, analyst notes, entity identifiers, and evidence payloads are excluded from the dashboard response. Case IDs are retained for authorised local traceability.
- Priority scores remain deterministic triage heuristics; recurrence is not proof of a common cause; analyst-entered outcomes are not independently verified.
- The summary reads saved case snapshots and review records only. It performs no live checks, probes, external lookups, or infrastructure changes.
- Added synthetic tests for aggregation, empty history, sensitive-detail omission, limit validation, and API behaviour.


## Cross-layer dashboard data coverage

- Extended the cross-layer dashboard summary with explicit availability for case priorities, recurring patterns, and recommendation outcomes.
- Added `data_coverage.status` values `complete`, `partial`, and `unavailable`, plus the count and per-section availability flags.
- Coverage indicates whether saved-data sources returned information; it does not measure observation completeness, data quality, or monitoring health.
- Added synthetic tests for partial and unavailable source coverage.


## Cross-layer case activity trend comparisons

- Added `app/services/cross_layer_case_activity_trends.py` to compare source/signal incidence across older and newer groups within the newest bounded saved-case set.
- Added `GET /api/v1/network/security/cross-layer-cases/intelligence/activity-trends` with a case limit of 2–100.
- Each window reports case counts and time boundaries; signal comparisons report per-case rates, percentage-point changes, and increased/decreased/unchanged direction.
- Unequal window sizes are normalised by case rate. The comparison is based on case creation order, not equal-duration calendar periods.
- Case reporting volume and selection can influence the apparent trend; results do not establish changes in live network conditions, root cause, or attack.
- Responses include only source/signal labels and aggregate counts, excluding case titles, notes, entity identifiers, and evidence payloads.
- Added synthetic tests for minimum history, rate comparisons, direction, privacy exclusions, and limit validation.


## Cross-layer evidence coverage and source agreement

- Added `app/services/cross_layer_case_evidence_quality.py` to assess saved case evidence breadth and existing multi-source correlations.
- Added `GET /api/v1/network/security/cross-layer-cases/intelligence/evidence-quality` with a bounded case limit of 1–100.
- Coverage bands: limited (one source), moderate (two or three), and broad (four or five known sources).
- Source agreement means an existing correlation contains at least two distinct observation-source categories; it is not independent verification.
- Contradictory observations are explicitly marked `not_assessed`: the current saved evidence model does not define validated opposing-signal pairs.
- No numeric confidence score or attack probability is calculated. Output omits case titles, notes, entity identifiers, and evidence payloads.
- Added synthetic tests for coverage bands, source agreement, privacy exclusions, unavailable history, and API validation.


## Cross-layer contradiction detection

- Extended evidence-quality analysis to identify potential conflicts only when saved evidence includes the same explicit `observation_key`, different scalar `observation_value` values, timestamps, and at least two known source categories.
- Comparisons are limited to a 15-minute timestamp window; older observations are not treated as direct conflicts.
- Responses expose the compared field name, source categories, observation count, and time span, but never the actual values or entity identifiers.
- Flags are labelled `potential_conflict_needs_review`; they are not proof of contradictory ground truth, attack activity, or root cause.
- Historical snapshots without explicit comparable values remain not observed/not assessable.
- Added synthetic tests for positive conflict flags, privacy exclusions, and stale-observation handling.


## Cross-layer evidence quality indicators

- Extended saved-case evidence assessment with timestamp coverage, valid timestamp counts, missing/invalid timestamp counts, and observation time span.
- Added repeated source/signal/timestamp label counts to help identify possible duplicate collection.
- Repeated labels are not counted as independent corroboration; timestamp presence does not establish clock accuracy.
- Source reliability remains explicitly `not_assessed` because source-authenticity and integrity metadata are not currently captured.
- No numeric confidence score or attack probability is generated.
- Timestamp parsing normalises timezone-aware and timezone-naive values to UTC for comparison; naive timestamps are assumed UTC only for consistent arithmetic, not verified clock truth.
- Added synthetic tests for partial timestamp coverage, repeated observations, and mixed timestamp formats.


## Cross-layer case provenance and snapshot integrity

- New cross-layer cases now receive a local SHA-256 manifest at capture time, stored transactionally with the case.
- The manifest records the canonical snapshot digest, hash algorithm/version, capture timestamp, evidence count, and non-identifying source categories.
- Added append-only SQLite triggers for provenance manifest rows.
- Added `GET /api/v1/network/security/cross-layer-cases/{case_id}/provenance` to compare the current saved snapshot with its original digest.
- Verification returns `integrity_match`, `integrity_mismatch`, or `provenance_unavailable` for legacy cases without a manifest.
- The API does not expose the snapshot contents, case title, notes, or entity identifiers.
- SHA-256 detects changes only while the manifest remains trustworthy; both manifest and snapshot are in the same local database, with no external signature or tamper-proof storage. It does not prove observation authenticity or accuracy.
- Existing cases are not retroactively assigned manifests. Synthetic tests cover matching hashes, changed snapshots, append-only manifest guards, legacy cases, and API behaviour.


## Cross-layer evidence collection provenance

- Cross-layer evidence items now record the NEXUS collection method, processing timestamp, source identity category, and source-record reference availability.
- Provenance distinguishes saved DNS metadata, authorised discovery comparisons, service-exposure derivation, saved health alerts, and caller-supplied structured security events.
- Source authenticity is explicitly `not_verified`; record integrity is `not_checked`.
- Observation timestamps are distinguished from collection timestamps. A collection timestamp records when NEXUS assembled the evidence, not necessarily when the underlying event occurred.
- The collection batch reports the number of evidence items with provenance metadata.
- Provenance metadata is included in correlated evidence and saved investigation snapshots without adding user/device identifiers.
- This is traceability metadata, not source authentication, a digital signature, or proof that original observations are accurate. Caller-supplied security events remain in-memory only.
- Synthetic tests verify provenance fields for saved metadata and supplied security-event evidence.


## Evidence source verification framework

- Added a conservative source-verification policy for cross-layer evidence categories.
- Distinguishes application-record evidence, derived evidence, caller-supplied security events, and unsupported source categories.
- Every known source remains `not_verified`; unknown categories are `unsupported_source`.
- No category is automatically trusted. Identity verification, record-integrity verification, and trusted-source configuration are not yet available.
- Cross-layer evidence now carries an explicit source-verification assessment, and the investigation response includes a privacy-conscious summary grouped by source class and verification status.
- Summary output omits entity identifiers and evidence payloads; it reports zero verified items until actual verification mechanisms exist.
- Synthetic tests cover known categories, caller-supplied events, unsupported sources, empty input, and entity omission.


## Operator-managed evidence source registry

- Added a local SQLite registry for operator-defined evidence source records.
- Registration requires a supported source category, bounded descriptive metadata, an allowlisted verification method, and a timezone-aware validity window.
- New records always begin as `pending_review`; registration alone never grants trusted status.
- An explicit operator review decision is required before a source can be marked `operator_verified`; rejected and needs-review states are also supported.
- Trusted status is time-bounded and automatically becomes inactive outside the configured validity window.
- Registry review events are append-only under ordinary SQLite operations. This is not tamper-proof against an administrator who can alter the database file or schema.
- Operator verification is an attestation, not cryptographic identity or record-integrity verification. Those flags remain false.
- Registry management is currently a local service foundation only; no unauthenticated public API was added. API integration must wait for authentication and role-based access controls.
- Synthetic tests cover registration, review, expiry, validation, duplicate IDs, and audit append-only behaviour.


## Evidence-to-registry matching

- Cross-layer evidence now receives a registry-match assessment using an explicit `source_id`; matching by source category alone is prohibited.
- The resolver distinguishes missing source identity, unavailable registry, unregistered source, category mismatch, pending/rejected/needs-review status, expired or not-yet-valid records, and operator-attested matches.
- Only an exact source-ID and category match with an `operator_verified` review inside its validity window receives the `operator_attested_match` label.
- This label represents operator attestation only. Source identity and record integrity remain unverified; no cryptographic proof is inferred.
- Current collectors do not yet provide authenticated source IDs, so their evidence remains unmatched by default. This is intentional fail-closed behaviour.
- Added synthetic tests for matching, missing identity, review state, category mismatch, expiry, and unavailable registry.


## Local cryptographic evidence-integrity seals

- Added `app/services/evidence_integrity.py` with canonical-JSON HMAC-SHA256 sealing and verification for evidence records.
- Cross-layer investigation attaches a seal to each evidence record when a valid local key is configured; seals cover evidence and its collection provenance.
- Configure `NEXUS_EVIDENCE_SIGNING_KEY` with at least 32 UTF-8 bytes and optionally set `NEXUS_EVIDENCE_SIGNING_KEY_ID`. Secrets are runtime-only and must never be committed.
- Missing or invalid key configuration fails closed and marks records unsealed. Verification detects content changes and key-ID mismatches.
- This is symmetric HMAC, not an asymmetric digital signature. It does not independently authenticate a source, prevent replay/deletion, or protect against an attacker who can access both the key and database. Only the active configured key is currently supported for verification.
- Added synthetic tests for successful verification, content tampering, missing/short keys, invalid labels, and key rotation mismatch.
- No key material or real network identifiers are included in repository files.


## Saved evidence integrity verification in case reports

- Consolidated cross-layer case reports now verify every saved evidence record found in the snapshot evidence list and correlation evidence lists against its HMAC seal.
- Reports provide aggregate record counts and status counts only; integrity summaries do not expose entity identifiers or evidence payloads.
- Distinguishes valid seals, tampered records, missing seals, missing/invalid key configuration, and key-ID mismatches through the verifier status categories.
- A report is marked fully verified only when at least one record exists and every assessed record verifies with the active configured key.
- Missing evidence, missing seals, unavailable keys, or any failed verification never count as verified.
- Verification is performed when the report is generated; it does not modify saved evidence or create a separate tamper-proof audit log.
- HMAC limitations remain: shared-secret trust, no independent source authentication, no replay/deletion protection, and no protection against an attacker with both database and key access.


## Privacy-minimised external evidence anchoring

- Added `app/services/external_evidence_anchor.py` to prepare a digest-only external anchor package after local snapshot-manifest verification succeeds.
- Packages contain the snapshot SHA-256 digest, manifest version, capture timestamp, format, and deterministic anchor reference. They omit case IDs, titles, notes, entity identifiers, and evidence payloads.
- Added comparison of a payload retrieved independently from an external store against the current locally verified case.
- No external provider integration, network upload, or automatic storage is performed. The operator must store the exact payload in a separately administered immutable/append-only destination and retain its own timestamp and object/version receipt.
- Package generation fails closed when local provenance is missing or the snapshot no longer matches its manifest.
- Added synthetic tests for privacy exclusions, matching/mismatching external payloads, local tampering, and legacy cases.
- This provides an export/verification foundation, not proof of external anchoring. Provider authenticity, receipt authenticity, retention, and separate administration remain external responsibilities.


## External anchor receipt consistency verification

- Added `verify_external_anchor_receipt` to validate a supplied external-storage receipt against the exact SHA-256 digest of the anchor payload generated from the current locally verified case.
- Checks receipt format, required provider/object metadata, timezone-aware storage timestamp, digest format and equality, supported retention mode, and optional retention-until timestamp.
- Distinguishes inconsistent receipts from structurally and digest-consistent receipts.
- Consistent receipts are explicitly labelled `receipt_consistent_unverified`; provider authenticity is never inferred from caller-supplied JSON.
- No provider-specific API, signature validation, timestamp authority, network request, or automatic upload is implemented.
- Added synthetic tests for matching receipts, wrong digests, malformed timestamps/retention modes, and local snapshot tampering.


## Cryptographically authenticated external receipt signatures

- Added provider-neutral Ed25519 detached-signature verification for external anchor receipts.
- Verification uses an operator-supplied trusted public-key mapping indexed by key ID; receipt-supplied keys are never trusted.
- The signature covers deterministic canonical JSON for all receipt fields except the detached signature, signature algorithm, and key ID metadata.
- Rejects missing or unknown trusted keys, unsupported algorithms, malformed encodings/key lengths, invalid signatures, and modified receipt content.
- Added the `cryptography` runtime dependency for Ed25519 verification.
- Synthetic tests cover valid signatures, receipt tampering, absent/untrusted keys, and unsupported algorithms.
- Signature verification alone does not prove external storage, retention enforcement, or timestamp accuracy. Receipt consistency/digest validation and signature verification are separate checks; both are required.
- Private signing keys are not stored or generated by NEXUS and must never be committed. Trusted public keys must be provisioned out-of-band and protected from unauthorised changes.


## Trusted external anchor public-key lifecycle

- Added `app/services/trusted_external_anchor_keys.py` to manage trusted Ed25519 public keys used for external receipt signature verification.
- Public-key registration validates Base64 and the exact 32-byte Ed25519 raw-key length, computes a SHA-256 fingerprint, and always begins in `pending_review`.
- Operator review can activate, reject, or return a key to review after an out-of-band fingerprint check. Only activated keys within their validity windows enter the verification keyring.
- Added immediate revocation and a documented rotation sequence: register and verify a replacement, activate it, then revoke the old key.
- Registry listing exposes key fingerprints and lifecycle metadata, not the stored Base64 key material.
- Added append-only SQLite audit events for registration, review, and revocation under normal SQL operations. This is not tamper-proof against database/schema administrators.
- Added `verify_external_anchor_receipt_with_registry` to connect the active-key registry to Ed25519 receipt verification.
- No private keys are stored. Registry management remains service-level only; public API integration is deferred until authentication and role-based access controls exist.
- Synthetic tests cover pending state, activation, signature verification, revocation, invalid/duplicate keys, and audit append-only behaviour.


## End-to-end external evidence anchor verification

- Added `verify_external_anchor_end_to_end` to combine local snapshot provenance verification, receipt structure/digest consistency, and Ed25519 signature verification against the active trusted-key registry.
- Verification fails closed: local provenance failure stops the process; inconsistent receipt content or payload digest cannot be rescued by a valid signature; a consistent unsigned or untrusted receipt is not marked verified.
- Added explicit statuses: `local_integrity_not_verified`, `receipt_inconsistent`, `receipt_consistent_signature_unverified`, and `external_anchor_verified`.
- Only the final status sets `external_anchor_verified=true`. Provider storage, retention enforcement, and timestamp accuracy remain independent claims requiring provider-specific or external evidence.
- Added synthetic tests for a complete valid path, unsigned receipt, signed wrong digest, and tampered local snapshot.
- No external network calls, uploads, private keys, or real personal/network data are involved.


## Authenticated external evidence anchor API

- Added a dedicated API router for receipt verification and trusted public-key lifecycle operations.
- Added separate analyst/admin bearer roles. Analysts can verify receipts; admins can verify and administer public keys. Admin credentials inherit analyst access.
- Credentials are read from `NEXUS_ANCHOR_ANALYST_TOKEN` and `NEXUS_ANCHOR_ADMIN_TOKEN`, must be at least 32 characters, and are compared with constant-time comparison. Missing configuration fails closed.
- Key-management endpoints expose fingerprints and trust metadata only; public-key bytes are not returned by listing, and private keys are never accepted.
- Verification API response is allowlisted and excludes provider labels, external object references, case snapshots, notes, and evidence payloads.
- Added API tests for missing configuration, missing credentials, analyst/admin role separation, admin verification access, and response privacy.
- This is a minimal shared-token role boundary, not a full identity provider. HTTPS, managed secret storage, network restrictions, rotation, rate limiting, and user-attributed audit trails are required before production exposure.


## Individual operator identity foundation

- Added a local SQLite operator-account service with salted PBKDF2-HMAC-SHA256 password hashes and opaque random bearer sessions.
- Added one-time first-admin bootstrap protected by a separately configured high-entropy environment secret.
- Added login and logout endpoints; sessions expire after eight hours, and only SHA-256 token digests are stored.
- Added admin-only account listing, account creation, role updates, and account deactivation. Deactivation revokes existing sessions; role changes are reflected on subsequent requests.
- Prevented demotion or deactivation of the final active administrator.
- Integrated individual operator sessions with the existing analyst/admin role checks for external-anchor APIs. Existing shared bearer tokens remain temporarily supported for compatibility.
- Added service and API tests for one-time bootstrap, password hashing, login failures, session revocation, role enforcement, disabled accounts, and final-admin protection.
- This remains an initial single-instance identity foundation. SSO/MFA, password recovery/change, login rate limiting, per-user audit attribution, and production deployment hardening remain outstanding.
