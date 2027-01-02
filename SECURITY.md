# Security Policy

## Scope

NEXUS is an actively developed network reliability and cybersecurity intelligence project. Security reports are welcome for vulnerabilities in the application, API, authentication, evidence handling, dependency configuration, or GitHub Actions workflows.

## Reporting a vulnerability

Please do not publish exploitable details, credentials, tokens, private keys, personal information, or sensitive network evidence in a public issue.

If GitHub's **Report a vulnerability** option is available in this repository's Security tab, use that private reporting channel. Otherwise, contact the repository maintainer privately through the maintainer's GitHub profile and include:

- A concise description and affected component.
- The impact and realistic prerequisites.
- Reproduction steps using synthetic or non-sensitive data.
- Any suggested mitigation.

Allow reasonable time for investigation and a fix before public disclosure. Do not access, modify, or retain data or systems that you are not authorised to test.

## Safe testing

- Use an isolated lab or a network for which you have explicit permission.
- Use synthetic accounts, credentials, hostnames, addresses, and event fixtures.
- Do not include live tokens, passwords, private keys, real user data, or raw packet captures in reports or commits.
- Do not treat a NEXUS heuristic finding as confirmation of compromise.

## Deployment note

The development server is not intended for direct public exposure. Before production deployment, operators must provide HTTPS, managed secrets, restricted network access, login rate limiting, appropriate backups, monitoring, and an operational incident-response process.
