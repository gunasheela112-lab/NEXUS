# Contributing to NEXUS

Thank you for helping improve NEXUS.

## Development principles

- Preserve existing behaviour unless a change explicitly documents the migration.
- Prefer small, testable changes over broad rewrites.
- Keep network and security findings evidence-based, explainable, and appropriately qualified.
- Do not describe an observation as a confirmed attack, vulnerability, or compromised device without independent evidence.
- Use synthetic, non-identifying data in code, tests, examples, screenshots, and documentation.
- Never commit credentials, tokens, private keys, personal information, or real network identifiers.

## Local setup

Use Python 3.12:

```bat
py -3.12 -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements-dev.txt
```

## Before opening a pull request

Run:

```bat
python -m compileall -q app tests
python -m pytest -q
python -m ruff check .
```

Explain any checks that cannot be run locally. GitHub Actions also runs a dependency security audit.

## Pull requests

- Use a focused branch and a descriptive commit/PR title.
- Explain the problem, approach, and user-visible impact.
- Include or update tests for behaviour changes and security-sensitive paths.
- Update documentation when endpoints, configuration, limitations, or workflows change.
- Include no real secrets or identifying network evidence.
- Do not merge until required checks pass and any security-sensitive changes have been reviewed.

## Network testing

Only perform discovery or testing on networks and address ranges for which you have explicit authorisation. Tests should use mocked collectors and synthetic fixtures rather than probing real networks.
