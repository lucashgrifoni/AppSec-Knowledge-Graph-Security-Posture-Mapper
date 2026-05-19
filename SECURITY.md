# Security Policy

## Supported versions

| Version | Status |
| --- | --- |
| 0.x | active |

We are pre-1.0; only the latest minor release receives security fixes.

## Reporting a vulnerability

Please **do not** open public GitHub issues for security vulnerabilities.

- Email: lucas.henriquegrifoni@gmail.com
- Subject: `[appsec-kg security] <short title>`
- Include: reproduction steps, affected version, impact assessment, and any mitigations you have already tried.

We aim to:

- Acknowledge within 72 hours.
- Confirm and assess within 7 days.
- Provide a fix or mitigation plan within 30 days.

## Scope

In scope:
- Code in `src/appsec_kg/**`.
- CI workflows in `.github/workflows/**`.
- Documented examples that ingest user data.

Out of scope:
- Dependencies (please report directly to their maintainers).
- Findings that require already-compromised infrastructure.

## Disclosure

We follow a 90-day coordinated disclosure window. We will credit reporters in the changelog unless they prefer anonymity.

## Dogfooding

`appsec-kg` runs against itself in CI - see `.github/workflows/self-scan.yml` (when present).
