# Security Policy

## Supported versions

| Version | Status |
| --- | --- |
| 0.x | active |

We are pre-1.0; only the latest minor release receives security fixes.

## Reporting a vulnerability

Please **do not** open public GitHub issues for security vulnerabilities.

- Preferred: GitHub private vulnerability reporting, from the repository's **Security** tab (**Report a vulnerability**), once it is enabled for the repository.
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

## Security checks in CI

- CodeQL (`security-and-quality` queries) runs on every push and pull request to `main` and weekly, from `.github/workflows/codeql.yml`. Its results upload to GitHub code scanning, which must be enabled for the repository.
- `pip-audit` fails the build on a known vulnerability in the installed dependencies (`.github/workflows/ci.yml`).
- The CLI smoke flow runs `appsec-kg` end to end against `examples/demo-workspace`, including the gate and diff exit codes. It does not scan this repository's own code.
- `.github/workflows/security-ci-cd.yml` runs on every push and pull request to `main`, weekly and on demand: Semgrep, Trivy (dependency vulnerabilities, misconfigurations and secrets), KICS, Gitleaks over the git history, Dependency Review on pull requests, actionlint, and a CycloneDX SBOM of the source tree. Results upload to code scanning. Snyk Code and Snyk Open Source run only when the repository variable `SNYK_ENABLED` is `true` and a `SNYK_TOKEN` secret exists.
- OpenSSF Scorecard runs weekly, on pushes to `main` and on branch protection changes (`.github/workflows/scorecard.yml`), and publishes its results.
- Each published release gets a CycloneDX SBOM of the package and its runtime dependencies (`.github/workflows/release-sbom.yml`).
