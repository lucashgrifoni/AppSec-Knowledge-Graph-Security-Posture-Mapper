# Security Posture Report
_Generated 2026-05-19T18:10:34.998682Z_

- Applications: **3**
- Average posture score: **67.0**


## Executive summary

- **Open critical findings**: 1
- **Internet-facing critical dependency exposures**: 3
- **Releases with evidence gaps**: 2
- **Repositories without owner**: 2
- **Applications without threat model**: 2
- **Expired exceptions still on record**: 1
- **Applications at grade D/F**: 1

## Top risks

### Critical findings (unresolved)

| Finding | Tool | Repository | Application |
| --- | --- | --- | --- |
| Hardcoded secret detected | semgrep | repo:payments-api | app:payments-api |

### Critical dependencies on internet-facing apps

| Application | Dependency | Version | Vulnerability |
| --- | --- | --- | --- |
| Marketing Site | lodash-compat | 4.17.15 | CVE-2022-98765 |
| Payments API | log4j-compat | 2.14.1 | CVE-2021-44999 |
| Payments API | lodash-compat | 4.17.15 | CVE-2022-98765 |

## Score per application

| Application | Criticality | Exposure | Score | Grade |
| --- | --- | --- | --- | --- |
| Marketing Site | medium | internet_facing | 80 | B |
| Admin Portal | high | internal | 63 | C |
| Payments API | high | internet_facing | 58 | D |

### Marketing Site (score 80 / grade B)

Base 100 + bonuses 10 (raw 10, cap 15) + penalties -30 = **80**.

**Top detractors**

| Rule | Impact | Entity | Description |
| --- | --- | --- | --- |
| SCR-003 | -15 | dep:pkg:pypi/lodash-compat@4.17.15 | Critical dependency lodash-compat@4.17.15 affected by vuln:CVE-2022-98765 on internet-facing app. |
| SCR-006 | -8 | pipeline:marketing-site-ci | Pipeline marketing-site CI has no code scanning enabled. |
| SCR-010 | -7 | app:marketing-site | Required control family 'SCA' is not covered for application (criticality=medium). |

**Positive factors**

| Rule | Impact | Entity | Description |
| --- | --- | --- | --- |
| SCR-BONUS-NO-CRIT | +5 | app:marketing-site | No open critical findings (outside of active exceptions). |
| SCR-BONUS-VEX | +2 | vuln:CVE-2020-11023 | Vulnerability CVE-2020-11023 declared not_affected by VEX from Payments Platform Security. |
| SCR-BONUS-SBOM | +3 | app:marketing-site | At least one pipeline produces an SBOM. |

### Admin Portal (score 63 / grade C)

Base 100 + bonuses 5 (raw 5, cap 15) + penalties -42 = **63**.

**Top detractors**

| Rule | Impact | Entity | Description |
| --- | --- | --- | --- |
| SCR-005 | -10 | pipeline:admin-portal-ci | Pipeline admin-portal CI ships without an SBOM while application is criticality=high. |
| SCR-007 | -10 | app:admin-portal | No threat model on a high-criticality application (criticality=high). |
| SCR-002 | -8 | finding:08184b0931ff8e8e | Open high finding: Potential SQL injection |
| SCR-010 | -7 | app:admin-portal | Required control family 'Secrets' is not covered for application (criticality=high). |
| SCR-010 | -7 | app:admin-portal | Required control family 'ThreatModel' is not covered for application (criticality=high). |

**Positive factors**

| Rule | Impact | Entity | Description |
| --- | --- | --- | --- |
| SCR-BONUS-NO-CRIT | +5 | app:admin-portal | No open critical findings (outside of active exceptions). |

### Payments API (score 58 / grade D)

Base 100 + bonuses 13 (raw 13, cap 15) + penalties -55 = **58**.

**Top detractors**

| Rule | Impact | Entity | Description |
| --- | --- | --- | --- |
| SCR-001 | -20 | finding:93076d4bf74bbcf8 | Open critical finding without active exception: Hardcoded secret detected |
| SCR-003 | -15 | dep:pkg:maven/org.example.log/log4j-compat@2.14.1 | Critical dependency log4j-compat@2.14.1 affected by vuln:CVE-2021-44999 on internet-facing app. |
| SCR-003 | -15 | dep:pkg:pypi/lodash-compat@4.17.15 | Critical dependency lodash-compat@4.17.15 affected by vuln:CVE-2022-98765 on internet-facing app. |
| SCR-004 | -5 | dep:pkg:pypi/sqlalchemy@2.0.23 | High-severity vulnerability in sqlalchemy@2.0.23 (vuln:GHSA-mph7-4cmf-6xqc). |

**Positive factors**

| Rule | Impact | Entity | Description |
| --- | --- | --- | --- |
| SCR-BONUS-SBOM | +3 | app:payments-api | At least one pipeline produces an SBOM. |
| SCR-BONUS-TM | +5 | app:payments-api | Application has a threat model attached. |
| SCR-BONUS-COVERAGE | +5 | app:payments-api | All required control families are covered. |

## Findings by application

### Admin Portal

| Severity | Status | Rule | Tool | Location |
| --- | --- | --- | --- | --- |
| high | open | python.lang.security.sql-injection | semgrep | apps/admin-portal/src/users/search.py:87 |

### Marketing Site

| Severity | Status | Rule | Tool | Location |
| --- | --- | --- | --- | --- |
| medium | open | python.lang.security.weak-tls | semgrep | sites/marketing-site/infra/ingress.yaml:14 |

### Payments API

| Severity | Status | Rule | Tool | Location |
| --- | --- | --- | --- | --- |
| critical | open | python.lang.security.hardcoded-secret | semgrep | services/payments-api/config/loader.py:42 |
| high | resolved | python.lang.security.insecure-deserialization | semgrep | services/payments-api/src/legacy/jobs.py:120 |

## Ownership gaps

Repositories with no declared owner or with an unresolved owner reference.

Rows: **2** | Severity: **medium**

| repository_id | repository_name | application_id | issue |
| --- | --- | --- | --- |
| repo:internal-scripts | internal-scripts |  | owner_id 'owner:nonexistent-team' does not resolve |
| repo:legacy-docs | legacy-docs |  | no owner_id declared |

## Release readiness

Releases that are missing evidence required for their application's criticality.

Rows: **2** | Severity: **high**

| release_id | application_id | version | criticality | required_evidence | missing_evidence |
| --- | --- | --- | --- | --- | --- |
| release:admin-portal:1.0.0 | app:admin-portal | 1.0.0 | high | sbom,sast-report,threat-model | sbom,threat-model |
| release:marketing-site:3.1.0 | app:marketing-site | 3.1.0 | medium | sbom,sast-report | sbom,sast-report |

## Control coverage

Per-application view of required vs covered control families.

Rows: **3** | Severity: **medium**

| application_id | application_name | criticality | required | covered | missing | coverage_pct |
| --- | --- | --- | --- | --- | --- | --- |
| app:admin-portal | Admin Portal | high | SAST,SCA,Secrets,ThreatModel | SAST,SCA | Secrets,ThreatModel | 50.0 |
| app:marketing-site | Marketing Site | medium | SAST,SCA | SAST | SCA | 50.0 |
| app:payments-api | Payments API | high | SAST,SCA,Secrets,ThreatModel | SAST,SCA,Secrets,ThreatModel |  | 100.0 |

## Appendix - data sources

All data in this report comes from the ingested workspace, with the provenance stored on every node and edge (see `graph.json`).

Queries evaluated for this report:

- `applications-with-stale-threat-model` - 0 rows, severity=medium
- `apps-without-threat-model` - 2 rows, severity=high
- `control-coverage` - 3 rows, severity=medium
- `controls-without-evidence` - 0 rows, severity=medium
- `coverage-by-team` - 3 rows, severity=medium
- `critical-findings-without-control` - 1 rows, severity=critical
- `epss-prioritized-findings` - 0 rows, severity=high
- `exceptions-without-approver` - 0 rows, severity=medium
- `expired-exceptions` - 1 rows, severity=medium
- `iac-misconfig-in-internet-facing` - 0 rows, severity=high
- `internet-facing-critical-dependencies` - 3 rows, severity=critical
- `kev-exposed-applications` - 0 rows, severity=critical
- `pipelines-without-sbom` - 1 rows, severity=high
- `pipelines-without-slsa-attestation` - 0 rows, severity=medium
- `posture-by-application` - 3 rows, severity=info
- `release-readiness-gaps` - 2 rows, severity=high
- `releases-shipped-with-expired-controls` - 0 rows, severity=high
- `repositories-without-owner` - 2 rows, severity=medium
- `secrets-active-in-default-branch` - 0 rows, severity=high
- `shared-vulnerable-dependencies` - 1 rows, severity=high
- `top-blast-radius-dependencies` - 5 rows, severity=high
- `vex-suppressed-vulnerabilities` - 1 rows, severity=medium
