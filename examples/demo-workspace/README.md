# Demo Workspace

Synthetic, interlocking AppSec data that exercises every query, the scoring engine and the Markdown report. Nothing here references real systems, credentials, hosts or people.

## Shape

```text
catalog/
  applications.yaml
  owners.yaml
  repositories.yaml
  services.yaml
pipelines/
  pipelines.yaml
findings/
  code-scanning.sarif
sbom/
  payments-api.cyclonedx.json
  marketing-site.cyclonedx.json
controls/
  controls.yaml
  policies.yaml
  exceptions.yaml
releases/
  releases.yaml
vex/
  marketing-site.vex.json
```

## Signals baked in

- `payments-api` - internet-facing, high criticality, owner + threat model present, SBOM produced, SAST+secrets controls active, but one **critical** finding and one critical CVE (log4j) covered by an **active** exception.
- `admin-portal` - internal, high criticality, **no threat model**, pipeline **without SBOM**, exception for a SAST finding has **expired**.
- `marketing-site` - internet-facing, medium criticality, pipeline has **no code scanning**, SBOM present but shares the `lodash` vulnerable dependency with `payments-api`. Its VEX statement declares the jquery CVE-2020-11023 `not_affected` for this application only.
- `legacy-docs` - repository with **no owner** (demonstrates ownership gap).
- `internal-scripts` - repository points to an **owner id that does not exist** (demonstrates broken reference).
