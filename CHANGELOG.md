# Changelog

## 0.1.0 (not released yet)

First version.

- Reads Prowler, Trivy, Maester, ScubaGear, ScubaGoggles, ScoutSuite, Checkov and AWS Security Hub
  output, and a generic JSON or CSV format.
- Scores maturity in nine areas, for each platform and overall.
- Ranks actions by severity, exposure, environment, compliance links, area gap, number of
  affected resources and effort.
- Shows readiness for ISO 27001, SOC 2, PCI DSS, CERT-In, DPDP, RBI, EU NIS2 and US HIPAA.
- Writes an offline HTML report, JSON and CSV.
- Skips records it cannot read and lists them in the report, instead of stopping.
- `--fail-below` stops a pipeline when the maturity is too low or a report file cannot be read.
- Totals checked against public sample files of Prowler, Trivy, ScoutSuite, Maester, ScubaGear,
  ScubaGoggles, Checkov and AWS Security Hub.
