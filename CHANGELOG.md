# Changelog

## 0.1.0 (not released yet)

First version.

- Reads Prowler, Trivy, Maester, ScubaGear, ScubaGoggles, ScoutSuite, Checkov, AWS Security Hub,
  Microsoft Defender for Cloud, Kubescape and kube-bench output, and a generic JSON or CSV format.
- Scores maturity in nine areas, for each platform and overall.
- Ranks actions by severity, exposure, environment, compliance links, area gap, number of
  affected resources and effort.
- Shows readiness for ISO 27001, SOC 2, PCI DSS, and rules from India (CERT-In, DPDP,
  RBI, SEBI CSCRF), the EU (NIS2, DORA), the US (HIPAA, NYDFS), the UK, Australia and Singapore.
- Writes an offline HTML report, JSON and CSV.
- Skips records it cannot read and lists them in the report, instead of stopping.
- `--fail-below` stops a pipeline when the maturity is too low or a report file cannot be read.
- Handles untrusted scanner files: input is escaped, the report allows only its own script,
  spreadsheet formulas are neutralised, and common key and password formats are removed.
- Totals checked against public sample files of Prowler, Trivy, ScoutSuite, Maester, ScubaGear,
  ScubaGoggles, Checkov and AWS Security Hub. The Defender for Cloud, Kubescape and kube-bench
  readers are not yet checked on real output.
