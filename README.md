<p align="center"><img src="src/obsidray/templates/logo.webp" alt="Obsidray logo" width="120"></p>

<h1 align="center">Obsidray</h1>

<p align="center"><strong>Know what to fix first in your cloud.</strong><br>
Turn the scanner reports you already have into a maturity score, a ranked list of fixes
and compliance readiness views. Fully offline.</p>

<p align="center">
<a href="https://github.com/gitAkaal/obsidray/actions/workflows/ci.yml"><img src="https://github.com/gitAkaal/obsidray/actions/workflows/ci.yml/badge.svg?branch=main" alt="Test status"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/licence-Apache--2.0-1d4f91" alt="Licence: Apache 2.0"></a>
<img src="https://img.shields.io/badge/python-3.11%2B-1d4f91" alt="Python 3.11 or later">
</p>

<p align="center">
<a href="https://gitakaal.github.io/obsidray/sample/report.html">Open a sample report</a> ·
<a href="https://gitakaal.github.io/obsidray/">Website</a> ·
<a href="#quick-start">Quick start</a> ·
<a href="SECURITY.md">Security</a>
</p>

Scanners give you thousands of findings. Obsidray reads their output and answers three
questions: how mature are we, what do we fix first, and how ready are we for the rules that
apply to us?

- **One view of everything**: AWS, Azure, Google Cloud, Oracle Cloud, Alibaba Cloud,
  Kubernetes, Microsoft 365, Google Workspace, infrastructure as code and AI workloads.
- **Explained scores**: every roadmap item shows how its priority was worked out.
- **Global first**: ISO 27001, SOC 2 and PCI DSS reference packs, plus packs for India
  (CERT-In, DPDP, RBI, SEBI), the EU (NIS2, DORA), the US (HIPAA, NYDFS), the UK, Australia and
  Singapore. A new region is one YAML file.
- **Private**: no network calls, no account, no telemetry. The report is one HTML file that
  opens without internet.

> Technical readiness guidance only — not legal advice, audit certification, or a substitute
> for a qualified assessor.

![An Obsidray report on made-up data: overall maturity 2.8 of 5, with a score for each area](docs/report.png)

**Who it is for:** the person who runs the scanners in a small or mid-size team and has to
decide what gets fixed next, or explain progress to a manager or auditor.

**Early version:** compare the totals in your first report with your scanner's own.
[Scanner support](#scanner-support) says how each reader was checked.

## Built to handle untrusted files

A list of your weak points deserves care, and so do the files it comes from.

| Risk | What Obsidray does |
|---|---|
| Findings leaving your computer | Makes no network calls, and the report loads nothing from the internet |
| Script hidden in a scanner file | Escapes input, and the report's content security policy allows only its own script |
| Formulas hidden in a finding | Neutralises them in `actions.csv` before a spreadsheet opens it |
| Keys, tokens and passwords in finding text | Replaces the common formats it knows before writing any output |
| Scanner files changed after the scan | Stops when a file does not match your `--checksums` list, and shows each file's SHA-256 in the report |
| Tampered dependencies | Pins the packages its own tests and builds use by hash |

This lowers the risk but does not remove it. [SECURITY.md](SECURITY.md) lists the limits.

## Quick start

![The steps below in a terminal: install, run the demo, open the report, then build one from scanner files](docs/demo.gif)

You need Python 3.11 or later. The commands are tested on Linux; on Windows, use WSL.
Obsidray is not on PyPI yet, so install it from a copy of this repository. Run this in its
folder:

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install .
obsidray demo
```

Open `demo-out/report.html` in a browser. The demo uses made-up data, and its scanner files are
in `demo-out/inputs` if you want to see what goes in.

## Use your own reports

1. Run your scanners as usual and put the JSON, JS or CSV files in one folder.
2. Answer the questionnaire for what scanners cannot see, such as incident drills and restore
   tests. Use `obsidray quiz` to answer in the terminal, or fill in a file:

   ```bash
   obsidray init-answers
   ```

3. Build the report. This example uses the demo files as the reports folder:

   ```bash
   obsidray build demo-out/inputs --answers answers.yaml --org "Example Ltd" --out out
   ```

Reports and answers describe your weak points. Keep them out of git and share them as
confidential.

## What you get

| File | Use |
|---|---|
| `report.html` | The full report, for people |
| `roadmap.json` | The ranked roadmap, for other tools |
| `actions.csv` | One row per action, to import into an issue tracker |

`report.html` has these sections:

| Section | Shows |
|---|---|
| Global maturity | Overall score from 0 to 5 |
| Maturity by area | Identity, data, network, logging, incident response, DevSecOps, containers, AI, cost |
| Maturity by platform and area | Where each platform is weak |
| Roadmap | Actions in order, with severity, effort and the reason for the rank |
| Compliance readiness | Each pack's controls and the evidence behind them |
| Log retention and reporting clocks | The longest log retention needed and the incident deadlines, by region |
| Questionnaire answers | What was answered |
| Data quality | What was guessed, and how many records could not be read |

## Scanner support

Totals were checked against public sample files of the scanners listed here, except
Microsoft Defender for Cloud, Kubescape and kube-bench. Those three readers follow the documented
formats and were tested only on small made-up files, not on real output.
The Prowler, Checkov and Security Hub samples are small, and the Prowler ones carry no ISO 27001 or
SOC 2 tags.
Compare the totals in your first report with your scanner's own, and report any difference as an
issue. Records that repeat the same check on the same resource count once.

Obsidray recognises the format by itself. Use `--format` with the name to force one.

| Name | Reads | Note |
|---|---|---|
| `prowler` | Prowler OCSF JSON, and the older native JSON | Prowler 3 or later. Prowler 2 files are refused |
| `trivy` | Trivy JSON: config, image, filesystem, repository, Kubernetes | Trivy 0.20 or later. Add `--include-non-failures` to your Trivy command. Without it Trivy leaves out passed checks and the score looks too low |
| `maester` | Maester, ScubaGear and ScubaGoggles JSON | Checks your licence does not cover are left out of the score |
| `scoutsuite` | ScoutSuite results, JS or JSON | |
| `checkov` | Checkov JSON | Run Checkov without `--quiet`, which leaves out passed checks and makes the score look too low. A check without a severity counts as medium |
| `securityhub` | AWS Security Hub findings, JSON (ASFF) | Archived findings are left out. Security Hub can repeat what Prowler found, and the same problem then counts twice |
| `defender` | Microsoft Defender for Cloud assessments, JSON: the REST list, `az security assessment list` or Azure Resource Graph | "Not applicable" results are listed but not scored. An assessment without a severity counts as medium |
| `kubescape` | Kubescape JSON, format version 2 | Accepted exceptions and checks that did not apply are left out of the score. Kubescape can repeat what Trivy found in a cluster, and the same problem then counts twice |
| `kube-bench` | kube-bench CIS checks, JSON | It gives no severity, so every check counts as medium |
| `generic` | CSV or JSON in the schema below | For any other tool or a manual review |

### Generic schema

Use a CSV file with a header row, or JSON like this:

```json
{
  "schema": "obsidray/v1",
  "findings": [
    {
      "platform": "aws",
      "check_id": "backup_vault_locked",
      "title": "Backup vault is locked",
      "status": "fail",
      "severity": "high",
      "area": "data"
    }
  ]
}
```

| Field | Values |
|---|---|
| `platform` (required) | `aws`, `azure`, `gcp`, `oci`, `alibaba`, `kubernetes`, `m365`, `google_workspace`, `iac`, `ai` |
| `check_id`, `title` (required) | Text. Rows with the same platform and check become one action |
| `status` (required) | `pass`, `fail`, `manual`, `not_applicable_license` |
| `severity` | `critical`, `high`, `medium` (default), `low`, `info` |
| `area` | `identity`, `data`, `network`, `logging`, `incident_response`, `devsecops_iac`, `containers`, `ai_workloads`, `cost_governance`. Guessed from the text when empty |
| `exposure` | `internet`, `internal`, `unknown` |
| `environment` | `prod`, `staging`, `dev`, `unknown` |
| `control_tags` | A list in JSON; separated by `;` in CSV |
| `effort_hours` | Number of hours to fix |
| `source`, `service`, `account`, `region`, `resource_id`, `description`, `remediation` | Text |

## Commands

| Command | Does |
|---|---|
| `obsidray demo` | Builds a report from made-up data. `--out` sets the folder (default `demo-out`) |
| `obsidray build` | Builds a report from your files. `obsidray scan` is the same command |
| `obsidray init-answers` | Writes a blank answers file. `--out` or `-o` sets the file (default `answers.yaml`), `--force` overwrites |
| `obsidray quiz` | Asks the questions in the terminal. Same options as `init-answers` |
| `obsidray list-packs` | Lists the compliance packs |
| `obsidray list-adapters` | Lists the scanner formats |

Options for `build`:

| Option | Meaning |
|---|---|
| `PATHS`, `--input`, `-i` | Scanner files or folders. `-i` can be repeated |
| `--answers` | Questionnaire answers file. Works without scanner files too |
| `--packs` | `all` (default), `none`, or ids such as `iso27001_ref,india_dpdp` |
| `--out` | Output folder (default `obsidray-out`). Replaces an earlier report there, but stops when `roadmap.json`, `actions.csv` or `report.html` is another file of yours |
| `--org` | Organisation name in the report |
| `--format` | Read every input with this adapter |
| `--config` | Overrides file, see below |
| `--weights` | Your own copy of `src/obsidray/data/scoring_weights.yaml` |
| `--checksums` | List of SHA-256 checksums from `sha256sum` or `Get-FileHash`. Stops when a scanner file is not in it, or one in it is missing |
| `--fail-below` | Exit with code 3 when the maturity is lower, for CI. Input errors exit with code 1, and so does a file in a folder that cannot be read |

To build a report every day or in a pipeline, see [Daily reports and CI/CD](docs/daily-and-ci.md).

### Wrong or old scans

Obsidray warns when a scan looks wrong: older than 90 days, half the size of the last report's, from
another account, or without an account. Read the warnings before you share a report, and use a
separate `--out` folder for each company or account. An answers file can start with
`org: "Company name"`; it is then refused unless `--org` has the same name.

Set your own effort or area for a check with an overrides file:

```yaml
effort_hours:
  iam_root_mfa_enabled: 1
areas:
  my_custom_check: network
```

## How scoring works

- **Area score**: scanner results count for 60% and the questionnaire for 40%.
- **Priority**: severity × exposure × environment × compliance reach × area gap × affected
  resources, divided by the square root of the effort hours. Serious, exposed and widespread
  problems come first, and quick fixes move up a little.

All the numbers are in `scoring_weights.yaml`.

## Large exports

A generated Prowler export of 50,000 findings (190 MB) takes about 5 seconds and 700 MB of memory
on a laptop. Time and memory grow with the size of the export.

## Compliance packs

| Id | Region | Covers |
|---|---|---|
| `iso27001_ref` | Global | ISO 27001 reference |
| `soc2_ref` | Global | SOC 2 reference |
| `pci_dss` | Global | PCI DSS reference, some requirements only |
| `australia_cyber` | Australia | Privacy Act, SOCI Act, ransomware payment reports and APRA CPS 234 |
| `eu_dora` | EU | DORA: ICT risk management and incident reporting |
| `eu_nis2` | EU | NIS2 Directive |
| `india_certin` | India | CERT-In directions |
| `india_dpdp` | India | Digital Personal Data Protection Act and Rules |
| `india_rbi` | India | RBI technical expectations |
| `india_sebi_cscrf` | India | SEBI cyber resilience framework (CSCRF) |
| `singapore_cyber` | Singapore | PDPA, code of practice for critical systems (CII) and MAS notice FSM-N05 |
| `uk_cyber` | UK | UK GDPR and NIS Regulations |
| `us_hipaa` | US | HIPAA Security Rule and breach reporting |
| `us_nydfs` | US | New York DFS cybersecurity rules (23 NYCRR 500) |

Readiness is the share of assessed controls that are ready; a partly ready control counts as half.
It is not a compliance result.
Please read these limits before you rely on a pack:

- **DPDP**: the main duties are expected to apply from mid-May 2027. The start date of the log
  rule, 8(3), is not confirmed.
- **RBI**: RBI sets no single number of days for keeping logs. The 365 days here is our
  assumption, and the report marks it as one.
- **NIS2**: the directive sets no period for keeping logs, so the pack gives none. National law
  may differ from the directive.
- **HIPAA**: the rule sets no period for logs. The six years here is our assumption, taken from
  the rule for keeping documents, and the report marks it as one.
- **SEBI**: which duties apply depends on your category in the framework. The report does not ask
  for it.
- **DORA**: it sets no period for keeping logs, so the pack gives none. The extra time for deadlines
  that fall on a weekend or holiday is not shown. DORA overlaps NIS2, so the report lists the
  clocks of both.
- **NYDFS**: exemptions under section 500.19 are not considered, and the yearly 15 April filing has
  no clock.
- **UK**: digital service providers and the e-privacy rules (PECR) are not covered. The pack gives
  no log period.
- **Australia**: each clock applies only to the kind of organisation it names. APRA CPS 230 is not
  covered. The pack gives no log period.
- **Singapore**: the MAS clocks are for banks only.
- **PCI DSS**: we did not read the standard's own PDF, and the pack covers only some requirements.
- **ISO 27001, SOC 2 and PCI DSS**: the packs use our own wording and hold no text from the
  standards. You need the originals for an audit.

## Roadmap

- Compare two reports to show progress
- Publish on PyPI

To see how Obsidray works inside, with diagrams, read [docs/architecture.md](docs/architecture.md).
To add a scanner or a pack, see [CONTRIBUTING.md](CONTRIBUTING.md) and the
[code of conduct](CODE_OF_CONDUCT.md). Changes are listed in [CHANGELOG.md](CHANGELOG.md). To report a security
problem, see [SECURITY.md](SECURITY.md).

## Licence

[Apache 2.0](LICENSE). See [NOTICE](NOTICE) for the public works the model refers to.
