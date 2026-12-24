# Security policy

## Report a vulnerability

Use [GitHub private reporting](https://github.com/gitAkaal/obsidray/security/advisories/new),
or open the **Security** tab of this repository and choose
**Report a vulnerability**. Please do not open a public issue for a security problem.

Include the version, the steps and a small made-up input file that shows the problem.
Never attach real scanner output: it can name accounts, resources and open weaknesses.

Only the latest release gets fixes.

## What matters most here

Obsidray reads files that may be untrusted and writes an HTML report. These are treated as
vulnerabilities:

- script or markup from an input file running in `report.html`
- a formula from an input file running when `actions.csv` is opened in a spreadsheet
- a secret value from a scanner file showing up in any output
- any network request made by the tool or by the report

## Handling your own data

Reports, exports and answers files describe your weak points. Store and share them as
confidential, and keep them out of git.
