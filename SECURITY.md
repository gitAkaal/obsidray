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

## What the tool does, and its limits

- **Secrets:** common key, token and password formats are replaced before anything is written.
  Unusual formats can get through, and so can a password in a sentence, without quotes or an equals
  sign, that has no digit or is shorter than 6 characters. Check a report before you share it.
- **Trust in the input:** a forged scanner file can claim that checks passed and raise the score.
  Use only files from a source you trust. With `--checksums` the report stops when a scanner file
  was changed, added or removed after the list was made. That does not prove the scanner itself was
  honest, and it helps only when an attacker cannot change the list too. Answers are not covered.
- **Files:** links inside an input folder are followed, and a new run replaces the earlier report in
  the output folder. Use a separate output folder for each report you want to keep.
- **Size:** memory grows with the input: about 600 MB for 50,000 findings. For very large accounts,
  build one report for each account.
- **Report:** its content security policy allows only its own script and blocks network requests.

## Handling your own data

Reports, exports and answers files describe your weak points. Store and share them as
confidential, and keep them out of git.
