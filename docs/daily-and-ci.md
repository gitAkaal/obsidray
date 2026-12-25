# Daily runs and CI/CD

Obsidray keeps no history. Every run reads the files you give it and writes `report.html`,
`roadmap.json` and `actions.csv` again, so each run shows only what those files say.

## Every day, after patching

Scan again, then build from the **newest** file of each scanner:

```bash
obsidray build scans/2026-05-02/ --out reports/2026-05-02
```

Patched items leave the roadmap, new failures join it, and the same file gives the same result
apart from the `generated_at` time. You can also reuse one `--out` folder: its three files are
replaced each time.

| Situation | What happens | What to do |
|---|---|---|
| The scanner reports a pass after patching (Prowler, Checkov) | The score rises with every fix | Nothing |
| The scanner drops patched findings (Trivy image vulnerabilities) | The roadmap shrinks, but the score stays 0.0 until nothing is left | Follow the roadmap, not the score |
| Old and new reports in one folder | A failure in any file counts, so patched items **stay on the roadmap**. A warning names the file that repeats findings | Keep one folder per day |
| A run stops with exit code 1 | The previous report stays in `--out` | Use a new `--out` each day |

There is no compare command. To list what was fixed and what is new between two days, compare the
`key` values, which do not change from day to day:

```bash
python - reports/2026-05-01 reports/2026-05-02 <<'EOF'
import json, sys
old, new = ({i["key"] for i in json.load(open(f"{d}/roadmap.json"))["roadmap"]} for d in sys.argv[1:])
print("Fixed:", *sorted(old - new), sep="\n  ")
print("New:", *sorted(new - old), sep="\n  ")
EOF
```

An item is one check, so it counts as fixed only when no resource fails it any more.

## As a gate in a pipeline

`--fail-below 3` compares the global maturity (0 to 5, as shown in the report) with your limit.

| Exit code | Meaning | Report files |
|---|---|---|
| 0 | At or above the limit | Written |
| 1 | An input is missing, empty, not readable, or does not match `--checksums` | Not written |
| 2 | Wrong command-line option | Not written |
| 3 | Below the limit, or no score | Written |

Three cases to know before you block a release on it:

- **No evidence is not a pass.** A clean scan that lists no checks at all has no score, so the gate
  exits with 3. An empty list, such as a Security Hub export with no findings, exits with 1.
- **A file that cannot be read stops the gate**, also inside a folder: exit code 1 and no report.
  This includes any other JSON or CSV file, so keep only scanner reports in the folder. Without
  `--fail-below`, such a file is skipped with a warning. Single records that cannot be read are
  always only a warning.
- **Scanners that list only failures** score 0.0 until they are clean, so a limit above 0 allows no
  failure at all.

### Detect changed scanner files

A forged scanner file can raise the score. If scan files pass through a shared folder or another
job, make a list of checksums right after the scan:

```bash
sha256sum scans/*.json > SHA256SUMS
```

In PowerShell:

```powershell
Get-FileHash scans\*.json | Format-List > SHA256SUMS
```

Then build with `--checksums SHA256SUMS`. A changed, added or missing scanner file stops the build
with exit code 1. Keep the list where someone who can change the scans cannot change it, such as in
the output of the scan job. It does not prove that the scanner itself was honest.

### GitHub Actions example

It scans Terraform code with Checkov, and keeps the report when the gate fails. Save it as
`.github/workflows/maturity.yml` and replace `COMMIT` with the Obsidray commit you want to use.

```yaml
name: Cloud maturity
on:
  pull_request:
  schedule:
    - cron: "30 2 * * *"
permissions:
  contents: read
jobs:
  maturity:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.12"
      - name: Install
        run: |
          pip install checkov==3.4.17
          pip install "git+https://github.com/gitAkaal/obsidray@COMMIT"
      - name: Scan
        run: |
          mkdir -p scans
          checkov --directory . --output json --soft-fail > scans/checkov.json
      - name: Build the report and check the limit
        run: obsidray build scans/checkov.json --fail-below 3
      - name: Show the score
        if: always() && hashFiles('obsidray-out/roadmap.json') != ''
        run: |
          python -c "import json; print('Maturity:', json.load(open('obsidray-out/roadmap.json'))['overall']['score'])" >> "$GITHUB_STEP_SUMMARY"
      - name: Keep the report
        if: always()
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: obsidray-report
          path: obsidray-out/
```

`--soft-fail` stops Checkov from ending the job, so Obsidray decides. `always()` runs the last
two steps after a failed gate. The report names your resources and their weaknesses, and anyone who
can read the repository can download it, so do not use this as it is in a public repository.
