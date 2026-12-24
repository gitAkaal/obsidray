# Contributing

## Set up

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
```

Before you open a pull request:

```bash
ruff check .
ruff format --check .
pytest -q
```

Every pull request also gets CodeQL, a dependency check and a [Stalecut](https://github.com/gitAkaal/stalecut)
report. Open the Stalecut job summary and remove any code your change left unused.

Ground rules:

- The tool stays offline: no network calls, telemetry, CDN links or API keys.
- New code replaces the code it makes unnecessary, in the same change.
- Dependencies need a permissive licence (no AGPL).
- Test data is made up. Never commit real scanner output.

## Add an adapter

1. Write `src/obsidray/adapters/<name>.py` with one class:

   | Member | Job |
   |---|---|
   | `name`, `label` | Short id for `--format`, and the text shown by `list-adapters` |
   | `detect(data)` | True only for this scanner's files. Look for keys no other scanner has |
   | `parse(data, intake)` | Yield one finding per check result. Loop with `intake.each(records, read)`, where `read` makes findings with `intake.build(fields, context=...)` |

2. Add the class to the list in `src/obsidray/adapters/__init__.py`. Files go to the first
   adapter that recognises them, so keep `GenericAdapter` last.
3. Add a small sample to `tests/test_adapters.py`, using its `parse(data)` helper.

Read passes as well as failures: the score needs both. `intake.each` skips and counts a record
that `read` cannot handle, so one bad record does not stop the report. Call `intake.warn(...)` for anything
skipped. If the scanner prints secrets it found, never copy that field (see how `trivy.py`
leaves out `Match`). `trivy.py` is a good adapter to start from.

## Add a compliance pack

A pack is one YAML file in `src/obsidray/packs/`. No code changes. For example, a starting
point for the EU NIS2 Directive, `src/obsidray/packs/eu_nis2.yaml`:

```yaml
id: eu_nis2
name: NIS2 readiness
region: EU
version: "Directive (EU) 2022/2555"
reviewed: "2026-12-24"
summary: Access control, incident handling and reporting deadlines for essential and important entities.
sources:
  - {title: "Directive (EU) 2022/2555", url: "https://eur-lex.europa.eu/eli/dir/2022/2555/oj"}
clocks:
  - name: Send the early warning
    hours: 24
    trigger: Becoming aware of a significant incident
    source_ref: Article 23(4)(a)
  - name: Send the incident notification
    hours: 72
    trigger: Becoming aware of a significant incident
    source_ref: Article 23(4)(b)
controls:
  - id: mfa
    title: Multi-factor sign-in
    summary: People sign in with more than a password.
    areas: [identity]
    keywords: [mfa, multi factor, 2sv]
    questions: [mfa_universal]
  - id: incident-handling
    title: Incident handling
    summary: The team has a written plan and notices incidents in time to report them.
    questions: [ir_playbook, alert_triage]
```

| Field | Meaning |
|---|---|
| `sources` | At least one official `https` link. Read it yourself before you set `reviewed` |
| `retention` | Optional log-keeping rules: `days`, `applies_to`, `basis`, `location`, `source_ref`. Use `basis: assumption` when the source gives no number |
| `clocks` | Optional reporting deadlines in `hours` |
| `controls` | Each needs `areas` with `keywords`, `tags` or `questions`, so evidence can reach it |
| `questions` | Ids from `src/obsidray/data/questionnaire.yaml` |

Write every title and summary in your own words. Never paste text from ISO, AICPA, CIS or
other copyrighted standards, and never call a result "compliant". The real pack should cover
more than this example. Check that yours loads with `obsidray list-packs`, then run the tests:
some of them state which regions the built-in packs cover, so update those too.
