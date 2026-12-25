# How Obsidray works

This page is for anyone who wants to understand Obsidray or change it. You do not need to know
the code first. Words in *italics* are explained in the [glossary](#glossary).

## What it does in one minute

Security scanners produce long lists: thousands of lines saying "this passed" or "this failed".
Obsidray reads those lists, plus your answers to a short questionnaire, and produces one report
that says:

1. **How mature are we?** A score from 0 to 5, overall and for each of nine areas.
2. **What should we fix first?** One ranked list, with the biggest gain for the least work on top.
3. **How ready are we for a framework or law?** A readiness figure for each *pack*.

It is a command-line program. It runs, writes three files and stops. It has no server, database or
account, and it makes no network calls. It does not scan your cloud; it only reads files that
scanners have already written.

## One finding, from input to report

This example comes from the made-up data that `obsidray demo` writes, so you can repeat it.

A Prowler file, `inputs/prowler-aws.json`, says that the S3 bucket `s3-fail-001` in the account
`demo-production` is open to the public.

| Step | What happens | Result |
|---|---|---|
| 1. Read | `pipeline.py` opens the file. `ProwlerAdapter` recognises the format. | One raw record |
| 2. Translate | The adapter and `Classifier` turn the record into a `Finding`. | Status fail, severity critical, exposure internet, environment prod, area data, effort 3 hours |
| 3. Group | All results for the same check go together. | `s3_bucket_public_access`: 87 passed, 3 failed |
| 4. Score | The check's pass share counts towards the data area. | Data area: 4.3 out of 5, "Managed" |
| 5. Link to controls | Packs list the controls this check gives evidence for. | 8 controls |
| 6. Prioritise | The three failures become one roadmap item. | Priority 28.65 |
| 7. Report | Items are sorted, highest priority first. | **Rank 2 of 68** in `report.html` |

Where the values in step 2 come from:

- **Severity** is what Prowler said.
- **Exposure** is internet because Prowler put the check in its `internet-exposed` category.
- **Environment** is prod because the account name contains "production".
- **Area** is data because `check_mapping.yaml` lists the service `s3` under data.
- **Effort** is 3 hours because the same file gives 3 hours to checks with the word "public".

The priority of 28.65 is worked out in [section 6](#6-how-the-score-and-the-priority-are-worked-out).

## 1. The big picture

```mermaid
flowchart LR
    scanners["Security scanners<br/>Prowler, Trivy, Maester,<br/>ScoutSuite, Checkov, Security Hub,<br/>Defender for Cloud, Kubescape,<br/>kube-bench, or a CSV/JSON file"]
    user["You"]

    subgraph computer["Your computer, no network calls"]
        obsidray(["Obsidray"])
    end

    readers["People who read<br/>the report"]

    scanners -- "result files (untrusted)" --> obsidray
    user -- "questionnaire answers,<br/>options" --> obsidray
    obsidray -- "report.html<br/>roadmap.json<br/>actions.csv" --> readers

    classDef outside fill:#fde8e8,stroke:#b42318,color:#111
    classDef inside fill:#e6f4ea,stroke:#1e7b34,color:#111
    class scanners outside
    class obsidray inside
```

Files go in and files come out. The scanners run separately, before Obsidray. Their files are
treated as *untrusted*, because anyone who can name a cloud resource can put text into them. Nothing
leaves your computer unless you share the report yourself.

## 2. How data flows inside

```mermaid
flowchart TB
    files[/"Scanner files"/]
    answersFile[/"Answers file"/]

    subgraph boundary["Trust boundary: everything below is checked and runs offline"]
        read(["1. Read and check files<br/>pipeline.py"])
        translate(["2. Translate to findings<br/>adapters, classify.py"])
        group(["3. Group by check<br/>engine/groups.py"])
        load(["Read answers<br/>answers.py"])
        score(["4. Score areas<br/>engine/scoring.py"])
        comply(["5. Check controls<br/>engine/compliance.py"])
        rank(["6. Rank the work<br/>engine/prioritizer.py"])
        write(["7. Write the files<br/>report/"])

        rules[("data/<br/>check_mapping.yaml")]
        weights[("data/<br/>scoring_weights.yaml")]
        packs[("packs/<br/>*.yaml")]
    end

    out[/"report.html, roadmap.json, actions.csv"/]

    files -- "untrusted" --> read
    read -- "raw data" --> translate
    translate -- "Finding" --> group
    group -- "CheckGroup" --> score
    group -- "CheckGroup" --> comply
    group -- "failed checks" --> rank
    answersFile -- "untrusted" --> load
    load -- "answers" --> score
    load -- "answers" --> comply
    load -- "no / partial" --> rank
    score -- "area gaps" --> rank
    comply -- "controls per item" --> rank
    score -- "scores" --> write
    comply -- "readiness" --> write
    rank -- "roadmap" --> write
    write --> out

    rules -.-> translate
    weights -.-> score
    weights -.-> rank
    packs -.-> comply

    classDef outside fill:#fde8e8,stroke:#b42318,color:#111
    classDef step fill:#e6f4ea,stroke:#1e7b34,color:#111
    classDef store fill:#e8f0fe,stroke:#1a56b0,color:#111
    class files,answersFile outside
    class read,translate,group,load,score,comply,rank,write step
    class rules,weights,packs store
```

Green shapes are steps, blue shapes are rule files that ship with Obsidray, and red shapes are
input from outside. Solid arrows carry your data; dotted arrows carry rules. Nothing is stored
between runs.

What protects the trust boundary:

- Files over 300 MB are refused, and broken files give an error that names the file but does not
  print its contents.
- ScoutSuite writes JavaScript files. Obsidray removes the first assignment and reads the rest as
  data; it never runs the script.
- With `--checksums`, a scanner file that is not in the user's list stops the report before it is
  parsed.
- Every value must fit the models in `models.py`.
- The HTML report escapes all text and blocks outside content. The CSV file disarms text that a
  spreadsheet would run as a formula.

## 3. Which file does what

```mermaid
flowchart TB
    cli["cli.py<br/>commands you type"]
    banner["banner.py<br/>logo in the terminal"]
    demo["demo.py<br/>made-up data"]
    pipeline["pipeline.py<br/>runs the steps in order"]
    report["report/<br/>exports.py, html.py"]

    adapters["adapters/<br/>one file per scanner"]
    classify["classify.py<br/>fills in missing details"]
    answers["answers.py<br/>questionnaire"]
    engine["engine/<br/>groups, scoring, compliance,<br/>prioritizer, retention"]

    resources["resources.py<br/>loads the YAML rules"]
    models["models.py<br/>the shape of all data"]
    yaml[("data/ and packs/<br/>YAML files")]

    cli --> banner
    cli --> demo
    cli --> pipeline
    cli --> report
    demo --> pipeline
    pipeline --> adapters
    pipeline --> answers
    pipeline --> engine
    adapters --> classify
    classify --> resources
    answers --> resources
    engine --> resources
    resources --> models
    resources --> yaml

    classDef code fill:#e6f4ea,stroke:#1e7b34,color:#111
    classDef store fill:#e8f0fe,stroke:#1a56b0,color:#111
    class cli,banner,demo,pipeline,report,adapters,classify,answers,engine,resources,models code
    class yaml store
```

An arrow means "uses". `cli.py` handles the commands, and `pipeline.py` decides the order of the
steps. The rules are kept in YAML files, so many changes need no Python. To keep the picture
readable, some arrows are left out: almost every file also uses `models.py`.

## 4. What happens when you run `obsidray build`

```mermaid
sequenceDiagram
    actor You
    participant CLI as cli.py
    participant Pipe as pipeline.py
    participant Adapter as adapters
    participant Engine as engine
    participant Report as report

    You->>CLI: obsidray build
    CLI->>Pipe: build_report(options)
    Pipe->>Pipe: load rules, packs and answers
    loop each input file
        Pipe->>Adapter: detect_adapter(data)
        Adapter-->>Pipe: the matching adapter
        Pipe->>Adapter: parse(data, intake)
        Adapter-->>Pipe: findings
    end
    Pipe->>Pipe: remove duplicate findings
    Pipe->>Engine: group_findings, score_areas
    Pipe->>Engine: collect_evidence, build_roadmap
    Engine-->>Pipe: scores, controls, roadmap
    Pipe-->>CLI: Report
    CLI->>Report: write_exports, write_html
    Report-->>CLI: three files saved
    CLI-->>You: short summary
```

All the thinking happens before anything is written: `build_report` returns one complete `Report`,
and the writers only turn it into files. If two copies of a finding disagree, the failure is kept.
`obsidray demo` follows the same path; it just writes made-up inputs first.

## 5. The main data shapes

```mermaid
classDiagram
    direction LR
    class Finding {
        platform
        check_id
        resource_id
        area
        severity
        status
        exposure
        environment
        effort_hours
    }
    class CheckGroup {
        key
        passed
        failed
        pass_share
    }
    class AnsweredQuestion {
        a question and its answer
    }
    class RoadmapItem {
        rank
        kind
        priority_score
        affected_count
        controls
        breakdown
    }
    class AreaScore {
        area
        score
        level
        confidence
    }
    class PackResult {
        readiness per control
    }
    class Report {
        overall
        areas
        platforms
        roadmap
        compliance
        regions
    }
    Finding --> CheckGroup : grouped
    CheckGroup --> AreaScore
    CheckGroup --> RoadmapItem
    CheckGroup --> PackResult
    AnsweredQuestion --> AreaScore
    AnsweredQuestion --> RoadmapItem
    AnsweredQuestion --> PackResult
    AreaScore --> Report
    RoadmapItem --> Report
    PackResult --> Report
```

Read it from left to right: many `Finding`s become fewer `CheckGroup`s, and those become the parts
of one `Report`. Checks and answers count towards an `AreaScore`, and are evidence in a `PackResult`
if a pack uses them. Only failed checks and "no" or "partial" answers become a `RoadmapItem`.

Only the most useful fields are shown. `CheckGroup` is in `engine/groups.py`; the others are in
`models.py`. `roadmap.json` is the whole `Report` saved as JSON, not only the roadmap.

## 6. How the score and the priority are worked out

```mermaid
flowchart TB
    subgraph maturity["Score: how good is it now?"]
        checks["Scanner checks<br/>pass share, weighted by severity"]
        quiz["Questionnaire<br/>yes 1, partial 0.5, no 0"]
        area["Area score, 0 to 5"]
        overall["Overall score, 0 to 5<br/>weighted average of areas"]
        checks -- "60%" --> area
        quiz -- "40%" --> area
        area --> overall
    end

    subgraph priority["Priority: what to fix first?"]
        raise["Multiply<br/>severity × exposure × environment<br/>× controls × area gap<br/>× affected resources"]
        effort["Divide by the square root<br/>of the hours of effort"]
        result["Priority score<br/>highest is rank 1"]
        raise --> effort --> result
    end

    area -- "a low score<br/>gives a bigger gap" --> raise

    classDef step fill:#e6f4ea,stroke:#1e7b34,color:#111
    classDef result fill:#e8f0fe,stroke:#1a56b0,color:#111
    class checks,quiz,raise,effort step
    class area,overall,result result
```

The score describes today; the priority puts the work in order. If an area has only scanner results
or only answers, that one source counts in full. Each check counts once, so a check that covers
1,000 resources does not drown out the rest. Unanswered and "not applicable" questions are ignored.

The public bucket from the example:

| Factor | Why | Value |
|---|---|---|
| Severity | critical | 10 |
| Exposure | reachable from the internet | × 1.5 |
| Environment | production | × 1.3 |
| Controls | 1 + 0.1 for each of 8 controls (never more than 2) | × 1.8 |
| Area gap | 1 + 0.2 × (5 − 4.3) | × 1.14 |
| Affected resources | 1 + 0.15 for each doubling; 3 buckets (never more than 2) | × 1.24 |
| Effort | square root of 3 hours (never less than 0.5 hours) | ÷ 1.73 |
| **Priority** | | **28.65** |

Rank 1 in the demo is `iam_root_mfa_enabled`, with 28.68. It affects one account and is not marked
as reachable from the internet, but it counts for more controls (15), its area scores lower (2.2) and
it takes less time (2 hours), which is why it comes out just above. Effort is an estimate, so its
square root is used: a quick fix moves up, but does not pass a serious problem only because it is
quick. All these numbers are in `scoring_weights.yaml`, except the effort hours, which come from the
scanner file or `check_mapping.yaml`.

## Where to change what

Paths are inside `src/obsidray/`.

| I want to | Change | Good to know |
|---|---|---|
| Read a new scanner | Add `adapters/<name>.py`, then list it in `adapters/__init__.py` | Keep `GenericAdapter` last: the first match wins. Add a sample to `tests/test_adapters.py`. |
| Add a framework or law | Add one YAML file in `packs/` | No Python needed. Check it with `obsidray list-packs`. Use your own wording, not text from the standard. |
| Change weights or levels | `data/scoring_weights.yaml` | For one run only, use `--weights` with your own file. |
| Change a check's area or effort | `data/check_mapping.yaml` | For your own checks only, use `--config` with your own file. |
| Change the questions | `data/questionnaire.yaml` | Packs refer to questions, so check them too. |
| Change how the report looks | `templates/report.html.j2`, `charts.html.j2`, `report.css`, `report.js` | The report must stay one file with nothing loaded from the internet. |
| Change what the report contains | `models.py`, then `pipeline.py`, then the template | `roadmap.json` changes too, so other tools may notice. |

[CONTRIBUTING.md](../CONTRIBUTING.md) has the setup and test steps.

## Glossary

| Word | Meaning |
|---|---|
| Adapter | Code that understands one scanner's file format |
| Area | One of nine topics that get a score, such as identity, data or logging |
| Check | One rule a scanner tests, such as "buckets are not public" |
| Confidence | How much evidence is behind a score: more checks and answers give more confidence |
| Control | One requirement in a framework or law |
| Exposure | Whether the resource can be reached from the internet |
| Finding | The result of one check on one resource |
| Pack | A YAML file with the controls of one framework or law |
| Readiness | Share of assessed controls that are ready; a partly ready control counts as half. It is guidance, not an audit result. |
| Roadmap | The ranked list of things to fix |
| Untrusted | Input that could contain mistakes or hostile text, so it is checked before use |
