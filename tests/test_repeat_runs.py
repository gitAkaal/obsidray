"""Daily runs after patching, and the command line as a step in a CI/CD pipeline."""

import csv
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).parents[1] / "src"
READ_SCORE = "import json, sys; print(json.load(open(sys.argv[1]))['overall']['score'])"


@pytest.fixture(autouse=True)
def in_tmp_path(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PYTHONPATH", str(SRC))


def python(code, *args):
    """Run Python the way a pipeline step does: a new process with no terminal."""
    return subprocess.run(  # noqa: S603 - the tests' own code, run by this interpreter
        [sys.executable, "-c", code, *args],
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        encoding="utf-8",
        check=False,
    )


def build(*args):
    return python("from obsidray.cli import app; app()", "build", *args)


def write(name, content):
    path = Path(name)
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(content), encoding="utf-8")
    return name


def prowler(*results):
    return [
        {
            "Provider": "aws",
            "CheckID": check,
            "CheckTitle": check,
            "Status": status,
            "StatusExtended": f"{resource} is {status}",
            "Severity": "high",
            "AccountId": "111122223333",
            "Region": "ap-south-1",
            "ResourceArn": resource,
            "ServiceName": check.split("_")[0],
        }
        for check, resource, status in results
    ]


def trivy(*packages):
    found = [{"PkgName": p, "VulnerabilityID": f"CVE-{p}", "Severity": "HIGH"} for p in packages]
    result = {"Target": "debian", "Class": "os-pkgs", "Vulnerabilities": found}
    return {
        "SchemaVersion": 2,
        "ArtifactName": "shop",
        "ArtifactType": "container_image",
        "Results": [result],
    }


def report(out="obsidray-out"):
    return json.loads(Path(out, "roadmap.json").read_text(encoding="utf-8"))


def to_fix(data):
    return {item["check_id"]: item["affected_count"] for item in data["roadmap"]}


def days(*contents):
    """Build one report a day into the same output folder, and return each day's result."""
    results = []
    for number, content in enumerate(contents, 1):
        result = build(write(f"scans/day{number}.json", content))
        assert result.returncode == 0, result.stderr
        results.append(report())
    return results


BEFORE = prowler(
    ("iam_mfa", "ana", "FAIL"),
    ("iam_mfa", "ben", "FAIL"),
    ("s3_public", "logs", "FAIL"),
    ("s3_encrypted", "logs", "PASS"),
)
PARTLY = prowler(
    ("iam_mfa", "ana", "PASS"),
    ("iam_mfa", "ben", "FAIL"),
    ("s3_public", "logs", "FAIL"),
    ("s3_encrypted", "logs", "PASS"),
)
PATCHED = prowler(
    ("iam_mfa", "ana", "PASS"),
    ("iam_mfa", "ben", "PASS"),
    ("s3_public", "logs", "PASS"),
    ("s3_encrypted", "logs", "PASS"),
)
NEW_FAILURE = [*PATCHED, *prowler(("s3_public", "new-bucket", "FAIL"))]


def test_daily_patching_raises_the_score_and_empties_the_roadmap():
    results = days(BEFORE, PARTLY, PATCHED, NEW_FAILURE)
    assert [to_fix(day) for day in results] == [
        {"iam_mfa": 2, "s3_public": 1},
        {"iam_mfa": 1, "s3_public": 1},
        {},
        {"s3_public": 1},
    ]
    first, second, patched, regressed = (day["overall"]["score"] for day in results)
    assert first < second < patched
    assert regressed < patched


def test_a_scanner_that_drops_patched_findings_scores_zero_until_clean():
    results = days(trivy("openssl", "zlib"), trivy("zlib"), trivy(), trivy("curl"))
    assert [to_fix(day) for day in results] == [
        {"trivy-vuln-openssl": 1, "trivy-vuln-zlib": 1},
        {"trivy-vuln-zlib": 1},
        {},
        {"trivy-vuln-curl": 1},
    ]
    assert [day["overall"]["score"] for day in results] == [0.0, 0.0, 5.0, 0.0]


def test_a_rerun_leaves_nothing_of_the_day_before_in_any_file():
    days(BEFORE, NEW_FAILURE)
    out = Path("obsidray-out")
    assert {path.name for path in out.iterdir()} == {"actions.csv", "report.html", "roadmap.json"}
    with (out / "actions.csv").open(encoding="utf-8-sig", newline="") as file:
        assert [row["Key"].split(":")[1] for row in csv.DictReader(file)] == ["s3_public"]
    page = (out / "report.html").read_text(encoding="utf-8")
    assert "new-bucket" in page
    assert "ben is FAIL" not in page


def test_the_same_report_twice_differs_only_in_the_time():
    scan = write("scan.json", BEFORE)
    results = []
    for out in ("first", "second"):
        assert build(scan, "--out", out).returncode == 0
        results.append(report(out) | {"generated_at": None})
    assert results[0] == results[1]


@pytest.mark.parametrize(
    ("old", "new"), [(BEFORE, PATCHED), (trivy("openssl"), trivy())], ids=["passes", "drops"]
)
def test_old_and_new_reports_in_one_folder_keep_the_patched_failures(old, new):
    """Documented in docs/daily-and-ci.md: a failure in any file counts, so give only the newest."""
    write("scans/day1.json", old)
    write("scans/day2.json", new)
    assert build("scans", "--out", "both").returncode == 0
    assert build("scans/day1.json", "--out", "old").returncode == 0
    assert to_fix(report("both")) == to_fix(report("old")) != {}


@pytest.mark.parametrize(("content", "code"), [(PATCHED, 0), (BEFORE, 3)], ids=["pass", "below"])
def test_the_gate_keeps_the_report_for_the_next_step(content, code):
    result = build(write("scan.json", content), "--fail-below", "3")
    assert result.returncode == code
    assert ("below the --fail-below limit" in result.stderr) == (code == 3)
    assert Path("obsidray-out/report.html").stat().st_size > 0
    next_step = python(READ_SCORE, "obsidray-out/roadmap.json")
    assert next_step.stdout.strip() == str(report()["overall"]["score"])


@pytest.mark.parametrize("content", [None, "", '[{"Provider": "aws"', "[]"])
def test_missing_or_unusable_input_fails_the_step_without_a_report(content):
    if content is not None:
        Path("scan.json").write_text(content, encoding="utf-8")
    result = build("scan.json", "--fail-below", "3")
    assert result.returncode == 1
    assert "scan.json" in result.stderr
    assert "Traceback" not in result.stderr
    assert not Path("obsidray-out").exists()


def test_a_clean_scan_that_lists_no_checks_has_no_score_and_fails_the_gate():
    """Documented in docs/daily-and-ci.md: no evidence is not the same as a pass."""
    empty = {"SchemaVersion": 2, "ArtifactName": "shop", "ArtifactType": "filesystem"}
    assert build(write("scan.json", empty), "--fail-below", "3").returncode == 3
    assert report()["overall"]["score"] is None


@pytest.mark.parametrize("content", ["[{", "{}"], ids=["cut", "unknown"])
def test_an_unusable_file_in_a_folder_fails_the_gate_and_is_a_warning_without_it(content):
    write("scans/good.json", PATCHED)
    Path("scans/bad.json").write_text(content, encoding="utf-8")
    gate = build("scans", "--fail-below", "3")
    assert gate.returncode == 1
    assert "bad.json" in gate.stderr
    assert not Path("obsidray-out").exists()
    assert build("scans").returncode == 0
    assert any("bad.json" in warning for warning in report()["warnings"])
