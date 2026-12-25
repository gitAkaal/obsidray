"""End-user mistakes that obsidray does not handle well yet.

Each test states the wanted behaviour and is expected to fail. When a gap is closed its test
passes, `strict` turns that into a failure, and the case moves to `test_end_user.py`.

Not covered here: files locked by another program on Windows, and two runs at the same time.
"""

import gzip
import json

import pytest
from test_cli import ROW, in_tmp_path, run, write_rows  # noqa: F401 - a fixture
from test_end_user import PASSED, snapshot, write_answers
from test_repeat_runs import prowler

pytestmark = pytest.mark.usefixtures("in_tmp_path")

OURS = prowler(("iam_mfa", "ours", "PASS"), ("s3_public", "bucket", "FAIL"))
OTHER = [row | {"AccountId": "999988887777"} for row in prowler(("iam_mfa", "theirs", "FAIL"))]
MANUAL = prowler(("iam_mfa", "ours", "MANUAL"))
DATED = "AssessmentStartTime"


def gap(reason):
    return pytest.mark.xfail(strict=True, raises=AssertionError, reason=reason)


def noticed(result):
    """The user is told, by a warning or by an error."""
    return result.exit_code != 0 or "Warning:" in result.output


@pytest.fixture
def finished(tmp_path):
    """The folder of a good report that a later mistake must not damage."""
    write_rows(tmp_path / "scan.json", *OURS)
    assert run("build", "scan.json").exit_code == 0
    return tmp_path / "obsidray-out"


# The wrong report is read without a word


@gap("a scan of another account replaces the report silently")
def test_report_of_another_account(finished):
    write_rows(finished.parent / "other.json", *OTHER)
    assert noticed(run("build", "other.json"))


@pytest.mark.parametrize(
    "rows",
    [
        pytest.param([*OURS, *OTHER], marks=gap("two accounts are mixed silently")),
        pytest.param(
            [row | {DATED: "2019-01-01T00:00:00Z"} for row in OURS],
            marks=gap("an old scan is read silently"),
        ),
        pytest.param(
            [row | {DATED: "2099-01-01T00:00:00Z"} for row in OURS],
            marks=gap("a scan from the future is read silently"),
        ),
        pytest.param(
            [{key: value for key, value in row.items() if key != "AccountId"} for row in OURS],
            marks=gap("a missing account is not mentioned"),
        ),
        pytest.param(
            [ROW | {"severity": "terrible"}],
            marks=gap("an unknown severity becomes medium silently"),
        ),
        pytest.param(MANUAL, marks=gap("a scan with only manual checks gives no score silently")),
    ],
    ids=["two-accounts", "old", "future", "no-account", "unknown-severity", "only-manual"],
)
def test_suspicious_scan(tmp_path, rows):
    write_rows(tmp_path / "scan.json", *rows)
    assert noticed(run("build", "scan.json"))


@gap("a scan with fewer checks than last time raises the score silently")
def test_partial_scan_after_a_full_one(finished):
    write_rows(finished.parent / "partial.json", OURS[0])
    assert noticed(run("build", "partial.json"))


@pytest.mark.usefixtures("finished")
@gap("demo data is mixed with a real scan silently")
def test_demo_file_next_to_a_real_scan():
    run("demo")
    assert noticed(run("build", "scan.json", "demo-out/inputs/prowler-aws.json"))


@gap("an answers file cannot say which company it belongs to")
def test_answers_that_name_their_company(finished):
    answers = finished.parent / "answers.yaml"
    write_answers(answers, "yes")
    answers.write_text("org: Our Ltd\n" + answers.read_text("utf-8"), encoding="utf-8")
    result = run("build", "scan.json", "--org", "Our Ltd", "--answers", "answers.yaml")
    assert result.exit_code == 0


@pytest.mark.parametrize("name", ["scan.zip", "scan.txt", "scan.ndjson"])
@gap("a file with another ending in the folder is ignored silently")
def test_ignored_file_in_a_folder(tmp_path, name):
    folder = tmp_path / "scans"
    folder.mkdir()
    write_rows(folder / "good.json", ROW)
    write_rows(folder / name, PASSED)
    assert name in run("build", "scans").output


# The user's files or the last good report are lost


@gap("the wrong --format gives an empty report that replaces the good one")
def test_wrong_format_keeps_the_last_report(finished):
    before = snapshot(finished)
    run("build", "scan.json", "--format", "checkov")
    assert snapshot(finished) == before


@pytest.mark.parametrize(
    "is_input",
    [
        pytest.param(True, marks=gap("an input called actions.csv is overwritten")),
        pytest.param(False, marks=gap("somebody else's actions.csv is overwritten")),
    ],
    ids=["input", "unrelated"],
)
def test_own_file_in_the_output_folder_is_kept(tmp_path, is_input):
    write_rows(tmp_path / "scan.json", ROW)
    own = tmp_path / "actions.csv"
    own.write_text("platform,check_id,title,status\naws,a,A,fail\n", encoding="utf-8")
    before = own.read_bytes()
    run("build", "actions.csv" if is_input else "scan.json", "--out", ".")
    assert own.read_bytes() == before


@gap("demo overwrites a file of the user in the inputs folder")
def test_demo_keeps_the_users_own_inputs(tmp_path):
    own = tmp_path / "inputs" / "prowler-aws.json"
    own.parent.mkdir()
    write_rows(own, *OURS)
    before = own.read_bytes()
    run("demo", "--out", ".")
    assert own.read_bytes() == before


@pytest.mark.parametrize("problem", [OSError(28, "No space left on device"), KeyboardInterrupt()])
@gap("a save that stops half way leaves new and old files side by side")
def test_a_save_that_stops_half_way_keeps_the_last_report(finished, monkeypatch, problem):
    def stop(*_):
        raise problem

    before = snapshot(finished)
    write_rows(finished.parent / "new.json", ROW)
    monkeypatch.setattr("obsidray.cli.write_html", stop)
    assert run("build", "new.json").exit_code != 0
    assert snapshot(finished) == before


# The error does not say what to do


@pytest.mark.parametrize(
    ("name", "content", "hint"),
    [
        pytest.param(
            "scan.json",
            json.dumps(OURS).encode("utf-16"),
            "UTF-16",
            marks=gap("UTF-16 from PowerShell is not explained"),
        ),
        pytest.param(
            "scan.json",
            gzip.compress(json.dumps(OURS).encode()),
            "compressed",
            marks=gap("a compressed file is not explained"),
        ),
        pytest.param(
            "scan.json",
            b"<!DOCTYPE html><html><body>Report</body></html>",
            "HTML",
            marks=gap("an HTML report is not explained"),
        ),
        pytest.param(
            "scan.csv",
            b"PK\x03\x04\x14\x00\x06\x00[Content_Types].xml",
            "Excel",
            marks=gap("an Excel workbook is not explained"),
        ),
        pytest.param(
            "scan.csv",
            b"platform,check_id,title,status\n",
            "no findings",
            marks=gap("a table with only a header is not explained"),
        ),
    ],
    ids=["utf-16", "gzip", "html", "excel", "only-header"],
)
def test_unreadable_file_is_explained(tmp_path, name, content, hint):
    (tmp_path / name).write_bytes(content)
    result = run("build", name)
    assert result.exit_code == 1
    assert hint.lower() in result.stderr.lower()


@gap("--out on a file gives the system's error text")
def test_out_is_a_file(tmp_path):
    write_rows(tmp_path / "scan.json", ROW)
    result = run("build", "scan.json", "--out", "scan.json")
    assert result.exit_code == 1
    assert "Errno" not in result.stderr


@pytest.mark.parametrize("option", ["--answers", "--config", "--weights"])
def test_wrong_settings_file_is_explained(tmp_path, option):
    write_rows(tmp_path / "scan.json", ROW)
    text = "answers: private-note\nareas: private-note\nlevels: private-note\n"
    (tmp_path / "bad.yaml").write_text(text, encoding="utf-8")
    result = run("build", "scan.json", option, "bad.yaml")
    assert result.exit_code == 1
    assert "validation error" not in result.stderr
    assert "private-note" not in result.stderr


@pytest.mark.parametrize(
    "option",
    [("--fail-below", "nan"), ("--fail-below", "-1"), ("--fail-below", "99"), ("--org", "")],
    ids=" ".join,
)
@gap("a value that cannot be right is accepted")
def test_impossible_option_value(tmp_path, option):
    write_rows(tmp_path / "scan.json", ROW)
    assert run("build", "scan.json", *option).exit_code in {1, 2}
