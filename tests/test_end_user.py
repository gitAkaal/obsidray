"""What an end user does at the command line: every kind of input, option and handled mistake.

Wrong reports, lost files and unclear errors are in `test_end_user_mistakes.py`.
"""

import csv
import json
import shutil
from importlib.resources import files

import pytest
from rich.text import Text
from test_cli import ROW, in_tmp_path, roadmap, run, write_rows  # noqa: F401 - a fixture
from test_defender import assessment
from test_kube_bench import REPORT as KUBE_BENCH
from test_kubescape import control
from test_kubescape import report as kubescape

from obsidray.adapters import ADAPTERS
from obsidray.answers import load_answers
from obsidray.resources import load_packs

pytestmark = pytest.mark.usefixtures("in_tmp_path")

PASSED = ROW | {"check_id": "encryption", "title": "Encryption", "status": "pass"}
OUTPUTS = {"actions.csv", "report.html", "roadmap.json"}
SCANS = {
    "checkov.json": "checkov",
    "defender.json": "defender",
    "generic-ai.csv": "generic",
    "generic-finops.csv": "generic",
    "kube-bench.json": "kube-bench",
    "kubescape.json": "kubescape",
    "maester.json": "maester",
    "prowler-alibabacloud.json": "prowler",
    "prowler-aws.json": "prowler",
    "prowler-azure.json": "prowler",
    "prowler-gcp.json": "prowler",
    "prowler-kubernetes.json": "prowler",
    "prowler-oraclecloud.json": "prowler",
    "scoutsuite.js": "scoutsuite",
    "scubagoggles.json": "maester",
    "securityhub.json": "securityhub",
    "trivy-iac.json": "trivy",
    "trivy-image.json": "trivy",
}


@pytest.fixture(scope="module")
def scans(tmp_path_factory):
    """A folder with at least one file from every scanner."""
    out = tmp_path_factory.mktemp("demo")
    assert run("demo", "--out", str(out)).exit_code == 0
    folder = out / "inputs"
    write_rows(folder / "defender.json", assessment(), assessment("Healthy"))
    cluster = kubescape(control(), control("C-0017", "passed"))
    (folder / "kubescape.json").write_text(json.dumps(cluster), encoding="utf-8")
    (folder / "kube-bench.json").write_text(json.dumps(KUBE_BENCH), encoding="utf-8")
    return folder


def built(out, *args):
    """Build into `out`, and return the machine-readable report."""
    result = run("build", *map(str, args), "--out", str(out))
    assert result.exit_code == 0, result.output
    return roadmap(out)


def snapshot(folder):
    return {path.name: path.read_bytes() for path in folder.iterdir()}


def write_answers(path, answer):
    lines = "".join(f"  {item.question.id}: {answer}\n" for item in load_answers())
    path.write_text(f"answers:\n{lines}", encoding="utf-8")
    return path.name


# Good input


def test_the_table_of_scans_covers_every_scanner_and_demo_file(scans):
    assert set(SCANS) == {path.name for path in scans.iterdir()}
    assert set(SCANS.values()) == set(ADAPTERS)


@pytest.mark.parametrize(("name", "scanner"), SCANS.items(), ids=SCANS)
def test_each_scanner_file_is_recognised_and_gives_the_same_report_when_named(
    scans, tmp_path, name, scanner
):
    report = built(tmp_path / "auto", scans / name)
    [used] = report["inputs"]
    assert (used["file"], used["adapter"]) == (name, scanner)
    assert used["findings"] > 0
    assert report["overall"]["score"] is not None
    assert built(tmp_path / "named", scans / name, "--format", scanner) == report


def test_all_scanner_files_in_one_folder(scans, tmp_path):
    report = built(tmp_path / "out", scans)
    assert {item["file"]: item["adapter"] for item in report["inputs"]} == SCANS


def test_the_three_files_agree(scans, tmp_path):
    out = tmp_path / "out"
    report = built(out, scans / "prowler-aws.json")
    assert set(snapshot(out)) == OUTPUTS
    with (out / "actions.csv").open(encoding="utf-8-sig", newline="") as file:
        keys = [row["Key"] for row in csv.DictReader(file)]
    assert keys == [item["key"] for item in report["roadmap"]]
    page = (out / "report.html").read_text(encoding="utf-8")
    assert page.rstrip().endswith("</html>")
    assert all(item["title"] in page for item in report["roadmap"][:1])


@pytest.mark.parametrize(
    "name",
    ["scan.json", "SCAN.JSON", "my scan (1).json", "मेरी रिपोर्ट.json"],
    ids=["plain", "uppercase", "spaces", "hindi"],
)
@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig"])
def test_file_names_and_byte_order_marks(tmp_path, name, encoding):
    (tmp_path / name).write_text(json.dumps([ROW, PASSED]), encoding=encoding)
    report = built(tmp_path / "out", name)
    assert (report["totals"]["passed"], report["totals"]["failed"]) == (1, 1)
    assert report["inputs"][0]["file"] == name


def test_csv_saved_from_a_spreadsheet(tmp_path):
    with (tmp_path / "scan.csv").open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, ROW)
        writer.writeheader()
        writer.writerows([ROW, PASSED])
    assert built(tmp_path / "out", "scan.csv")["totals"]["findings"] == 2


def test_files_can_be_mixed_with_folders_inside_folders(tmp_path):
    (tmp_path / "scans" / "aws").mkdir(parents=True)
    write_rows(tmp_path / "scans" / "aws" / "a.json", ROW)
    write_rows(tmp_path / "b.json", PASSED)
    report = built(tmp_path / "out", "scans", "--input", "b.json")
    assert {item["file"].rsplit("/")[-1] for item in report["inputs"]} == {"a.json", "b.json"}
    assert report["totals"]["findings"] == 2


def test_only_passed_checks_give_the_top_score_and_no_actions(tmp_path):
    write_rows(tmp_path / "scan.json", PASSED)
    report = built(tmp_path / "out", "scan.json")
    assert (report["overall"]["score"], report["roadmap"]) == (5, [])


@pytest.mark.parametrize(("answer", "score"), [("yes", 5), ("no", 0)])
def test_answers_without_a_scan(tmp_path, answer, score):
    report = built(tmp_path / "out", "--answers", write_answers(tmp_path / "a.yaml", answer))
    assert report["overall"]["score"] == score
    assert bool(report["roadmap"]) == (answer == "no")


def test_better_answers_raise_the_score_of_the_same_scan(tmp_path):
    write_rows(tmp_path / "scan.json", ROW, PASSED)
    low, high = (
        built(tmp_path / answer, "scan.json", "--answers", write_answers(tmp_path / "a", answer))
        for answer in ("no", "yes")
    )
    assert low["overall"]["score"] < high["overall"]["score"]


def test_every_pack_can_be_chosen_alone_together_or_not_at_all(tmp_path):
    write_rows(tmp_path / "scan.json", ROW)
    packs = list(load_packs())
    for choice, expected in [("none", []), ("all", packs), *((pack, [pack]) for pack in packs)]:
        report = built(tmp_path / choice, "scan.json", "--packs", choice)
        assert [pack["id"] for pack in report["compliance"]] == expected
    pair = built(tmp_path / "pair", "scan.json", "--packs", ",".join(packs[:2]))
    assert {pack["id"] for pack in pair["compliance"]} == set(packs[:2])


def test_all_options_together(tmp_path):
    write_rows(tmp_path / "scan.json", ROW, PASSED)
    write_answers(tmp_path / "answers.yaml", "partial")
    (tmp_path / "config.yaml").write_text("effort_hours: {root-mfa: 3}\n", encoding="utf-8")
    weights = (
        (files("obsidray") / "data" / "scoring_weights.yaml")
        .read_text("utf-8")
        .replace("[Absent,", "[Missing,")
    )
    (tmp_path / "weights.yaml").write_text(weights, encoding="utf-8")
    options = {
        "--answers": "answers.yaml",
        "--config": "config.yaml",
        "--weights": "weights.yaml",
        "--packs": "pci_dss",
        "--org": "आकाल लिमिटेड <A&B>",
        "--format": "generic",
        "--fail-below": "0",
    }
    out = tmp_path / "new" / "folder with spaces"
    report = built(out, "scan.json", *(part for pair in options.items() for part in pair))
    assert report["org"] == options["--org"]
    [action] = [item for item in report["roadmap"] if item["check_id"] == "root-mfa"]
    assert action["effort_hours"] == 3
    page = (out / "report.html").read_text(encoding="utf-8")
    assert "आकाल लिमिटेड" in page
    assert "<A&B>" not in page


def test_the_correct_report_after_a_wrong_one_leaves_nothing_wrong_behind(tmp_path):
    write_rows(tmp_path / "wrong.json", ROW | {"title": "Other company"})
    write_rows(tmp_path / "right.json", PASSED)
    out = tmp_path / "out"
    built(out, "wrong.json")
    built(out, "right.json")
    assert not any(b"Other company" in content for content in snapshot(out).values())


# Mistakes with a clear error


@pytest.fixture
def workspace(tmp_path):
    """A good scan with a finished report, next to the files that end users mix up."""
    write_rows(tmp_path / "scan.json", ROW, PASSED)
    built(tmp_path / "obsidray-out", "scan.json")
    (tmp_path / "empty").mkdir()
    mixed_up = {
        "blank.json": "",
        "cut.json": '[{"platform": "aws", "che',
        "package.json": '{"name": "shop", "version": "1.0.0"}',
        "sales.csv": "month,amount\nJan,10\n",
        "photo.json": "\x00\x01\x02",
        "noid.json": json.dumps([{"platform": "aws", "title": "x", "status": "fail"}]),
        "badstatus.json": json.dumps([ROW | {"status": "maybe"}]),
        "badcloud.json": json.dumps([ROW | {"platform": "my-cloud"}]),
        "broken.yaml": "answers: [",
        "question.yaml": "answers:\n  no_such_question: yes\n",
        "value.yaml": "answers:\n  ir_playbook: maybe\n",
        "area.yaml": "areas: {root-mfa: nowhere}\n",
        "short.yaml": "levels: [One, Two]\n",
    }
    for name, content in mixed_up.items():
        (tmp_path / name).write_text(content, encoding="utf-8")
    shutil.copy(tmp_path / "obsidray-out" / "roadmap.json", tmp_path / "old-roadmap.json")
    write_answers(tmp_path / "answers.yaml", "yes")
    return tmp_path


@pytest.mark.parametrize(
    ("args", "code", "message"),
    [
        (["missing.json"], 1, "missing.json"),
        (["blank.json"], 1, "blank.json"),
        (["cut.json"], 1, "cut.json: not valid JSON or CSV"),
        (["photo.json"], 1, "photo.json"),
        (["package.json"], 1, "not a scanner output that obsidray knows"),
        (["sales.csv"], 1, "not a scanner output that obsidray knows"),
        (["old-roadmap.json"], 1, "not a scanner output that obsidray knows"),
        (["noid.json"], 1, "noid.json"),
        (["badstatus.json"], 1, "badstatus.json"),
        (["badcloud.json"], 1, "badcloud.json"),
        (["answers.yaml"], 1, "answers.yaml"),
        (["scan.json", "cut.json"], 1, "cut.json"),
        (["empty"], 1, "No scanner output found"),
        ([], 1, "Give at least one scanner output or an answers file."),
        (["scan.json", "--format", "nessus"], 1, "Unknown format: nessus"),
        (["scan.json", "--packs", "pci"], 1, "Unknown pack: pci"),
        (["scan.json", "--answers", "missing.yaml"], 1, "missing.yaml"),
        (["scan.json", "--answers", "scan.json"], 1, "scan.json"),
        (["scan.json", "--answers", "broken.yaml"], 1, "broken.yaml"),
        (["scan.json", "--answers", "question.yaml"], 1, "no_such_question"),
        (["scan.json", "--answers", "value.yaml"], 1, "value.yaml"),
        (["scan.json", "--config", "missing.yaml"], 1, "missing.yaml"),
        (["scan.json", "--config", "area.yaml"], 1, "area.yaml"),
        (["scan.json", "--weights", "missing.yaml"], 1, "missing.yaml"),
        (["scan.json", "--weights", "short.yaml"], 1, "short.yaml"),
        (["scan.json", "--fail-below", "high"], 2, "--fail-below"),
        (["scan.json", "--colour", "red"], 2, "--colour"),
        (["scan.json", "--answers"], 2, "--answers"),
    ],
    ids=lambda value: "_".join(value) if isinstance(value, list) else "",
)
def test_mistake_is_explained_and_the_last_report_is_kept(workspace, args, code, message):
    before = snapshot(workspace / "obsidray-out")
    result = run("build", *args)
    assert result.exit_code == code, result.output
    assert message in Text.from_ansi(result.stderr).plain
    assert "Traceback" not in result.output
    assert isinstance(result.exception, SystemExit)
    assert snapshot(workspace / "obsidray-out") == before


@pytest.mark.parametrize("args", [["biuld", "scan.json"], ["demo", "scan.json"]])
def test_mistyped_command_is_a_usage_error(args):
    assert run(*args).exit_code == 2


def test_bad_files_in_a_folder_are_named_in_the_report(workspace):
    folder = workspace / "scans"
    folder.mkdir()
    for name in ("scan.json", "cut.json", "package.json", "sales.csv"):
        shutil.copy(workspace / name, folder)
    report = built(workspace / "out", "scans")
    assert report["totals"]["findings"] == 2
    for name in ("cut.json", "package.json", "sales.csv"):
        assert any(name in warning for warning in report["warnings"])


def test_bad_records_are_counted_in_the_report(tmp_path):
    write_rows(tmp_path / "scan.json", ROW, PASSED, {"platform": "aws"}, "text")
    report = built(tmp_path / "out", "scan.json")
    assert report["totals"]["findings"] == 2
    assert any("skipped 2 records" in warning for warning in report["warnings"])


def test_the_same_file_twice_does_not_change_the_score(tmp_path):
    write_rows(tmp_path / "scan.json", ROW, PASSED)
    shutil.copy(tmp_path / "scan.json", tmp_path / "scan (1).json")
    once = built(tmp_path / "once", "scan.json")
    twice = built(tmp_path / "twice", "scan.json", "scan (1).json")
    assert (twice["overall"], twice["totals"]) == (once["overall"], once["totals"])
    assert any("already in another file" in warning for warning in twice["warnings"])


def test_input_in_the_output_folder_is_safe_under_another_name(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    write_rows(out / "scan.json", ROW)
    before = (out / "scan.json").read_bytes()
    built(out, out / "scan.json")
    assert (out / "scan.json").read_bytes() == before
