"""Input files to report: loading, folder rules, answers and the exported files."""

import csv
import json

import pytest

from obsidray.answers import load_answers, render_answers
from obsidray.models import Answer
from obsidray.pipeline import BuildOptions, build_report, load_data, read_file
from obsidray.report.exports import ACTION_COLUMNS, _safe_cell, write_exports
from obsidray.resources import InputError

ROW = {"platform": "aws", "check_id": "root-mfa", "title": "Root MFA", "status": "fail"}
IMAGE = {
    "SchemaVersion": 2,
    "ArtifactName": "shop",
    "ArtifactType": "container_image",
    "Results": [{"Target": "debian", "Class": "os-pkgs"}],
}


def write(path, content):
    text = content if isinstance(content, str) else json.dumps(content)
    path.write_text(text, encoding="utf-8")
    return path


def load(path):
    return load_data(path, read_file(path))


def build(*inputs, **options):
    return build_report(BuildOptions(inputs=inputs, **options))


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("a.json", '{"a": 1}'),
        ("bom.json", '\ufeff{"a": 1}'),
        ("scout.js", 'scoutsuite_results =\n{"a": 1}\n'),
        ("var.js", 'var results = {"a": 1};\n'),
    ],
)
def test_load_json_and_javascript(tmp_path, name, text):
    assert load(write(tmp_path / name, text)) == {"a": 1}


def test_load_csv_keeps_line_breaks_inside_a_cell(tmp_path):
    path = write(tmp_path / "a.csv", 'title,status\n"two\nlines\u2028here",fail\n')
    assert load(path) == [{"title": "two\nlines\u2028here", "status": "fail"}]


@pytest.mark.parametrize("text", ["", "not json", "[" * 200_000])
def test_load_rejects_broken_files(tmp_path, text):
    with pytest.raises(InputError, match=r"^bad\.json: not valid JSON or CSV"):
        load(write(tmp_path / "bad.json", text))


def test_load_suggests_a_new_scan_for_one_record_per_line(tmp_path):
    records = '{"Control": "1.1", "Status": "Pass"}\n{"Control": "1.2", "Status": "FAIL"}\n'
    with pytest.raises(InputError, match="Prowler 2.*scan again with a current one"):
        load(write(tmp_path / "old.json", records))


def test_load_rejects_binary_missing_and_large_files(tmp_path, monkeypatch):
    binary = tmp_path / "binary.json"
    binary.write_bytes(b"\x80\x00")
    with pytest.raises(InputError, match="not valid"):
        load(binary)
    with pytest.raises(InputError, match=r"^gone\.json: cannot be read") as caught:
        load(tmp_path / "gone.json")
    assert str(tmp_path) not in str(caught.value)
    monkeypatch.setattr("obsidray.pipeline.MAX_INPUT_BYTES", 1)
    with pytest.raises(InputError, match="larger than"):
        load(binary)


def test_folder_reads_what_it_knows_and_warns_about_the_rest(tmp_path):
    folder = tmp_path / "scans"
    (folder / "nested").mkdir(parents=True)
    write(folder / "nested" / "image.json", IMAGE)
    write(folder / "rows.json", [ROW])
    write(folder / "package.json", {"name": "shop"})
    write(folder / "broken.json", "{")
    write(folder / "notes.txt", "not read")
    report = build(folder)
    assert {(i.file, i.adapter, i.findings) for i in report.inputs} == {
        ("image.json", "trivy", 1),
        ("rows.json", "generic", 1),
    }
    assert len(report.warnings) == 3
    assert report.warnings[0].endswith(": notes.txt")
    assert report.warnings[1].startswith("Skipped broken.json: ")
    assert report.warnings[2].startswith("Skipped package.json: ")
    assert tmp_path.name not in report.model_dump_json()


def test_folder_without_scans_is_an_error(tmp_path):
    write(tmp_path / "package.json", {"name": "shop"})
    with pytest.raises(InputError, match="No scanner output found"):
        build(tmp_path)


def test_named_file_must_be_usable(tmp_path):
    with pytest.raises(InputError, match="not a scanner output"):
        build(write(tmp_path / "package.json", {"name": "shop"}))
    with pytest.raises(InputError, match=r"^half\.json: not valid Trivy.*KeyError"):
        half = IMAGE | {"Results": [{"Misconfigurations": [{"ID": "x"}]}]}
        build(write(tmp_path / "half.json", half))


def test_bad_records_are_counted_and_the_rest_is_kept(tmp_path):
    bad = ROW | {"status": "broken"}
    report = build(write(tmp_path / "scan.json", [ROW, bad, bad]))
    assert len(report.roadmap) == 1
    [warning] = report.warnings
    assert warning.startswith("scan.json: skipped 2 records that could not be read")
    assert "finding 2: status: " in warning


def test_a_file_with_no_readable_record_is_not_a_clean_result(tmp_path):
    bad = write(tmp_path / "bad.json", [ROW | {"status": "broken"}])
    with pytest.raises(InputError, match="bad.json: not valid .* output"):
        build(bad)
    write(tmp_path / "good.json", [ROW])
    [warning] = build(tmp_path).warnings
    assert warning.startswith("Skipped bad.json: ")


def test_forced_format(tmp_path):
    path = write(tmp_path / "rows.json", [ROW])
    assert build(path, adapter="generic").totals.failed == 1
    with pytest.raises(InputError, match="not valid Trivy"):
        build(path, adapter="trivy")
    with pytest.raises(InputError, match="Unknown format: nope"):
        build(path, adapter="nope")


def test_same_finding_twice_counts_once_and_a_failure_wins(tmp_path):
    first = write(tmp_path / "1.json", [ROW, ROW | {"status": "pass"}])
    second = write(tmp_path / "2.json", [ROW | {"status": "pass"}, ROW])
    totals = build(first, second).totals
    assert (totals.findings, totals.failed, totals.passed) == (1, 1, 0)


def test_overrides_change_area_and_effort(tmp_path):
    overrides = write(
        tmp_path / "o.yaml", "areas: {root-mfa: logging}\neffort_hours: {root-mfa: 9}\n"
    )
    scan = write(tmp_path / "rows.json", [ROW])
    [item] = [i for i in build(scan, overrides=overrides).roadmap if i.check_id == ROW["check_id"]]
    assert (item.area, item.effort_hours) == ("logging", 9)


def test_nothing_to_read_is_an_error():
    with pytest.raises(InputError, match="at least one"):
        build()


def test_answers_alone_make_a_report(tmp_path):
    path = write(tmp_path / "answers.yaml", "answers:\n  ir_playbook: no\n  ntp_sync: yes\n")
    report = build(answers=path)
    answers = {item.question.id: item.answer for item in report.answers}
    assert (answers["ir_playbook"], answers["ntp_sync"]) == (Answer.NO, Answer.YES)
    assert answers["backup_restore_test"] is Answer.UNANSWERED
    assert report.roadmap


def test_unknown_question_is_an_error(tmp_path):
    with pytest.raises(InputError, match="Unknown question.*made_up"):
        load_answers(write(tmp_path / "a.yaml", "answers: {made_up: yes}"))


def test_rendered_answers_can_be_read_back(tmp_path):
    given = {"ir_playbook": Answer.YES, "ntp_sync": Answer.PARTIAL, "backup_immutable": Answer.NA}
    path = write(tmp_path / "answers.yaml", render_answers(given))
    read = {
        item.question.id: item.answer
        for item in load_answers(path)
        if item.answer is not Answer.UNANSWERED
    }
    assert read == given


def test_exports_from_sample_inputs(tmp_path):
    scans = tmp_path / "scans"
    scans.mkdir()
    rows = [ROW, ROW | {"check_id": "x", "title": '=HYPERLINK("http://x")', "description": "+1"}]
    write(scans / "rows.json", rows)
    write(scans / "image.json", IMAGE)
    answers = write(tmp_path / "answers.yaml", "answers: {ir_playbook: no}")
    report = build(scans, answers=answers, org="Contoso")
    out = tmp_path / "new" / "out"
    write_exports(report, out)

    saved = json.loads((out / "roadmap.json").read_text(encoding="utf-8"))
    assert saved["org"] == "Contoso"
    assert saved["disclaimer"]
    assert len(saved["roadmap"]) == len(report.roadmap)

    with (out / "actions.csv").open(encoding="utf-8", newline="") as file:
        actions = list(csv.DictReader(file))
    assert tuple(actions[0]) == ACTION_COLUMNS
    assert [action["Key"] for action in actions] == [item.key for item in report.roadmap]
    summaries = {action["Summary"] for action in actions}
    assert {"Failing: Root MFA", 'Failing: =HYPERLINK("http://x")'} <= summaries
    cells = [cell for action in actions for cell in action.values()]
    assert not any(cell.startswith(("=", "+", "-", "@", "\t", "\r")) for cell in cells)


@pytest.mark.parametrize(
    ("text", "safe"),
    [("x;=1+1", "x;'=1+1"), ('x;"=1+1"', 'x;\'"=1+1"'), ("x\t+1", "x\t'+1")],
)
def test_a_formula_inside_a_cell_is_neutralised(text, safe):
    assert _safe_cell(text) == safe
