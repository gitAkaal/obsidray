"""The command line, end to end: demo, build, exit codes and the answers file."""

import csv
import io
import json

import pytest
from rich.console import Console
from typer.testing import CliRunner

from obsidray import DISCLAIMER
from obsidray.adapters import ADAPTERS
from obsidray.answers import load_answers
from obsidray.banner import print_banner
from obsidray.cli import app
from obsidray.models import Answer, Area, Platform
from obsidray.resources import load_packs

ROW = {"platform": "aws", "check_id": "root-mfa", "title": "Root MFA", "status": "fail"}


@pytest.fixture(autouse=True)
def in_tmp_path(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("COLUMNS", "200")


def run(*args, stdin=None):
    return CliRunner().invoke(app, list(args), input=stdin)


def write_rows(path, *rows):
    path.write_text(json.dumps(rows), encoding="utf-8")
    return path.name


def roadmap(folder):
    data = json.loads((folder / "roadmap.json").read_text(encoding="utf-8"))
    data.pop("generated_at")
    return data


def test_demo_writes_the_exports_and_leads_with_global_maturity(tmp_path):
    result = run("demo")
    assert result.exit_code == 0, result.output
    assert result.output.startswith("Demo Org (synthetic data): global maturity ")
    assert DISCLAIMER in result.output
    assert "Wrote report.html, roadmap.json and actions.csv" in result.output
    with (tmp_path / "demo-out" / "actions.csv").open(encoding="utf-8-sig", newline="") as file:
        assert list(csv.DictReader(file))
    assert roadmap(tmp_path / "demo-out")["synthetic"] is True


def test_demo_covers_every_platform_and_area(tmp_path):
    run("demo")
    report = roadmap(tmp_path / "demo-out")
    assert {p["platform"] for p in report["platforms"] if p["score"] is not None} == set(Platform)
    assert {a["area"] for a in report["areas"] if a["score"] is not None} == set(Area)
    assert max(item["affected_count"] for item in report["roadmap"]) == 312
    assert report["totals"]["license_skipped"] > 0
    assert len(report["compliance"]) == len(load_packs())


def test_demo_actions_from_every_scanner_say_the_check_failed(tmp_path):
    run("demo")
    items = [i for i in roadmap(tmp_path / "demo-out")["roadmap"] if i["kind"] == "scanner"]
    generic = {"ai-review", "finops-review"}  # the generic format names its own sources
    not_in_demo = {"defender", "kube-bench", "kubescape"}  # remove once the demo has them
    sources = {source for item in items for source in item["sources"]}
    assert sources == set(ADAPTERS) - {"generic"} - not_in_demo | generic
    assert all(item["title"].startswith("Failing: ") for item in items)


def test_demo_puts_serious_and_widespread_problems_above_a_quick_minor_fix(tmp_path):
    run("demo")
    ranks = {}
    for item in roadmap(tmp_path / "demo-out")["roadmap"]:
        ranks.setdefault(item["title"].removeprefix("Failing: "), item["rank"])
    password = ranks["Password policy sets a long minimum length"]
    for title in (
        "S3 buckets are not open to public access",
        "Root user has MFA enabled",
        "Console users have MFA enabled",
        "Storage accounts do not allow public blobs",
        "Security groups do not open SSH to the internet",
        "Containers do not run as root",
    ):
        assert ranks[title] < password


def test_demo_is_deterministic(tmp_path):
    run("demo", "--out", "one")
    run("demo", "--out", "two")
    assert roadmap(tmp_path / "one") == roadmap(tmp_path / "two")


@pytest.mark.parametrize("command", ["build", "scan"])
def test_build_reads_every_path_after_input(tmp_path, command):
    first = write_rows(tmp_path / "a.json", ROW)
    second = write_rows(tmp_path / "b.json", {**ROW, "platform": "gcp"})
    third = write_rows(tmp_path / "c.json", {**ROW, "platform": "azure"})
    result = run(command, "--input", first, second, third, "--org", "Acme", "--packs", "none")
    assert result.exit_code == 0, result.output
    report = roadmap(tmp_path / "obsidray-out")
    assert report["org"] == "Acme"
    assert report["totals"]["failed"] == 3
    assert report["compliance"] == []


def test_build_on_the_demo_inputs_gives_the_demo_scores(tmp_path):
    run("demo")
    result = run("build", "demo-out/inputs", "--answers", "demo-out/demo-answers.yaml")
    assert result.exit_code == 0, result.output
    built, demo = roadmap(tmp_path / "obsidray-out"), roadmap(tmp_path / "demo-out")
    assert built["overall"] == demo["overall"]
    assert built["synthetic"] is False


@pytest.mark.parametrize(
    "args",
    [
        ("missing.json",),
        ("bad.json",),
        ("good.json", "--packs", "nope"),
        ("good.json", "--format", "nope"),
        ("good.json", "--answers", "missing.yaml"),
    ],
)
def test_input_errors_exit_1_without_a_traceback(tmp_path, args):
    write_rows(tmp_path / "good.json", ROW)
    (tmp_path / "bad.json").write_text("{not json", encoding="utf-8")
    result = run("build", *args)
    assert result.exit_code == 1
    assert result.stderr.startswith("Error: ")
    assert not (tmp_path / "obsidray-out").exists()


def test_fail_below_exits_3_but_still_writes_the_report(tmp_path):
    scan = write_rows(tmp_path / "scan.json", ROW)
    assert run("build", scan, "--fail-below", "0").exit_code == 0
    result = run("build", scan, "--fail-below", "4.5", "--out", "low")
    assert result.exit_code == 3
    assert "below the --fail-below limit of 4.5" in result.stderr
    assert (tmp_path / "low" / "roadmap.json").exists()


def test_fail_below_exits_3_when_there_is_no_score(tmp_path):
    scan = write_rows(tmp_path / "scan.json", {**ROW, "status": "manual"})
    result = run("build", scan, "--fail-below", "0")
    assert result.exit_code == 3
    assert "Maturity n/a" in result.stderr


def test_scanner_text_cannot_style_or_control_the_terminal(tmp_path):
    title = "[red]Root[/red] :bomb: \x1b[2Jend"
    result = run("build", write_rows(tmp_path / "scan.json", {**ROW, "title": title}))
    assert result.exit_code == 0, result.output
    assert "[red]Root[/red] :bomb:" in result.output
    assert "\x1b[2J" not in result.output


@pytest.mark.parametrize("command", ["init-answers", "quiz"])
def test_answers_are_overwritten_only_with_force(tmp_path, command):
    target = tmp_path / "answers.yaml"
    target.write_text("mine", encoding="utf-8")
    blank = "\n" * len(load_answers())
    result = run(command, stdin=blank)
    assert result.exit_code == 1
    assert "--force" in result.stderr
    assert target.read_text(encoding="utf-8") == "mine"
    assert run(command, "--force", stdin=blank).exit_code == 0
    assert {item.answer for item in load_answers(target)} == {Answer.UNANSWERED}


@pytest.mark.parametrize("command", ["init-answers", "quiz"])
def test_answers_file_can_be_set_with_the_short_option(tmp_path, command):
    result = run(command, "-o", "mine.yaml", stdin="\n" * len(load_answers()))
    assert result.exit_code == 0, result.output
    assert load_answers(tmp_path / "mine.yaml")


def test_quiz_saves_the_given_answers(tmp_path):
    count = len(load_answers())
    result = run("quiz", stdin=f"{Answer.YES.value}\n" + "\n" * (count - 1))
    assert result.exit_code == 0, result.output
    answers = [item.answer for item in load_answers(tmp_path / "answers.yaml")]
    assert answers == [Answer.YES] + [Answer.UNANSWERED] * (count - 1)


def test_list_commands_show_every_pack_and_format():
    packs, formats = run("list-packs"), run("list-adapters")
    assert packs.exit_code == formats.exit_code == 0
    assert all(pack in packs.output for pack in load_packs())
    assert all(name in formats.output for name in ADAPTERS)


def test_no_command_shows_the_help():
    result = run()
    assert result.exit_code == 0, result.output
    assert DISCLAIMER in result.output
    assert "list-packs" in result.output


@pytest.mark.parametrize("terminal", [True, False])
def test_logo_is_only_shown_on_a_terminal(terminal):
    stream = io.StringIO()
    print_banner(Console(file=stream, force_terminal=terminal))
    assert ("Obsidray" in stream.getvalue()) == terminal
