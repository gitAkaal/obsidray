"""The `obsidray` command line."""

from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.prompt import Prompt
from rich.table import Table

from obsidray import DISCLAIMER
from obsidray.adapters import ADAPTERS
from obsidray.answers import load_answers, render_answers
from obsidray.banner import print_banner
from obsidray.demo import write_demo
from obsidray.engine.scoring import MAX_SCORE
from obsidray.models import Answer, Report
from obsidray.pipeline import BuildOptions, build_report
from obsidray.redact import safe_text
from obsidray.report.exports import write_exports
from obsidray.report.html import write_html
from obsidray.report.output import write_output
from obsidray.report.save import check_demo_folder, compare_with_last, last_report, staged
from obsidray.resources import InputError, load_packs

EXIT_INPUT_ERROR = 1
EXIT_BELOW_THRESHOLD = 3
TOP_ACTIONS = 10

app = typer.Typer(invoke_without_command=True, add_completion=False)
# Scanner text is printed as it is: no markup, emoji codes or highlighting.
console = Console(markup=False, emoji=False, highlight=False)
errors = Console(markup=False, emoji=False, highlight=False, stderr=True)

AnswersOut = Annotated[Path, typer.Option("--out", "-o", help="Answers file to write.")]
Force = Annotated[bool, typer.Option("--force", help="Overwrite an existing answers file.")]


@app.callback(help=DISCLAIMER)
def start(context: typer.Context) -> None:
    """Show the logo, and the help when no command was given."""
    print_banner(errors)
    if context.invoked_subcommand is None:
        console.print(context.get_help())


@app.command()
def demo(
    out: Annotated[Path, typer.Option("--out", help="Output folder.")] = Path("demo-out"),
) -> None:
    """Build a report from synthetic data: every platform, no cloud account needed."""
    with _input_errors():
        check_demo_folder(out)
        report = _save(build_report(write_demo(out)), out)
    _print_report(report, out)


@app.command("scan", help="The same as `build`.")
@app.command("build")
def build(
    paths: Annotated[
        list[Path] | None, typer.Argument(help="Scanner files or folders.", show_default=False)
    ] = None,
    inputs: Annotated[
        list[Path] | None,
        typer.Option("--input", "-i", help="Scanner file or folder. Repeatable."),
    ] = None,
    answers: Annotated[Path | None, typer.Option(help="Questionnaire answers file.")] = None,
    packs: Annotated[str, typer.Option(help="all, none or a comma list of pack ids.")] = "all",
    out: Annotated[Path, typer.Option(help="Output folder.")] = Path("obsidray-out"),
    org: Annotated[str, typer.Option(help="Organisation name in the report.")] = BuildOptions.org,
    adapter: Annotated[
        str | None, typer.Option("--format", help="Read every input with this adapter.")
    ] = None,
    checksums: Annotated[
        Path | None,
        typer.Option(help="SHA-256 list the inputs must match, such as from sha256sum."),
    ] = None,
    config: Annotated[Path | None, typer.Option(help="Overrides file.")] = None,
    weights: Annotated[Path | None, typer.Option(help="Scoring weights file.")] = None,
    fail_below: Annotated[
        float | None,
        typer.Option(
            help="Exit with code 3 when the maturity is lower, or 1 when a file cannot be read."
        ),
    ] = None,
) -> None:
    """Turn scanner reports and answers into a maturity score and a ranked roadmap."""
    options = BuildOptions(
        inputs=(*(inputs or ()), *(paths or ())),
        answers=answers,
        packs=packs,
        org=org,
        adapter=adapter,
        overrides=config,
        weights=weights,
        strict=fail_below is not None,
        checksums=checksums,
    )
    with _input_errors():
        if not org.strip():
            raise InputError("--org needs a name.")
        # Written this way round, it also stops `nan`.
        if fail_below is not None and not 0 <= fail_below <= MAX_SCORE:
            raise InputError(f"--fail-below needs a number from 0 to {MAX_SCORE}.")
        report = _save(build_report(options), out)
    _print_report(report, out)
    score = report.overall.score
    if fail_below is not None and (score is None or score < fail_below):
        errors.print(f"Maturity {_number(score)} is below the --fail-below limit of {fail_below}.")
        raise typer.Exit(EXIT_BELOW_THRESHOLD)


@app.command("init-answers")
def init_answers(out: AnswersOut = Path("answers.yaml"), force: Force = False) -> None:
    """Write a blank answers file to fill in."""
    with _input_errors():
        _check_overwrite(out, force)
        write_output(out, render_answers({}))
    console.print(f"Wrote {out}. Fill it in, then run: obsidray build --answers {out}")


@app.command()
def quiz(out: AnswersOut = Path("answers.yaml"), force: Force = False) -> None:
    """Answer the questionnaire here and save the answers."""
    choices = [answer.value for answer in Answer]
    with _input_errors():
        _check_overwrite(out, force)
        given = {
            item.question.id: Answer(
                Prompt.ask(
                    item.question.text,
                    console=console,
                    choices=choices,
                    default=Answer.UNANSWERED.value,
                )
            )
            for item in load_answers()
        }
        write_output(out, render_answers(given))
    console.print(f"Wrote {out}. Next: obsidray build --answers {out}")


@app.command("list-packs")
def list_packs() -> None:
    """List the compliance packs."""
    rows = ((pack.id, pack.name, pack.region, pack.reviewed) for pack in load_packs().values())
    _print_table("Compliance packs", ("Id", "Name", "Region", "Reviewed"), rows)
    console.print(DISCLAIMER)


@app.command("list-adapters")
def list_adapters() -> None:
    """List the scanner formats."""
    rows = ((adapter.name, adapter.label) for adapter in ADAPTERS.values())
    _print_table("Scanner formats", ("Format", "Reads"), rows)


@contextmanager
def _input_errors() -> Iterator[None]:
    """Show a bad file or folder as one message, not as a traceback."""
    try:
        yield
    except (InputError, OSError) as error:
        errors.print(f"Error: {_clean(str(error))}")
        raise typer.Exit(EXIT_INPUT_ERROR) from error


def _save(report: Report, out: Path) -> Report:
    """Write every output file or none. Returns the report as saved."""
    report = compare_with_last(report, last_report(out))
    with staged(out) as folder:
        write_exports(report, folder)
        write_html(report, folder)
    return report


def _check_overwrite(path: Path, force: bool) -> None:
    if (path.exists() or path.is_symlink()) and not force:
        raise InputError(f"{path} already exists. Use --force to overwrite it.")


def _print_report(report: Report, out: Path) -> None:
    overall = report.overall
    console.print(
        f"{_clean(report.org)}: global maturity {_number(overall.score)} of 5, {overall.level} "
        f"(confidence {overall.confidence or 'none'}, {overall.areas_with_data} of "
        f"{len(report.areas)} areas have data)",
        style="bold",
    )
    areas = ((a.label, _number(a.score), a.level, a.confidence or "-") for a in report.areas)
    _print_table("Maturity by area", ("Area", "Score", "Level", "Confidence"), areas)
    platforms = (
        (p.platform, _number(p.score), p.passed, p.failed, p.license_skipped)
        for p in report.platforms
    )
    columns = ("Platform", "Score", "Passed", "Failed", "No licence")
    _print_table("Maturity by platform", columns, platforms)
    actions = (
        (item.rank, item.title, item.platform, item.severity, item.affected_count)
        for item in report.roadmap[:TOP_ACTIONS]
    )
    _print_table("Fix next", ("#", "Action", "Platform", "Severity", "Affected"), actions)
    if report.compliance:
        packs = ((p.name, p.region, _percent(p.readiness), p.assessed) for p in report.compliance)
        columns = ("Pack", "Region", "Readiness", "Assessed")
        _print_table("Compliance readiness", columns, packs)
    for warning in report.warnings:
        console.print(f"Warning: {_clean(warning)}")
    console.print(f"Wrote report.html, roadmap.json and actions.csv to {out}")
    console.print(report.disclaimer)


def _print_table(title: str, columns: Iterable[str], rows: Iterable[Iterable[object]]) -> None:
    table = Table(*columns, title=title, title_justify="left")
    for row in rows:
        table.add_row(*(_clean(str(cell)) for cell in row))
    console.print(table)


def _clean(text: str) -> str:
    """Drop control characters, so scanner text cannot send commands to the terminal."""
    return "".join(char if char.isprintable() else " " for char in safe_text(text))


def _number(score: float | None) -> str:
    return "n/a" if score is None else f"{score:.1f}"


def _percent(readiness: float | None) -> str:
    return "n/a" if readiness is None else f"{readiness:.0%}"
