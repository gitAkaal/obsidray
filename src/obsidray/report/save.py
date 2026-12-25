"""Save a report as a whole, and never over files that are not an earlier report."""

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from pydantic import BaseModel, ValidationError

from obsidray.input_checks import ANSWERS_FILE, INPUTS_FOLDER, some_of
from obsidray.models import Report, Totals
from obsidray.resources import InputError

REPORT_FILES = ("roadmap.json", "actions.csv", "report.html")


class LastReport(BaseModel):
    """What a new report is compared with. Reads the `roadmap.json` of any version."""

    schema_version: str
    tool_version: str
    synthetic: bool
    accounts: tuple[str, ...] = ()
    totals: Totals


def last_report(out: Path) -> LastReport | None:
    """The report already in `out`. Stops when files there have its names but are not one."""
    if file := next((path for path in (out, *out.parents) if path.is_file()), None):
        raise InputError(f"{file} is a file. --out needs a folder.")
    try:
        return LastReport.model_validate_json(out.joinpath("roadmap.json").read_bytes())
    except (OSError, ValidationError):
        _refuse_existing(out, REPORT_FILES)
        return None


def check_demo_folder(out: Path) -> None:
    """Stop before the demo replaces files that an earlier demo did not write."""
    last = last_report(out)
    if last is None or not last.synthetic:
        _refuse_existing(out, (INPUTS_FOLDER, ANSWERS_FILE))


def _refuse_existing(out: Path, names: tuple[str, ...]) -> None:
    if taken := [name for name in names if out.joinpath(name).exists()]:
        raise InputError(
            f"{out} already has {', '.join(taken)}, which obsidray would overwrite. "
            "Choose another folder with --out."
        )


def compare_with_last(report: Report, last: LastReport | None) -> Report:
    """`report`, with a warning when it looks like another account or a partial scan."""
    if last is None or last.synthetic or report.synthetic:
        return report
    warnings = list(report.warnings)
    if last.accounts and report.accounts and not set(last.accounts) & set(report.accounts):
        warnings.append(
            f"This report replaces one for other accounts ({some_of(last.accounts)}; "
            f"now {some_of(report.accounts)}). Use a separate --out folder for each."
        )
    before, now = last.totals.findings, report.totals.findings
    if now * 2 <= before:
        warnings.append(
            f"The scans have {now} findings; the last report here had {before}. "
            "Check that no scan is missing or incomplete."
        )
    return report.model_copy(update={"warnings": tuple(warnings)})


@contextmanager
def staged(out: Path) -> Iterator[Path]:
    """A temporary folder whose files move into `out` only when all of them are written."""
    out.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".obsidray-", dir=out) as name:
        folder = Path(name)
        yield folder
        # `roadmap.json` goes first: it marks the folder as obsidray's if this is interrupted.
        for file in sorted(folder.iterdir(), reverse=True):
            file.replace(out / file.name)
