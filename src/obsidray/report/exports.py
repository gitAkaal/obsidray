"""Machine-readable outputs: the whole report as JSON, and the roadmap as CSV."""

import csv
import re
from pathlib import Path

from obsidray.models import Report, RoadmapItem

# A formula at the start of a cell, or after a character a spreadsheet may split cells on
# (";" in many locales). The second half is a leading tab or return.
FORMULA_START = re.compile(r"(^|[;\t\r\n])(?=[ \n\"]*[=+\-@\uff1d\uff0b\uff0d\uff20])|^(?=[\t\r])")
ACTION_COLUMNS = (
    "Summary",
    "Description",
    "Priority",
    "Labels",
    "Platform",
    "Area",
    "Estimate hours",
    "Affected",
    "Score",
    "Controls",
    "Key",
)


def write_exports(report: Report, folder: Path) -> None:
    """Write `roadmap.json` and `actions.csv` into `folder`."""
    folder.mkdir(parents=True, exist_ok=True)
    folder.joinpath("roadmap.json").write_text(report.model_dump_json(indent=2), encoding="utf-8")
    rows = [_action_row(item) for item in report.roadmap]
    with folder.joinpath("actions.csv").open("w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(ACTION_COLUMNS)
        writer.writerows(rows)


def _action_row(item: RoadmapItem) -> list[str]:
    """One tracker ticket, in the order of `ACTION_COLUMNS`."""
    cells = (
        item.title,
        "\n\n".join(text for text in (item.description, item.remediation) if text),
        item.severity.value.capitalize(),
        f"obsidray {item.area.value}",
        item.platform,
        item.area.value,
        item.effort_hours,
        item.affected_count,
        item.priority_score,
        "; ".join(item.controls),
        item.key,
    )
    return [_safe_cell(str(cell)) for cell in cells]


def _safe_cell(text: str) -> str:
    """Stop spreadsheets from running scanner text as a formula."""
    return FORMULA_START.sub(r"\1'", text)
