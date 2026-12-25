"""Machine-readable outputs: the whole report as JSON, and the roadmap as CSV."""

import csv
import io
import re
from pathlib import Path

from obsidray.models import Report, RoadmapItem
from obsidray.report.output import write_output

# A formula at the start of a cell, or after a character a spreadsheet may split cells on
# (";" in many locales). The second half is a leading tab or line break.
FORMULA_START = re.compile(r"(^|[;\t\r\n])(?=[ \"]*[=+\-@\uff1d\uff0b\uff0d\uff20])|^(?=[\t\r\n])")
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
    write_output(folder / "roadmap.json", report.model_dump_json(indent=2))
    rows = [_action_row(item) for item in report.roadmap]
    table = io.StringIO()
    writer = csv.writer(table)
    writer.writerow(ACTION_COLUMNS)
    writer.writerows(rows)
    write_output(folder / "actions.csv", table.getvalue())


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
