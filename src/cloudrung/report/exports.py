"""Machine-readable outputs: the whole report as JSON, and the roadmap as CSV."""

import csv
from pathlib import Path

from cloudrung.models import Report, RoadmapItem

FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r")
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
        f"cloudrung {item.area.value}",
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
    return f"'{text}" if text.startswith(FORMULA_STARTS) else text
