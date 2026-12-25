"""The documented CSV and JSON schema for any other tool (see README, "Generic schema")."""

from collections.abc import Iterator
from typing import Any

from obsidray.adapters.base import (
    MALFORMED,
    SEVERITY_NAMES,
    Intake,
    clean,
    first_record,
    severity_of,
)
from obsidray.models import Finding
from obsidray.resources import reason_of

SCHEMA = "obsidray/v1"
REQUIRED = ("platform", "check_id", "title", "status")
OPTIONAL = (
    "source",
    "account",
    "region",
    "resource_id",
    "description",
    "area",
    "exposure",
    "environment",
    "remediation",
    "effort_hours",
)
CHOICES = ("platform", "status", "area", "exposure", "environment")


class GenericAdapter:
    name = "generic"
    label = f"Generic CSV or JSON ({SCHEMA})"

    def detect(self, data: Any) -> bool:
        if isinstance(data, dict):
            return data.get("schema") == SCHEMA
        return set(REQUIRED) <= first_record(data).keys()

    def parse(self, data: Any, intake: Intake) -> Iterator[Finding]:
        def read(numbered: tuple[int, dict[str, Any]]) -> Iterator[Finding]:
            number, row = numbered
            try:
                yield intake.build(_fields(row), clean(row.get("service")))
                if clean(row.get("severity")).lower() not in {"", *SEVERITY_NAMES}:
                    intake.warn(
                        "Some severities are not one of critical, high, medium, low or info. "
                        "They count as medium."
                    )
            except MALFORMED as error:
                raise ValueError(f"finding {number}: {reason_of(error)}") from error

        rows = data["findings"] if isinstance(data, dict) else data
        return intake.each(enumerate(rows, start=1), read)


def _fields(row: dict[str, Any]) -> dict[str, Any]:
    missing = [name for name in REQUIRED if not clean(row.get(name))]
    if missing:
        raise ValueError(f"no {', '.join(missing)}")
    tags = row.get("control_tags") or ()
    if isinstance(tags, str):
        tags = [tag.strip() for tag in tags.split(";") if tag.strip()]
    names = (*REQUIRED, *OPTIONAL)
    given = {name: clean(row[name]) for name in names if clean(row.get(name))}
    choices = {name: given[name].lower() for name in CHOICES if name in given}
    return {
        "source": GenericAdapter.name,
        **given,
        **choices,
        "severity": severity_of(row.get("severity")),
        "control_tags": tuple(tags),
    }
