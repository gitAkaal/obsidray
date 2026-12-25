"""Warnings for input that can be read but is probably not what the user meant to give."""

from collections import defaultdict
from collections.abc import Iterable
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from obsidray.models import Finding, Platform, Status

MAX_SCAN_AGE = timedelta(days=90)
# Scan dates are in the scanner's time zone, which can be a day ahead of UTC.
CLOCK_MARGIN = timedelta(days=1)
CLOUD_ACCOUNTS = {
    Platform.AWS: "AWS account",
    Platform.AZURE: "Azure subscription",
    Platform.GCP: "GCP project",
}
MAX_NAMES = 3
# What `obsidray demo` writes into its output folder.
INPUTS_FOLDER = "inputs"
ANSWERS_FILE = "demo-answers.yaml"


def some_of(names: Iterable[str]) -> str:
    """The first few names, and how many more there are."""
    ordered = sorted(names)
    more = len(ordered) - MAX_NAMES
    return ", ".join(ordered[:MAX_NAMES]) + (f" and {more} more" if more > 0 else "")


def date_warnings(file: str, dates: Iterable[str]) -> list[str]:
    """`dates` are the ISO times in one scan. Text that is not a date is ignored."""
    days = {day for text in dates if (day := _day(text))}
    if not days:
        return []
    newest, today = max(days), datetime.now(UTC).date()
    if newest > today + CLOCK_MARGIN:
        return [f"{file}: the scan date {newest} is in the future. Check the scanner's clock."]
    if newest < today - MAX_SCAN_AGE:
        return [f"{file}: the scan is from {newest}, so it may be out of date. Scan again."]
    return []


def _day(text: str) -> date | None:
    try:
        return date.fromisoformat(text[:10])
    except ValueError:
        return None


def is_demo_file(path: Path) -> bool:
    """Whether `obsidray demo` wrote this file."""
    folder = path.absolute().parent
    return folder.name == INPUTS_FOLDER and folder.with_name(ANSWERS_FILE).is_file()


def cloud_accounts(findings: Iterable[Finding]) -> dict[Platform, set[str]]:
    """The accounts of each big cloud; an empty name stands for findings that give none."""
    accounts: dict[Platform, set[str]] = defaultdict(set)
    for finding in findings:
        if finding.platform in CLOUD_ACCOUNTS:
            accounts[finding.platform].add(finding.account)
    return accounts


def content_warnings(findings: list[Finding]) -> list[str]:
    """Mixed or missing accounts, and scans that decide nothing."""
    warnings = []
    for platform, accounts in cloud_accounts(findings).items():
        named = accounts - {""}
        if len(named) > 1:
            warnings.append(
                f"This report mixes {len(named)} {CLOUD_ACCOUNTS[platform]}s "
                f"({some_of(named)}). Check that they all belong in it."
            )
    # Other tools often leave the account out; Prowler always knows it.
    unnamed = {f.platform for f in findings if f.source == "prowler" and not f.account}
    warnings += [
        f"Some Prowler findings do not name their {label}. Check that the scan is yours."
        for platform, label in CLOUD_ACCOUNTS.items()
        if platform in unnamed
    ]
    if findings and not any(f.status in (Status.PASS, Status.FAIL) for f in findings):
        warnings.append("No check in the scans passed or failed, so they give no score.")
    return warnings
