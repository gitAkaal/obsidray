"""The contract every scanner adapter follows, and the helpers they share."""

from collections.abc import Callable, Iterable, Iterator
from typing import Any, Protocol

from pydantic import ValidationError

from obsidray.classify import Classifier
from obsidray.models import Finding, Severity
from obsidray.resources import InputError, problems_of

SEVERITY_NAMES = {
    **{severity.value: severity for severity in Severity},
    "informational": Severity.INFO,
    "unknown": Severity.INFO,
}
LEAKED_VALUE_REMEDY = (
    "Revoke and rotate the secret, remove it from history, and load it from a secret manager."
)
MAX_FINDINGS = 1_000_000
MALFORMED = (KeyError, TypeError, AttributeError, ValueError, IndexError, RecursionError)


class Intake:
    """Handed to `parse`: builds findings and collects warnings for the report."""

    def __init__(self, classifier: Classifier) -> None:
        self._classifier = classifier
        self.built = 0
        self.warnings: list[str] = []
        self.skipped: list[str] = []

    @property
    def full(self) -> bool:
        return self.built > MAX_FINDINGS

    def build(self, fields: dict[str, Any], service: str = "", context: str = "") -> Finding:
        """`Classifier.build`, stopping when all files together make too many findings."""
        self.built += 1
        if self.full:
            raise InputError(f"Too much input: more than {MAX_FINDINGS:,} findings")
        return self._classifier.build(fields, service, context)

    def warn(self, message: str) -> None:
        if message not in self.warnings:
            self.warnings.append(message)

    def each(
        self, records: Iterable[Any], read: Callable[[Any], Iterable[Finding]]
    ) -> Iterator[Finding]:
        """Findings of every record. One that cannot be read is noted in `skipped`."""
        for record in records:
            try:
                findings = list(read(record))
            except MALFORMED as error:
                self.skipped.append(reason_of(error))
            else:
                yield from findings


class Adapter(Protocol):
    """Turns one scanner's parsed output into findings.

    `data` is the parsed JSON, or a list of row dictionaries for a CSV file.
    `parse` reads records through `intake.each`, so one bad record does not lose the
    rest. It may raise any of `MALFORMED` when the file as a whole cannot be read; the
    pipeline reports that with the file name.
    """

    name: str
    label: str

    def detect(self, data: Any) -> bool: ...

    def parse(self, data: Any, intake: Intake) -> Iterator[Finding]: ...


def reason_of(error: Exception) -> str:
    """Why data could not be read, without the values pydantic would quote from it."""
    if isinstance(error, ValidationError):
        return problems_of(error)
    return str(error) if isinstance(error, ValueError) else f"{type(error).__name__}: {error}"


def first_record(data: Any) -> dict[str, Any]:
    """The first object of a JSON list, or an empty dict when there is none."""
    if isinstance(data, list) and data and isinstance(data[0], dict):
        return data[0]
    return {}


def clean(value: Any) -> str:
    """Text from an optional scanner field."""
    return "" if value is None else str(value).strip()


def severity_of(value: Any) -> Severity:
    """Map a scanner's severity word; missing or unusual words count as medium."""
    return SEVERITY_NAMES.get(clean(value).lower(), Severity.MEDIUM)


def vulnerable_package(source: str, package: str, fixed: str, description: str) -> dict[str, Any]:
    """Fields of a vulnerability, grouped by package because upgrading the package is the fix."""
    return {
        "check_id": f"{source}-vuln-{package}",
        "title": f"Vulnerable package: {package}",
        "description": description.strip(),
        "remediation": f"Upgrade {package} to {fixed} or later, then redeploy what uses it."
        if fixed
        else f"No fixed version of {package} yet. Remove it or limit access to it.",
    }
