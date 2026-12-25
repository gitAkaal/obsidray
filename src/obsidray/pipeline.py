"""From input files to a finished report: load, detect, parse, score and rank."""

import codecs
import csv
import io
import json
import re
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Any

from obsidray import DISCLAIMER, __version__
from obsidray.adapters import ADAPTERS, detect_adapter
from obsidray.adapters.base import MALFORMED, Adapter, Intake
from obsidray.answers import load_answers
from obsidray.classify import Classifier
from obsidray.engine.compliance import assess_packs, collect_evidence, controls_by_item
from obsidray.engine.groups import group_findings
from obsidray.engine.prioritizer import build_roadmap
from obsidray.engine.retention import regional_views
from obsidray.engine.scoring import score_areas, score_overall, score_platforms
from obsidray.input_checks import (
    cloud_accounts,
    content_warnings,
    date_warnings,
    is_demo_file,
    some_of,
)
from obsidray.models import Finding, InputSummary, Report, Status, Totals
from obsidray.redact import safe_text
from obsidray.resources import (
    InputError,
    Overrides,
    load_mapping,
    load_weights,
    read_user_yaml,
    reason_of,
    select_packs,
)

MAX_INPUT_BYTES = 300 * 1024 * 1024
MAX_TOTAL_BYTES = 1024**3
MAX_INPUT_FILES = 1000
INPUT_SUFFIXES = {".json", ".js", ".csv"}
# Files people often have a scan in that cannot be read.
UNREAD_SUFFIXES = {".gz", ".jsonl", ".log", ".ndjson", ".tgz", ".txt", ".xlsx", ".xml", ".zip"}
UTF16_MARKS = (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)
WRONG_CONTENT = {
    **dict.fromkeys(UTF16_MARKS, "saved as UTF-16. Save it again as UTF-8"),
    b"\x1f\x8b": "a compressed file. Unpack it first",
    b"PK\x03\x04": "a zip file or an Excel workbook. Unpack it, or save the sheet as CSV",
    b"<": "an HTML or XML page. Export the scan as JSON",
}
RESCAN_HINT = (
    "If the scanner is an old version, such as Prowler 2 or Trivy 0.19, "
    "scan again with a current one"
)
CHECKSUM = re.compile(r"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])")
JS_ASSIGNMENT = re.compile(r"^\s*(?:var\s+|const\s+)?[A-Za-z_]\w*\s*=\s*")


@dataclass(frozen=True)
class BuildOptions:
    """What the user chose.

    `adapter` forces one scanner format for every input. `strict` stops at an unusable file in a
    folder, which is otherwise skipped with a warning. So does `checksums`, a list of the SHA-256
    checksums that the inputs must have.
    """

    inputs: tuple[Path, ...] = ()
    answers: Path | None = None
    packs: str = "all"
    org: str = "My organisation"
    adapter: str | None = None
    overrides: Path | None = None
    weights: Path | None = None
    strict: bool = False
    checksums: Path | None = None
    synthetic: bool = False


def build_report(options: BuildOptions) -> Report:
    if not options.inputs and not options.answers:
        raise InputError("Give at least one scanner output or an answers file.")
    mapping = load_mapping()
    weights = load_weights(options.weights)
    packs = select_packs(options.packs)
    answers = load_answers(options.answers, options.org)
    overrides = read_user_yaml(options.overrides, Overrides) if options.overrides else Overrides()
    intake = Intake(Classifier(mapping, overrides))
    parsed, inputs = _read_inputs(options, intake)
    findings = _unique(parsed)
    if not options.synthetic:
        intake.warnings += content_warnings(findings)

    groups = group_findings(findings)
    areas = score_areas(groups, answers, mapping.areas, weights)
    evidence = collect_evidence(packs, groups, answers)
    return Report(
        tool_version=__version__,
        org=safe_text(options.org),
        generated_at=datetime.now(UTC).isoformat(timespec="seconds"),
        synthetic=options.synthetic,
        disclaimer=DISCLAIMER,
        overall=score_overall(areas, weights),
        areas=areas,
        platforms=score_platforms(groups, weights),
        roadmap=build_roadmap(groups, answers, areas, controls_by_item(evidence), weights),
        compliance=assess_packs(evidence),
        regions=regional_views(packs),
        answers=answers,
        inputs=tuple(inputs),
        accounts=tuple(sorted(set().union(*cloud_accounts(findings).values()) - {""})),
        warnings=tuple(map(safe_text, intake.warnings)),
        totals=_totals(findings),
    )


def read_file(path: Path) -> bytes:
    """The file's content.

    Error messages give the file name only, because they can end up in a shared report.
    """
    try:
        with path.open("rb") as stream:  # a pipe or device reports no size, so count what is read
            content = stream.read(MAX_INPUT_BYTES + 1)
    except OSError as error:
        raise InputError(f"{_shown(path)}: cannot be read ({error.strerror})") from error
    if len(content) > MAX_INPUT_BYTES:
        raise InputError(f"{_shown(path)}: larger than {MAX_INPUT_BYTES // 1024**2} MB")
    return content


def load_data(path: Path, content: bytes) -> Any:
    """Parsed JSON (also when assigned to a JavaScript variable), or a CSV file's rows."""
    try:
        beginning = content.removeprefix(codecs.BOM_UTF8).lstrip()
        for start, problem in WRONG_CONTENT.items():
            if beginning.startswith(start):
                raise InputError(f"{_shown(path)}: this is {problem}.")
        text = content.decode("utf-8-sig")
        if path.suffix.lower() == ".csv":
            rows = list(csv.DictReader(io.StringIO(text, newline="")))
            if not rows:
                raise InputError(f"{_shown(path)}: the CSV file has no findings.")
            return rows
        return json.loads(JS_ASSIGNMENT.sub("", text).rstrip().removesuffix(";"))
    except (ValueError, RecursionError, csv.Error) as error:
        # Prowler 2 writes one JSON record per line, which the parser reports as extra data.
        hint = f". {RESCAN_HINT}" if "Extra data" in str(error) else ""
        raise InputError(f"{_shown(path)}: not valid JSON or CSV ({error}){hint}") from error


def _read_inputs(options: BuildOptions, intake: Intake) -> tuple[list[Finding], list[InputSummary]]:
    if options.adapter and options.adapter not in ADAPTERS:
        raise InputError(f"Unknown format: {options.adapter}. Available: {', '.join(ADAPTERS)}")
    expected = _read_checksums(options.checksums)
    findings: list[Finding] = []
    seen: set[str] = set()
    inputs: list[InputSummary] = []
    for path, named in _within_limits(_files(options.inputs, intake)):
        try:
            content = read_file(path)
            checksum = sha256(content).hexdigest()
            if expected and checksum not in expected:
                raise InputError(f"{_shown(path)}: its checksum is not in the --checksums list.")
            data = load_data(path, content)
            adapter = ADAPTERS[options.adapter] if options.adapter else _detect(path, data)
            parsed = _parse(path, data, adapter, intake)
            if not parsed:
                _check_format(path, data, adapter)
        except InputError as error:
            if named or options.strict or options.checksums or intake.full:
                raise
            intake.warn(f"Skipped {error}")
            continue
        if not options.synthetic and is_demo_file(path):
            intake.warn(f"{_shown(path)}: this is obsidray's demo data, not a scan of yours.")
        intake.warnings += date_warnings(_shown(path), intake.scan_dates)
        ids = {finding.id for finding in parsed}
        if repeated := len(ids & seen):
            intake.warn(
                f"{_shown(path)}: {repeated} finding{'s were' if repeated > 1 else ' was'} already "
                "in another file. Each counts once, and a failure in any file wins. Give only the "
                "newest report of each scan, and separate reports for different projects."
            )
        seen |= ids
        findings += parsed
        inputs.append(
            InputSummary(
                file=_shown(path), adapter=adapter.name, findings=len(parsed), sha256=checksum
            )
        )
    if options.inputs and not inputs:
        raise InputError("No scanner output found in the given folders.")
    _check_all_read(expected, inputs)
    return findings, inputs


def _read_checksums(path: Path | None) -> set[str]:
    """Every SHA-256 checksum in a list from `sha256sum`, `shasum` or `Get-FileHash`."""
    if path is None:
        return set()
    content = read_file(path)
    # PowerShell 5 saves redirected output as UTF-16.
    encoding = "utf-16" if content.startswith(UTF16_MARKS) else "utf-8"
    checksums = set(CHECKSUM.findall(content.decode(encoding, errors="replace").lower()))
    if not checksums:
        raise InputError(f"{_shown(path)}: no SHA-256 checksums in this file.")
    return checksums


def _check_all_read(expected: set[str], inputs: list[InputSummary]) -> None:
    if missing := expected - {source.sha256 for source in inputs}:
        raise InputError(
            f"No input file has these checksums from the --checksums list: "
            f"{some_of(sorted(missing))}. A scanner file is missing or was changed."
        )


def _shown(path: Path) -> str:
    """The file name, as it can be written out."""
    return safe_text(path.name)


def _files(paths: Iterable[Path], intake: Intake) -> Iterator[tuple[Path, bool]]:
    """Each file to read, and whether the user named it (rather than its folder)."""
    for path in paths:
        if path.is_dir():
            found = sorted(file for file in path.rglob("*") if file.is_file())
            if unread := [_shown(p) for p in found if p.suffix.lower() in UNREAD_SUFFIXES]:
                intake.warn(
                    f"Not read, because only .json, .js and .csv files are: {some_of(unread)}"
                )
            yield from ((file, False) for file in found if file.suffix.lower() in INPUT_SUFFIXES)
        else:
            yield path, True


def _within_limits(files: Iterable[tuple[Path, bool]]) -> Iterator[tuple[Path, bool]]:
    """The same files, stopping when there are too many or they are too large together."""
    total_bytes = 0
    for count, (path, named) in enumerate(files, start=1):
        total_bytes += path.stat().st_size if path.is_file() else 0
        if count > MAX_INPUT_FILES or total_bytes > MAX_TOTAL_BYTES:
            raise InputError(
                f"Too much input: at most {MAX_INPUT_FILES} files and "
                f"{MAX_TOTAL_BYTES // 1024**2} MB in total"
            )
        yield path, named


def _detect(path: Path, data: Any) -> Adapter:
    adapter = detect_adapter(data)
    if adapter is None:
        raise InputError(f"{_shown(path)}: not a scanner output that obsidray knows. {RESCAN_HINT}")
    return adapter


def _check_format(path: Path, data: Any, adapter: Adapter) -> None:
    """Stop when the format the user chose finds nothing in another scanner's file."""
    actual = detect_adapter(data)
    if actual and actual.name != adapter.name:
        raise InputError(f"{_shown(path)}: this is {actual.label}, not {adapter.label}")


def _parse(path: Path, data: Any, adapter: Adapter, intake: Intake) -> list[Finding]:
    intake.skipped.clear()
    intake.scan_dates.clear()
    unusable = f"{_shown(path)}: not valid {adapter.label} output"
    try:
        findings = list(adapter.parse(data, intake))
    except MALFORMED as error:
        raise InputError(f"{unusable} ({reason_of(error)})") from error
    if intake.skipped:
        count, first = len(intake.skipped), intake.skipped[0]
        if not findings:
            raise InputError(f"{unusable} ({first})")
        intake.warnings.append(
            f"{_shown(path)}: skipped {count} record{'s' if count > 1 else ''} that could not be "
            f"read, so failed checks may be missing (first problem: {first})"
        )
    return findings


def _unique(findings: Iterable[Finding]) -> list[Finding]:
    """One finding per ID. When copies disagree, a failure is never hidden by a pass."""
    kept: dict[str, Finding] = {}
    for finding in findings:
        if finding.id not in kept or finding.status is Status.FAIL:
            kept[finding.id] = finding
    return list(kept.values())


def _totals(findings: list[Finding]) -> Totals:
    counts = Counter(finding.status for finding in findings)
    return Totals(
        findings=len(findings),
        passed=counts[Status.PASS],
        failed=counts[Status.FAIL],
        manual=counts[Status.MANUAL],
        license_skipped=counts[Status.NOT_APPLICABLE_LICENSE],
    )
