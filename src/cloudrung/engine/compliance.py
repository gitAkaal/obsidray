"""Readiness per compliance pack, and the links between controls and roadmap items."""

from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from cloudrung.classify import normalise, word_pattern
from cloudrung.engine.groups import CheckGroup
from cloudrung.engine.scoring import ANSWER_SHARE
from cloudrung.models import (
    Answer,
    AnsweredQuestion,
    Control,
    ControlResult,
    ControlStatus,
    Pack,
    PackResult,
)

PROCESS_PLATFORM = "organisation"
ROADMAP_ANSWERS = (Answer.NO, Answer.PARTIAL)
ASSESSED = (ControlStatus.READY, ControlStatus.PARTIAL, ControlStatus.GAP)


@dataclass(frozen=True)
class ControlEvidence:
    """What the scanners and the questionnaire say about one control of one pack."""

    pack: Pack
    control: Control
    groups: tuple[CheckGroup, ...]
    answers: tuple[AnsweredQuestion, ...]

    @property
    def roadmap_keys(self) -> tuple[str, ...]:
        checks = [group.key for group in self.groups if group.failed]
        return (*checks, *(process_key(a) for a in self.answers if a.answer in ROADMAP_ANSWERS))


def process_key(answered: AnsweredQuestion) -> str:
    return f"{PROCESS_PLATFORM}:{answered.question.id}:{answered.question.area}"


def collect_evidence(
    packs: Iterable[Pack], groups: Sequence[CheckGroup], answers: Sequence[AnsweredQuestion]
) -> list[ControlEvidence]:
    tested = [
        (group, _search_text(group), _tags(group))
        for group in groups
        if group.pass_share is not None
    ]
    return [
        ControlEvidence(
            pack,
            control,
            _matching(control, tested),
            tuple(a for a in answers if a.question.id in control.questions),
        )
        for pack in packs
        for control in pack.controls
    ]


def controls_by_item(evidence: Iterable[ControlEvidence]) -> dict[str, tuple[str, ...]]:
    """Roadmap key -> the `pack:control` labels that fixing it helps."""
    found: dict[str, list[str]] = defaultdict(list)
    for item in evidence:
        for key in item.roadmap_keys:
            found[key].append(f"{item.pack.id}:{item.control.id}")
    return {key: tuple(labels) for key, labels in found.items()}


def assess_packs(evidence: Sequence[ControlEvidence]) -> tuple[PackResult, ...]:
    by_pack: dict[str, list[ControlEvidence]] = defaultdict(list)
    for item in evidence:
        by_pack[item.pack.id].append(item)
    return tuple(_pack_result(items) for items in by_pack.values())


def _pack_result(evidence: list[ControlEvidence]) -> PackResult:
    pack = evidence[0].pack
    controls = tuple(_control_result(item) for item in evidence)
    statuses = [control.status for control in controls if control.status in ASSESSED]
    points = statuses.count(ControlStatus.READY) + statuses.count(ControlStatus.PARTIAL) / 2
    return PackResult(
        **pack.model_dump(include={"id", "name", "region", "version", "reviewed", "summary"}),
        sources=pack.sources,
        readiness=round(points / len(statuses), 2) if statuses else None,
        assessed=len(statuses),
        controls=controls,
    )


def _control_result(item: ControlEvidence) -> ControlResult:
    failing = sum(bool(group.failed) for group in item.groups)
    return ControlResult(
        id=item.control.id,
        title=item.control.title,
        summary=item.control.summary,
        status=_status(item),
        checks_passing=len(item.groups) - failing,
        checks_failing=failing,
        answers={a.question.id: a.answer for a in item.answers},
        roadmap_keys=item.roadmap_keys,
    )


def _status(item: ControlEvidence) -> ControlStatus:
    checks = [0.0 if not g.passed else 0.5 if g.failed else 1.0 for g in item.groups]
    answers = [ANSWER_SHARE[a.answer] for a in item.answers if a.answer in ANSWER_SHARE]
    values = checks + answers
    if not values:
        return ControlStatus.NO_DATA
    if not any(values):
        return ControlStatus.GAP
    if min(values) < 1:
        return ControlStatus.PARTIAL
    checks_missing = bool(item.control.keywords or item.control.tags) and not checks
    answers_missing = len(answers) < len(item.control.questions)
    incomplete = checks_missing or answers_missing
    return ControlStatus.NEEDS_EVIDENCE if incomplete else ControlStatus.READY


def _matching(
    control: Control, tested: list[tuple[CheckGroup, str, set[str]]]
) -> tuple[CheckGroup, ...]:
    wanted = {tag.lower() for tag in control.tags}
    pattern = word_pattern(control.keywords) if control.keywords else None
    return tuple(
        group
        for group, text, tags in tested
        if wanted & tags or (pattern and group.area in control.areas and pattern.search(text))
    )


def _search_text(group: CheckGroup) -> str:
    return normalise(f"{group.check_id} {group.findings[0].title}")


def _tags(group: CheckGroup) -> set[str]:
    return {tag.lower() for finding in group.findings for tag in finding.control_tags}
