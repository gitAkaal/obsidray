"""The SEBI, UK, Australia and Singapore packs: loading, clocks, retention and question IDs."""

import pytest

from obsidray.resources import load_packs, load_questions

PACKS = load_packs()
QUESTION_IDS = {question.id for question in load_questions()}


@pytest.mark.parametrize(
    ("pack_id", "region", "hours", "days"),
    [
        ("india_sebi_cscrf", "India", [6, 24, 24], [730]),
        ("uk_cyber", "UK", [72, 72], []),
        ("australia_cyber", "Australia", [12, 72, 72, 72, 336, 720], []),
        ("singapore_cyber", "Singapore", [1, 2, 72, 336, 720], [365]),
    ],
)
def test_region_pack(pack_id, region, hours, days):
    pack = PACKS[pack_id]
    assert pack.region == region
    assert [clock.hours for clock in pack.clocks] == hours
    assert [(rule.days, rule.basis) for rule in pack.retention] == [(day, "rule") for day in days]
    assert {qid for control in pack.controls for qid in control.questions} <= QUESTION_IDS
