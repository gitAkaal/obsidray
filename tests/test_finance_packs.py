"""The EU DORA and New York DFS packs."""

import pytest

from obsidray.engine.retention import harmonize
from obsidray.resources import load_packs, load_questions

PACKS = load_packs()


@pytest.mark.parametrize(
    "pack_id, region, hours, days",
    [
        ("eu_dora", "EU", [4, 24, 72, 720], []),
        ("us_nydfs", "US", [72, 24, 720], [1825, 1095, 1825]),
    ],
)
def test_pack_clocks_retention_and_questions(pack_id, region, hours, days):
    pack = PACKS[pack_id]

    assert pack.region == region
    assert [clock.hours for clock in pack.clocks] == hours
    assert [(rule.days, rule.basis) for rule in pack.retention] == [(d, "rule") for d in days]
    asked = {question for control in pack.controls for question in control.questions}
    assert asked <= {question.id for question in load_questions()}


def test_the_longest_nydfs_period_wins_and_dora_sets_none():
    assert harmonize([PACKS["us_nydfs"]]).target_days == 1825
    assert harmonize([PACKS["eu_dora"]]) is None
