"""The HTML report: self-contained, escaped and complete."""

import json
import re

import pytest
from typer.testing import CliRunner

from obsidray import DISCLAIMER
from obsidray.cli import app
from obsidray.resources import load_packs

ATTACK = "<script>alert('x')</script><img src=x onerror=alert(1)>"


def page_for(monkeypatch, folder, *args):
    monkeypatch.chdir(folder)
    result = CliRunner().invoke(app, [*args, "--out", "out"])
    assert result.exit_code == 0, result.output
    return (folder / "out" / "report.html").read_text(encoding="utf-8")


@pytest.fixture
def demo_page(tmp_path, monkeypatch):
    return page_for(monkeypatch, tmp_path, "demo")


def test_page_loads_nothing_from_the_network(demo_page):
    assert demo_page.startswith("<!DOCTYPE html>")
    assert "default-src 'none'" in demo_page
    loaders = re.findall(
        r"<script.*?</script[^>]*>|<link[^>]*>|<img[^>]*>", demo_page, re.DOTALL | re.IGNORECASE
    )
    assert len(loaders) == 3
    assert not re.search(r"https?://", "".join(loaders))
    assert not re.search(r"@import|url\((?!#)", demo_page)


def test_page_has_every_section_and_action(demo_page, tmp_path):
    report = json.loads((tmp_path / "out" / "roadmap.json").read_text(encoding="utf-8"))
    assert demo_page.count('<article class="card"') == len(report["roadmap"])
    for item in report["roadmap"]:
        multiplier = item["breakdown"]["affected_multiplier"]
        assert f"{multiplier:g} ({item['affected_count']:,})" in demo_page
    assert "Failing: Root user has MFA enabled" in demo_page
    assert demo_page.count('<details class="panel pack">') == len(load_packs())
    for text in ("Synthetic data.", "Data quality", "Questionnaire answers", DISCLAIMER):
        assert text in demo_page
    assert "× affected resources ÷ the square root of effort in hours" in demo_page
    links = set(re.findall(r'href="#([^"]+)"', demo_page))
    assert set(re.findall(r'<h2 id="([^"]+)"', demo_page)) <= links
    assert links <= set(re.findall(r' id="([^"]+)"', demo_page))


def test_region_shows_only_the_tables_it_has_rows_for(demo_page):
    section = demo_page.split('id="h-regions"')[1].split("</section>")[0]
    blocks = {block.split("</h3>")[0]: block for block in section.split("<h3>")[1:]}
    assert {
        region: ("Keep logs for" in block, "Clock starts" in block, block.count("<table>"))
        for region, block in blocks.items()
    } == {
        "Global": (True, False, 1),
        "EU": (False, True, 1),
        "India": (True, True, 2),
        "US": (True, True, 2),
        "Australia": (False, True, 1),
        "Singapore": (True, True, 2),
        "UK": (False, True, 1),
    }


def test_scanner_text_is_escaped(tmp_path, monkeypatch):
    row = {
        "platform": "aws",
        "check_id": f'c"{ATTACK}',
        "title": ATTACK,
        "status": "fail",
        "description": ATTACK,
        "remediation": ATTACK,
        "resource_id": ATTACK,
    }
    (tmp_path / "rows.json").write_text(json.dumps([row]), encoding="utf-8")
    page = page_for(monkeypatch, tmp_path, "build", "--input", "rows.json", "--org", f'"{ATTACK}')
    assert "&lt;script&gt;alert(" in page
    assert page.count("<script") == 1
    assert page.count("<img") == 1
    assert "Synthetic data." not in page


def test_page_renders_without_packs_or_failures(tmp_path, monkeypatch):
    row = {"platform": "aws", "check_id": "ok", "title": "Fine", "status": "pass"}
    (tmp_path / "rows.json").write_text(json.dumps([row]), encoding="utf-8")
    page = page_for(monkeypatch, tmp_path, "build", "--input", "rows.json", "--packs", "none")
    assert "No actions:" in page
    assert "No compliance pack was selected." in page
    assert "No question was answered." in page
