import tomllib
from pathlib import Path


def test_sdist_patterns_are_anchored_to_the_root():
    # An unanchored "src" also matches copies such as .claude/worktrees/*/src.
    config = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text("utf-8"))
    include = config["tool"]["hatch"]["build"]["targets"]["sdist"]["include"]
    assert [pattern for pattern in include if not pattern.startswith("/")] == []
