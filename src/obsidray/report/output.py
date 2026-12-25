"""Write a file into an output folder."""

from pathlib import Path


def write_output(path: Path, text: str) -> Path:
    """Replace a link at `path` with the file, so a planted link cannot redirect the write."""
    if path.is_symlink():
        path.unlink()
    path.write_text(text, encoding="utf-8", newline="")
    return path
