"""No em dash or en dash in any file of this repo (the rule of every redu repo)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import List

ROOT = Path(__file__).resolve().parent.parent
SKIP = {".git", ".venv", "venv", "dist", "build", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
#: En dash (U+2013) and em dash (U+2014), built from their code points so that this file holds neither.
DASH = re.compile("[" + chr(0x2013) + chr(0x2014) + "]")


def files(d: Path) -> List[Path]:
    out: List[Path] = []
    for p in sorted(d.iterdir()):
        if p.name in SKIP or p.name.endswith(".egg-info"):
            continue
        out.extend(files(p) if p.is_dir() else [p])
    return out


def checked() -> List[Path]:
    """Every file of the repo, whatever its name: a list of extensions misses the one file type nobody thought of
    (a Makefile, a .rst, a .sh), which is how an earlier sweep missed three files."""
    return files(ROOT)


def test_no_em_dash_or_en_dash_in_the_repos_own_files() -> None:
    # read as bytes, so that a file that is not UTF-8 text is still searched rather than skipped
    found = [str(p.relative_to(ROOT)) for p in checked() if DASH.search(p.read_bytes().decode("utf-8", "replace"))]
    assert found == []


def test_the_check_finds_a_dash_a_known_positive() -> None:
    assert DASH.search(f"a {chr(0x2014)} b")
    assert DASH.search(f"a {chr(0x2013)} b")
    names = {p.name for p in checked()}
    assert {"README.md", "pyproject.toml", ".gitignore", "test_no_dashes.py", "_flows.py"} <= names
