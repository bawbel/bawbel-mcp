"""Files in the repository root are named so that a script which does not quote paths still works."""

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_no_file_in_the_repository_root_has_whitespace_in_its_name():
    names = sorted(p.name for p in ROOT.iterdir() if any(ch.isspace() for ch in p.name))
    assert names == []
