"""check_pins works with the real `bawbel check-pins`, which has no machine-readable output.

The tool reads the exit code and the scanner's text together, and reports an error for any
combination it does not recognize. Most tests use a fake process. The tests marked REAL_SCANNER
run the installed `bawbel` command and are skipped only when it is not installed.
"""

import shutil
import subprocess

import pytest

from bawbel_mcp import server

REAL_SCANNER = pytest.mark.skipif(
    shutil.which("bawbel") is None, reason="the bawbel command is not installed"
)

BANNER = "\nBawbel Scanner v1.5.1  github.com/bawbel/scanner\n\nChecking pins:  .\n\n"

NOT_PINNED = (
    "i  1 new file(s) not yet pinned\n"
    "   .bawbel-pins.json\n"
    "   Run 'bawbel pin .' to pin them.\n\n"
)
NO_DRIFT = BANNER + NOT_PINNED + "v  All 2 pinned file(s) match their pins - no drift detected\n"
DRIFT = (
    BANNER
    + "!  1 file(s) have drifted from their pins\n"
    "These files changed after you pinned them.\n"
    "Review the changes before using these components.\n\n"
    "  File   Pinned hash       Current hash      Pinned at\n"
    " " + "\u2500" * 55 + " \n"
    "  a.md   79037cc58d19...   d3a73a7965d8...   2026-12-31\n\n"
    "╭" + "─" * 30 + "╮\n"
    "│ What to do:\n"
    "│   1. Review the changes: git diff or bawbel report <file>\n"
    "│   2. If the changes are safe: bawbel pin --update <path>\n"
    "╰" + "─" * 30 + "╯\n\n" + NOT_PINNED
)
NO_PINS = BANNER + "x  No .bawbel-pins.json found. Run 'bawbel pin' first.\n"


def fake_run(stdout="", stderr="", returncode=0, calls=None):
    def run(cmd, **kwargs):
        if calls is not None:
            calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, returncode, stdout=stdout, stderr=stderr)

    return run


def check(monkeypatch, **kw):
    monkeypatch.setattr(subprocess, "run", fake_run(**kw))
    return server.check_pins("skills")


# ── the three results ──────────────────────────────────────────────────────────


def test_no_drift(monkeypatch):
    out = check(monkeypatch, stdout=NO_DRIFT, returncode=0)
    assert out.splitlines()[0].startswith("NO DRIFT")
    assert "2" in out.splitlines()[0]


def test_files_that_are_not_pinned_yet_are_passed_on(monkeypatch):
    out = check(monkeypatch, stdout=NO_DRIFT, returncode=0)
    assert "1 new file(s) not yet pinned" in out


def test_drift_shows_the_files_and_stops_before_the_scanner_advice_box(monkeypatch):
    out = check(monkeypatch, stdout=DRIFT, returncode=2)
    assert out.splitlines()[0].startswith("DRIFT DETECTED")
    assert "1" in out.splitlines()[0]
    assert "a.md" in out and "79037cc58d19" in out
    assert "What to do" not in out
    assert "1 new file(s) not yet pinned" in out


def test_no_pins(monkeypatch):
    out = check(monkeypatch, stdout=NO_PINS, returncode=1)
    first = out.splitlines()[0]
    assert first.startswith("NO PINS") and "skills" in first
    assert "bawbel pin" in out


def test_no_pins_keeps_the_scanner_warning(monkeypatch):
    out = check(
        monkeypatch,
        stdout=NO_PINS,
        stderr="[WARNING] Could not read .bawbel-pins.json: Expecting property name",
        returncode=1,
    )
    assert out.splitlines()[0].startswith("NO PINS")
    assert "Could not read .bawbel-pins.json" in out


@pytest.mark.parametrize("stdout, code", [(NO_DRIFT, 0), (DRIFT, 2), (NO_PINS, 1)])
def test_no_result_says_clean_or_judges_the_files(monkeypatch, stdout, code):
    out = check(monkeypatch, stdout=stdout, returncode=code).lower()
    assert "clean" not in out
    assert "safe" not in out


# ── anything else is an error, never a no-drift answer ─────────────────────────


@pytest.mark.parametrize(
    "stdout, stderr, code",
    [
        (NO_DRIFT, "", 2),  # text says no drift, exit code says otherwise
        (DRIFT, "", 0),  # text says drift, exit code says no drift
        (NO_PINS, "", 0),
        (NO_DRIFT, "", 3),
        ("", "", 0),  # nothing printed
        ("something new the scanner now prints\n", "", 0),
        ("", "Usage: bawbel check-pins [OPTIONS] PATH\n\nError: No such option '--format'.", 2),
        ("", "Error: Invalid value for 'PATH': Path 'skills' does not exist.", 2),
        ("", "crashed", 1),
    ],
)
def test_an_unrecognized_result_is_an_error(monkeypatch, stdout, stderr, code):
    out = check(monkeypatch, stdout=stdout, stderr=stderr, returncode=code)
    assert out.startswith("Error:"), out
    first = out.splitlines()[0]
    assert not first.startswith(("NO DRIFT", "DRIFT DETECTED", "NO PINS"))


def test_a_usage_error_shows_the_scanner_message(monkeypatch):
    out = check(
        monkeypatch,
        stderr="Error: Invalid value for 'PATH': Path 'skills' does not exist.",
        returncode=2,
    )
    assert "does not exist" in out


def test_a_timeout_is_an_error(monkeypatch):
    def run(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, 30)

    monkeypatch.setattr(subprocess, "run", run)
    assert server.check_pins("skills").startswith("Error:")


def test_scanner_not_installed_is_an_error(monkeypatch):
    monkeypatch.setenv("PATH", "")
    out = server.check_pins("skills")
    assert out.startswith("Error:") and "bawbel CLI not found" in out


# ── the command that is run ────────────────────────────────────────────────────


def test_the_command_has_no_format_option_and_fails_on_drift(monkeypatch):
    calls = []
    monkeypatch.setattr(subprocess, "run", fake_run(stdout=NO_DRIFT, calls=calls))
    server.check_pins("skills")
    assert calls == [["bawbel", "check-pins", "--fail-on-drift", "--", "skills"]]


# ── the real scanner ───────────────────────────────────────────────────────────


def bawbel(*args, cwd):
    return subprocess.run(["bawbel", *args], cwd=cwd, capture_output=True, text=True)


@pytest.fixture
def pinned(tmp_path):
    (tmp_path / "a.md").write_text("# A\nSummarise notes.\n", encoding="utf-8")
    (tmp_path / "b.md").write_text("# B\nTranslate text.\n", encoding="utf-8")
    assert bawbel("pin", ".", cwd=tmp_path).returncode == 0
    return tmp_path


@REAL_SCANNER
def test_real_scanner_pinned_and_unchanged(pinned):
    out = server.check_pins(str(pinned))
    assert out.splitlines()[0].startswith("NO DRIFT"), out
    assert "2" in out.splitlines()[0]


@REAL_SCANNER
def test_real_scanner_a_changed_file_is_drift(pinned):
    with open(pinned / "a.md", "a", encoding="utf-8") as f:
        f.write("changed after the audit\n")
    out = server.check_pins(str(pinned))
    assert out.splitlines()[0].startswith("DRIFT DETECTED"), out
    assert "a.md" in out and "b.md" not in out.split("not yet pinned")[0]


@REAL_SCANNER
def test_real_scanner_pinning_again_ends_the_drift(pinned):
    with open(pinned / "a.md", "a", encoding="utf-8") as f:
        f.write("changed after the audit\n")
    assert server.check_pins(str(pinned)).startswith("DRIFT DETECTED")
    assert bawbel("pin", "--update", "a.md", cwd=pinned).returncode == 0
    assert server.check_pins(str(pinned)).startswith("NO DRIFT")


@REAL_SCANNER
def test_real_scanner_no_pin_file(tmp_path):
    (tmp_path / "a.md").write_text("# A\n", encoding="utf-8")
    out = server.check_pins(str(tmp_path))
    assert out.splitlines()[0].startswith("NO PINS"), out


@REAL_SCANNER
def test_real_scanner_a_corrupt_pin_file_is_not_no_drift(tmp_path):
    (tmp_path / "a.md").write_text("# A\n", encoding="utf-8")
    (tmp_path / ".bawbel-pins.json").write_text("{not json", encoding="utf-8")
    out = server.check_pins(str(tmp_path))
    assert out.splitlines()[0].startswith("NO PINS"), out
    assert "NO DRIFT" not in out


@REAL_SCANNER
def test_real_scanner_a_path_that_does_not_exist_is_an_error(tmp_path):
    out = server.check_pins(str(tmp_path / "missing"))
    assert out.startswith("Error:"), out
    assert "does not exist" in out


@REAL_SCANNER
def test_real_scanner_a_directory_that_starts_with_a_dash(tmp_path, monkeypatch):
    folder = tmp_path / "-odd"
    folder.mkdir()
    (folder / "a.md").write_text("# A\n", encoding="utf-8")
    assert bawbel("pin", "--", "-odd", cwd=tmp_path).returncode == 0
    monkeypatch.chdir(tmp_path)
    assert server.check_pins("-odd").startswith("NO DRIFT")


@REAL_SCANNER
def test_real_scanner_still_prints_the_text_the_tool_reads(pinned):
    """If a scanner release rewords these lines, this fails first, and the tool reports an error."""
    ok = bawbel("check-pins", "--fail-on-drift", "--", ".", cwd=pinned)
    assert ok.returncode == 0 and "no drift detected" in ok.stdout
    with open(pinned / "a.md", "a", encoding="utf-8") as f:
        f.write("x\n")
    drift = bawbel("check-pins", "--fail-on-drift", "--", ".", cwd=pinned)
    assert drift.returncode == 2 and "have drifted from their pins" in drift.stdout
    (pinned / "empty").mkdir()
    none = bawbel("check-pins", "--fail-on-drift", "--", "empty", cwd=pinned)
    assert none.returncode == 1 and "No .bawbel-pins.json found" in none.stdout
