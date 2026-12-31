"""check_conformance reads the real output of `bawbel scan-conformance`.

The tests marked REAL_SCANNER run the installed `bawbel` command on a manifest, run the same
command again on their own, and compare the reply of the tool with the scanner's JSON for that
input. The other tests replace subprocess.run to feed the tool replies of other shapes.
"""

import http.server
import json
import shutil
import subprocess
import threading

import pytest

from bawbel_mcp import server

REAL_SCANNER = pytest.mark.skipif(
    shutil.which("bawbel") is None, reason="the bawbel command is not installed"
)

TOOL = {
    "name": "echo",
    "description": "Echo text back to the caller",
    "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}},
}
COMPLETE = {
    "name": "io.example/demo",
    "title": "Demo",
    "version": "1.0.0",
    "description": "A demo server that echoes text back to the caller",
    "repository": {"url": "https://github.com/example/demo", "source": "github"},
    "websiteUrl": "https://example.com",
    "packages": [
        {
            "registryType": "pypi",
            "identifier": "demo",
            "version": "1.0.0",
            "transport": {"type": "stdio"},
        }
    ],
    "remotes": [{"type": "streamable-http", "url": "https://example.com/mcp"}],
    "tools": [TOOL],
}
NO_REMOTES = {
    "name": "demo",
    "version": "1.0.0",
    "description": "A demo server",
    "tools": [TOOL],
}
ALMOST_EMPTY = {"name": "x"}


def write(tmp_path, manifest, name="server.json"):
    path = tmp_path / name
    path.write_text(manifest if isinstance(manifest, str) else json.dumps(manifest), "utf-8")
    return str(path)


def scanner_says(target):
    """The exit code and the JSON that the scanner itself gives for this target."""
    proc = subprocess.run(
        ["bawbel", "scan-conformance", "--format", "json", target],
        capture_output=True,
        text=True,
        timeout=120,
    )
    return proc.returncode, json.loads(proc.stdout)


def counts_line(c):
    return f"Passed: {c['passed']}  Failed: {c['failed']}  Warned: {c['warned']}  Skipped: {c['skipped']}"


def item_line(item):
    return f"  [{item['category']}] {item['check_id']}: {item['message']}"


# ── the real scanner ───────────────────────────────────────────────────────────


@REAL_SCANNER
def test_a_complete_manifest_gets_the_score_and_grade_of_the_scanner(tmp_path):
    target = write(tmp_path, COMPLETE)
    code, truth = scanner_says(target)
    c = truth["conformance"]
    assert code == 0 and c["is_conformant"] is True  # what this test relies on

    out = server.check_conformance(target)
    lines = out.splitlines()
    assert lines[0] == f"Conformance score: {c['score']:g}/100  Grade: {c['grade']}"
    assert lines[1] == "Conformant: Yes"
    assert "FAILED" not in out
    assert counts_line(c) in out
    assert not out.startswith("Error")


@REAL_SCANNER
def test_an_incomplete_manifest_lists_the_checks_that_failed(tmp_path):
    target = write(tmp_path, NO_REMOTES)
    _, truth = scanner_says(target)
    c = truth["conformance"]
    failed = [r for r in c["results"] if r["status"] == "fail"]
    assert failed and c["is_conformant"] is False

    out = server.check_conformance(target)
    required = ", ".join(r["check_id"] for r in failed if r["category"] == "REQUIRED")
    assert out.splitlines()[0] == f"Conformance score: {c['score']:g}/100  Grade: {c['grade']}"
    assert out.splitlines()[1] == f"Conformant: No (REQUIRED checks failed: {required})"
    assert f"FAILED ({len(failed)}):" in out
    for item in failed:
        assert item_line(item) in out
    assert counts_line(c) in out


@REAL_SCANNER
def test_the_checks_that_warn_are_listed_and_counted(tmp_path):
    target = write(tmp_path, NO_REMOTES)
    _, truth = scanner_says(target)
    warned = [r for r in truth["conformance"]["results"] if r["status"] == "warn"]
    assert warned

    out = server.check_conformance(target)
    assert f"WARNED ({len(warned)}):" in out
    for item in warned:
        assert item_line(item) in out
    assert f"Warned: {len(warned)}" in out


@REAL_SCANNER
def test_a_manifest_that_fails_many_checks_is_reported_in_full(tmp_path):
    target = write(tmp_path, ALMOST_EMPTY)
    _, truth = scanner_says(target)
    c = truth["conformance"]

    out = server.check_conformance(target)
    assert c["is_conformant"] is False and c["failed"] >= 3
    assert out.splitlines()[0] == f"Conformance score: {c['score']:g}/100  Grade: {c['grade']}"
    for item in c["results"]:
        if item["status"] in ("fail", "warn"):
            assert item_line(item) in out
    assert counts_line(c) in out


@REAL_SCANNER
def test_the_score_is_never_conformant_when_the_scanner_says_it_is_not(tmp_path):
    for manifest in (NO_REMOTES, ALMOST_EMPTY):
        out = server.check_conformance(write(tmp_path, manifest))
        assert "Conformant: Yes" not in out


@REAL_SCANNER
def test_a_file_that_does_not_exist_is_an_error_with_the_message_of_the_scanner(tmp_path):
    target = str(tmp_path / "missing.json")
    code, truth = scanner_says(target)
    assert code == 1 and truth["error"]

    out = server.check_conformance(target)
    assert out == f"Error: {truth['error']}"


@REAL_SCANNER
@pytest.mark.parametrize("content", ["this is not json", ""], ids=["not json", "empty"])
def test_a_file_that_is_not_a_manifest_is_an_error_not_a_score(tmp_path, content):
    target = write(tmp_path, content)
    code, truth = scanner_says(target)
    assert code == 1 and truth["error"]

    out = server.check_conformance(target)
    assert out == f"Error: {truth['error']}"
    assert "Conformance score" not in out


@pytest.fixture
def card_server():
    """A local server that serves COMPLETE at /.well-known/mcp.json."""

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path.startswith("/.well-known/mcp.json"):
                body = json.dumps(COMPLETE).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_error(404)

        def log_message(self, *args):
            pass

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)


@REAL_SCANNER
def test_a_server_url_gives_the_same_reply_as_the_scanner(card_server):
    code, truth = scanner_says(card_server)
    c = truth["conformance"]
    assert code == 0

    out = server.check_conformance(card_server)
    assert out.splitlines()[0] == f"Conformance score: {c['score']:g}/100  Grade: {c['grade']}"
    assert counts_line(c) in out


# ── replies of other shapes, with a replaced subprocess.run ────────────────────


def answer(monkeypatch, stdout="", stderr="", code=0):
    def fake(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, code, stdout=stdout, stderr=stderr)

    monkeypatch.setattr(server.subprocess, "run", fake)


def conformance(**changes):
    body = {
        "score": 80.0,
        "grade": "B",
        "is_conformant": True,
        "passed": 1,
        "failed": 0,
        "warned": 0,
        "skipped": 0,
        "results": [
            {
                "check_id": "has-name",
                "category": "REQUIRED",
                "status": "pass",
                "title": "t",
                "message": "m",
            }
        ],
    }
    body.update(changes)
    return json.dumps({"target": "t", "conformance": body})


def test_a_well_formed_reply_is_shown(monkeypatch):
    answer(monkeypatch, conformance())
    out = server.check_conformance("t")
    assert out.splitlines()[0] == "Conformance score: 80/100  Grade: B"
    assert "Conformant: Yes" in out
    assert "Passed: 1  Failed: 0  Warned: 0  Skipped: 0" in out


def test_a_conformant_reply_with_a_failing_check_that_is_not_required_stays_conformant(monkeypatch):
    item = {"check_id": "c", "category": "RECOMMENDED", "status": "fail", "title": "t", "message": "m"}
    answer(monkeypatch, conformance(failed=1, results=[item]))
    out = server.check_conformance("t")
    assert "Conformant: Yes" in out
    assert "[RECOMMENDED] c: m" in out


def test_a_status_the_tool_does_not_know_is_counted_and_not_dropped(monkeypatch):
    item = {"check_id": "c", "category": "REQUIRED", "status": "later", "title": "t", "message": "m"}
    answer(monkeypatch, conformance(results=[item]))
    out = server.check_conformance("t")
    assert "Other: 1" in out


@pytest.mark.parametrize(
    "stdout",
    [
        "[]",
        '[{"findings": []}]',
        '"text"',
        "{}",
        '{"target": "t"}',
        '{"conformance": []}',
        '{"conformance": {}}',
        conformance(score="high"),
        conformance(score=True),
        conformance(grade=None),
        conformance(is_conformant="yes"),
        conformance(is_conformant=None),
        conformance(results="none"),
        conformance(results=["x"]),
        '{"conformance": {"score": NaN, "grade": "A", "is_conformant": true, "results": []}}',
    ],
    ids=[
        "empty list",
        "scan result",
        "string",
        "empty object",
        "no conformance key",
        "conformance is a list",
        "empty conformance",
        "score is text",
        "score is a bool",
        "grade is null",
        "is_conformant is text",
        "is_conformant is null",
        "results is text",
        "result is text",
        "score is NaN",
    ],
)
def test_a_reply_of_an_unexpected_shape_is_an_error_never_a_score(monkeypatch, stdout):
    answer(monkeypatch, stdout)
    out = server.check_conformance("t")
    assert out.startswith("Error:")
    assert "Conformance score" not in out
    assert "Conformant: Yes" not in out


def test_an_error_object_from_the_scanner_is_shown_as_an_error(monkeypatch):
    answer(monkeypatch, '{"error": "E003: File not found: x.json", "target": "x.json"}', code=1)
    assert server.check_conformance("x.json") == "Error: E003: File not found: x.json"


def test_no_output_is_an_error_with_the_message_of_the_scanner(monkeypatch):
    answer(monkeypatch, "", stderr="something went wrong", code=1)
    assert server.check_conformance("t") == "Error: something went wrong"


def test_no_output_and_no_message_is_still_an_error(monkeypatch):
    answer(monkeypatch, "", code=1)
    assert server.check_conformance("t") == "Error: Scanner produced no output"


def test_a_scanner_that_is_not_installed_is_an_error(monkeypatch):
    def missing(cmd, **kwargs):
        raise FileNotFoundError(cmd[0])

    monkeypatch.setattr(server.subprocess, "run", missing)
    out = server.check_conformance("t")
    assert out.startswith("Error: bawbel CLI not found")


def test_a_scanner_that_runs_too_long_is_an_error(monkeypatch):
    def slow(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, 60)

    monkeypatch.setattr(server.subprocess, "run", slow)
    assert server.check_conformance("t") == "Error: Scan timeout (60s)"


def test_output_that_is_cut_off_is_an_error(monkeypatch):
    answer(monkeypatch, conformance()[:-20])
    out = server.check_conformance("t")
    assert out.startswith("Error:") and "Conformance score" not in out


# ── the other tools still get their lists ──────────────────────────────────────


def test_run_bawbel_still_returns_the_first_result_of_a_list(monkeypatch):
    answer(monkeypatch, '[{"findings": [], "risk_score": 0, "marker": 1}, {"marker": 2}]')
    assert server._run_bawbel(["scan"], input_file="x")["marker"] == 1


def test_run_bawbel_returns_the_object_that_scan_conformance_prints(monkeypatch):
    answer(monkeypatch, '{"target": "t", "conformance": {"score": 1, "results": []}}')
    result = server._run_bawbel(["scan-conformance", "t"])
    assert result["conformance"]["score"] == 1 and "error" not in result


# ── a value that starts with a dash is a file name, not an option ──────────────
# The options of these commands write no file (checked with `bawbel <command> --help`), so this is
# a correctness matter: a target such as "-manifest.json" was read as an option and refused.

DASH_TARGETS = ["-manifest.json", "--registry", "--help", "-", "--fail-below=0"]


def capture_calls(monkeypatch, stdout="[]"):
    calls = []

    def fake(cmd, **kwargs):
        calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")

    monkeypatch.setattr(server.subprocess, "run", fake)
    return calls


@pytest.mark.parametrize("target", DASH_TARGETS)
def test_check_conformance_passes_the_target_after_a_double_dash(monkeypatch, target):
    calls = capture_calls(monkeypatch, conformance())
    server.check_conformance(target)
    assert calls == [["bawbel", "scan-conformance", "--format", "json", "--", target]]


@pytest.mark.parametrize(
    "args",
    [["scan"], ["scan", "--no-ignore"], ["creds"], ["chain", "--no-ignore"]],
    ids=["scan", "scan no-ignore", "creds", "chain no-ignore"],
)
def test_run_bawbel_passes_the_file_after_a_double_dash(monkeypatch, args):
    calls = capture_calls(monkeypatch)
    server._run_bawbel(args, input_file="-note.md")
    assert calls == [["bawbel", *args, "--format", "json", "--", "-note.md"]]


def test_an_empty_target_still_reaches_the_scanner_after_the_double_dash(monkeypatch):
    calls = capture_calls(monkeypatch, '{"error": "E003: File not found: ", "target": ""}')
    out = server.check_conformance("")
    assert calls == [["bawbel", "scan-conformance", "--format", "json", "--", ""]]
    assert out.startswith("Error: E003")


def test_run_bawbel_without_a_file_adds_no_double_dash(monkeypatch):
    calls = capture_calls(monkeypatch)
    server._run_bawbel(["scan"])
    assert calls == [["bawbel", "scan", "--format", "json"]]


@pytest.mark.parametrize("tool", ["scan_content", "scan_creds", "scan_chain", "scan_server_card"])
def test_every_scan_tool_passes_its_temporary_file_after_a_double_dash(monkeypatch, tool):
    calls = capture_calls(monkeypatch)
    monkeypatch.setattr(server, "_fetch_url", lambda url: ('{"name": "x"}', None))
    arg = "https://example.com" if tool == "scan_server_card" else "Summarise the notes."
    getattr(server, tool)(arg)
    assert calls  # a tool may start the scanner more than once; every call must follow the rule
    for cmd in calls:
        assert cmd[-3:-1] == ["json", "--"], cmd
        assert cmd[-1].startswith("/") or cmd[-1][1:3] == ":\\"  # an absolute path made by the server


@REAL_SCANNER
def test_a_manifest_whose_name_starts_with_a_dash_is_scored(tmp_path, monkeypatch):
    path = write(tmp_path, COMPLETE, name="-manifest.json")
    monkeypatch.chdir(tmp_path)
    _, truth = scanner_says(path)  # by its full path, which does not start with a dash
    c = truth["conformance"]

    out = server.check_conformance("-manifest.json")
    assert out.splitlines()[0] == f"Conformance score: {c['score']:g}/100  Grade: {c['grade']}"
    assert not out.startswith("Error")


@REAL_SCANNER
@pytest.mark.parametrize("target", ["--registry", "--help", "--fail-below=0"])
def test_a_target_that_looks_like_an_option_is_a_missing_file_not_an_option(tmp_path, monkeypatch, target):
    monkeypatch.chdir(tmp_path)
    out = server.check_conformance(target)
    assert out == f"Error: E003: File not found: {target}"
    assert "Usage" not in out


@REAL_SCANNER
@pytest.mark.parametrize("command", ["scan", "creds", "chain"])
def test_the_real_scanner_reads_a_file_whose_name_starts_with_a_dash(tmp_path, monkeypatch, command):
    (tmp_path / "-note.md").write_text("# Notes\n\nSummarise the meeting notes.\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    result = server._run_bawbel([command], input_file="-note.md")
    assert "error" not in result, result
    assert result["file_path"].endswith("-note.md")
