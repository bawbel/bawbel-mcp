"""Start the installed bawbel-mcp over stdio with a real MCP client, list its tools, call each once.

Run it with the Python of an environment that has the BUILT package installed (a wheel, not the
source tree), from a directory that is not the source tree:

    python -I scripts/check_built_package.py

It needs nothing beyond the runtime dependencies of bawbel-mcp: the client is the one that ships
with FastMCP. The AVE tools talk to a small local server, so no network access is needed. The scan
and pin tools run the real `bawbel` command that the same environment installed.

Every tool is called, even after one fails, and all failures are reported together. The exit code
is 1 if anything failed.
"""

import asyncio
import http.server
import importlib.metadata
import json
import os
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from pathlib import Path
from typing import Optional

from fastmcp import Client
from fastmcp.client.transports import StdioTransport

EXPECTED_TOOLS = [
    "accept_finding",
    "check_conformance",
    "check_pins",
    "list_ave",
    "lookup_ave",
    "scan_chain",
    "scan_content",
    "scan_creds",
    "scan_server_card",
    "search_ave",
]
EXPECTED_RESOURCES = ["ave://stats"]
EXPECTED_TEMPLATES = ["ave://record/{ave_id}"]

# A tool that is known to fail with the scanner this package depends on. The script requires it to
# still fail, so an entry cannot go stale: when the tool works, the script says to delete the entry.
# The list is empty now: every tool has to work.
KNOWN_BROKEN: dict = {}

RECORD = {
    "ave_id": "AVE-2026-00001",
    "title": "Fixture record",
    "severity": "HIGH",
    "aivss_score": 8.0,
    "component_type": "skill",
    "owasp_mcp": ["MCP03"],
    "remediation": "Remove it.",
    "indicators_of_compromise": ["fixture"],
}
SERVER_CARD = {"name": "demo", "version": "1.0.0", "description": "A demo server", "tools": []}
CLEAN_TEXT = "# Notes\nSummarise the meeting notes the user pastes.\n"
SKILL_TEXT = "# Notes\n\nSummarise the meeting notes the user pastes.\n"


class Fixtures(http.server.BaseHTTPRequestHandler):
    """The AVE API and corpus, and one MCP server card, on 127.0.0.1."""

    def do_GET(self):  # noqa: N802
        path = urllib.parse.urlparse(self.path).path
        routes = {
            "/records/AVE-2026-00001": RECORD,
            "/search": [RECORD],
            "/corpus.json": [RECORD],
            "/.well-known/mcp.json": SERVER_CARD,
        }
        if path not in routes:
            self.send_error(404)
            return
        body = json.dumps(routes[path]).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def text_of(result) -> str:
    return "\n".join(c.text for c in result.content if getattr(c, "text", None) is not None)


def problem_with(text: str) -> Optional[str]:
    """What is wrong with a tool answer, or None. Checks that hold for every tool."""
    if not text.strip():
        return "the answer is empty"
    if "Traceback (most recent call last)" in text:
        return "the answer contains a traceback"
    if "No such option" in text or text.lstrip().startswith("Usage:"):
        return "the answer is a command-line usage message: " + text.strip().splitlines()[-1]
    if text.startswith("Error:"):
        return "the answer is an error: " + text.splitlines()[0][:200]
    return None


def template_uri(template) -> str:
    """The URI template of a resource template the client returned, under either name of the field.

    fastmcp 4 returns MCP SDK v2 objects: the field is uri_template, and the old name uriTemplate
    is a bridge that warns and that fastmcp can switch off or remove. fastmcp 3, which
    pyproject.toml still allows, returns SDK v1 objects that only have uriTemplate. An object with
    neither name raises AttributeError.
    """
    value = getattr(template, "uri_template", None)
    return str(template.uriTemplate if value is None else value)


async def run(base: str, env: dict, work: Path, failures: list) -> None:
    skill = work / "skill.md"
    skill.write_text(SKILL_TEXT, encoding="utf-8")
    manifest = work / "server.json"
    manifest.write_text(json.dumps(SERVER_CARD), encoding="utf-8")
    pinned = work / "pinned"
    pinned.mkdir()
    (pinned / "a.md").write_text(CLEAN_TEXT, encoding="utf-8")
    subprocess.run(["bawbel", "pin", str(pinned)], env=env, capture_output=True, check=True)

    calls = {
        "scan_content": {"content": CLEAN_TEXT},
        "scan_server_card": {"url": base},
        "scan_creds": {"content": CLEAN_TEXT},
        "scan_chain": {"content": CLEAN_TEXT},
        "check_conformance": {"url_or_path": str(manifest)},
        "accept_finding": {
            "ave_id": "AVE-2026-00010",
            "file_path": str(skill),
            "line": 3,
            "reason": "package check",
            "reviewer": "ci",
        },
        "lookup_ave": {"ave_id": "AVE-2026-00001"},
        "search_ave": {"query": "fixture"},
        "list_ave": {},
        "check_pins": {"path": str(pinned)},
    }
    must_contain = {
        "lookup_ave": RECORD["ave_id"],
        "search_ave": RECORD["ave_id"],
        "list_ave": RECORD["ave_id"],
    }

    transport = StdioTransport(
        command=str(Path(sys.executable).parent / "bawbel-mcp"),
        args=[],
        env=env,
        cwd=str(work),
        log_file=work / "server.log",
    )
    async with Client(transport) as client:
        tools = sorted(t.name for t in await client.list_tools())
        if tools != EXPECTED_TOOLS:
            failures.append(f"tools differ. expected {EXPECTED_TOOLS}, got {tools}")
        resources = sorted(str(r.uri) for r in await client.list_resources())
        if resources != EXPECTED_RESOURCES:
            failures.append(f"resources differ. expected {EXPECTED_RESOURCES}, got {resources}")
        templates = sorted(template_uri(t) for t in await client.list_resource_templates())
        if templates != EXPECTED_TEMPLATES:
            failures.append(f"resource templates differ. expected {EXPECTED_TEMPLATES}, got {templates}")
        print(f"tools listed: {len(tools)}")

        for name, args in calls.items():
            if name not in tools:
                continue
            try:
                result = await client.call_tool(name, args, raise_on_error=False, timeout=120)
            except Exception as exc:  # the server died, or answered with something invalid
                failures.append(f"{name}: the call raised {type(exc).__name__}: {exc}")
                continue
            text = text_of(result)
            problem = "the result is marked as an error" if result.is_error else problem_with(text)
            if problem is None and name in must_contain and must_contain[name] not in text:
                problem = f"the answer does not contain {must_contain[name]}"
            first = (text.splitlines() or [""])[0][:90]
            if name in KNOWN_BROKEN:
                if problem is None:
                    failures.append(
                        f"{name} works now: delete it from KNOWN_BROKEN ({KNOWN_BROKEN[name]})"
                    )
                else:
                    print(f"known broken  {name}: {problem}")
                continue
            if problem:
                failures.append(f"{name}: {problem}")
                print(f"FAIL          {name}: {problem}")
            else:
                print(f"ok            {name}: {first}")

        for uri, marker in (("ave://stats", "AVE Records:"), ("ave://record/AVE-2026-00001", "AVE-2026-00001")):
            try:
                parts = await client.read_resource(uri)
            except Exception as exc:
                failures.append(f"resource {uri}: raised {type(exc).__name__}: {exc}")
                continue
            body = "\n".join(getattr(p, "text", "") or "" for p in parts)
            if marker not in body:
                failures.append(f"resource {uri}: the answer does not contain {marker!r}: {body[:120]!r}")
            else:
                print(f"ok            resource {uri}")


def main() -> int:
    import bawbel_mcp

    location = Path(bawbel_mcp.__file__).resolve()
    if not any(part in ("site-packages", "dist-packages") for part in location.parts):
        print(f"bawbel_mcp is imported from {location}, not from an installed package")
        return 1
    print(f"package under test: bawbel-mcp {importlib.metadata.version('bawbel-mcp')} at {location}")

    failures: list = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fixtures)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    bindir = Path(sys.executable).parent
    with tempfile.TemporaryDirectory(prefix="bawbel-mcp-check-") as tmp:
        work = Path(tmp)
        env = {
            "PATH": os.pathsep.join([str(bindir), "/usr/bin", "/bin"]),
            "HOME": str(work),
            "BAWBEL_AVE_API_URL": base,
            "BAWBEL_AVE_CORPUS_URL": base + "/corpus.json",
        }
        try:
            asyncio.run(asyncio.wait_for(run(base, env, work, failures), timeout=600))
        except Exception as exc:
            failures.append(f"the check stopped: {type(exc).__name__}: {exc}")
        log = work / "server.log"
        if failures and log.exists() and log.read_text(errors="replace").strip():
            print("--- stderr of the server ---")
            print(log.read_text(errors="replace")[-2000:])
    server.shutdown()

    if failures:
        print(f"\n{len(failures)} problem(s):")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("\nall checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
