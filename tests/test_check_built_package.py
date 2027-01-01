"""The script that CI runs against the built package stays in step with the source tree."""

import asyncio
import importlib.util
import re
from pathlib import Path

from bawbel_mcp import server

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check_built_package.py"


def load_script():
    spec = importlib.util.spec_from_file_location("check_built_package", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_script_expects_exactly_the_registered_tools_and_resources():
    script = load_script()
    tools = sorted(t.name for t in asyncio.run(server.mcp.list_tools()))
    resources = sorted(str(r.uri) for r in asyncio.run(server.mcp.list_resources()))
    assert script.EXPECTED_TOOLS == tools
    assert script.EXPECTED_RESOURCES == resources


def test_a_known_broken_tool_is_a_registered_tool():
    script = load_script()
    assert set(script.KNOWN_BROKEN) <= set(script.EXPECTED_TOOLS)


def test_check_conformance_is_not_on_the_known_broken_list():
    # check_conformance reads the scanner's real output, so the package check must require
    # that it works. On the known-broken list it would be required to fail.
    script = load_script()
    assert "check_conformance" not in script.KNOWN_BROKEN


def test_the_workflow_runs_the_script_from_the_built_wheel():
    text = (ROOT / ".github" / "workflows" / "package.yml").read_text(encoding="utf-8")
    assert "pip wheel" in text
    assert "scripts/check_built_package.py" in text
    assert re.search(r"venv", text)
    # Not run from the source tree: the working directory is the runner's temp directory.
    assert "working-directory" in text and "runner.temp" in text
