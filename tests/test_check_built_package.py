"""The script that CI runs against the built package stays in step with the source tree."""

import ast
import asyncio
import importlib.util
import re
import warnings
from pathlib import Path

import fastmcp
import pytest
from fastmcp import Client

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


# The URI template of a resource template, as each fastmcp generation names it.
URI = "ave://record/{ave_id}"


class NewNameOnly:
    """fastmcp 4 without its bridge for the old name."""

    def __init__(self):
        self.uri_template = URI


class OldNameOnly:
    """fastmcp 3: the MCP SDK names the field uriTemplate."""

    def __init__(self):
        self.uriTemplate = URI  # noqa: N815


class BothNames(NewNameOnly):
    """fastmcp 4 with the bridge: the old name warns, and later fastmcp versions remove it."""

    @property
    def uriTemplate(self):  # noqa: N802
        raise AssertionError("the deprecated name uriTemplate was read")


def test_the_uri_of_a_template_is_read_from_the_new_name():
    assert load_script().template_uri(NewNameOnly()) == URI


def test_the_uri_of_a_template_is_read_from_the_old_name_when_there_is_no_new_one():
    # fastmcp 3 is still allowed by pyproject.toml, and it only has uriTemplate.
    assert load_script().template_uri(OldNameOnly()) == URI


def test_the_old_name_is_not_read_when_the_new_one_exists():
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert load_script().template_uri(BothNames()) == URI


def test_a_template_with_neither_name_is_an_error_not_the_text_none():
    with pytest.raises(AttributeError, match="uriTemplate"):
        load_script().template_uri(object())


def test_the_real_templates_are_read_with_the_bridge_for_the_old_name_switched_off(monkeypatch):
    if hasattr(fastmcp.settings, "mcp_camelcase_compat"):  # fastmcp 4 only
        monkeypatch.setattr(fastmcp.settings, "mcp_camelcase_compat", False)
    script = load_script()

    async def listed():
        async with Client(server.mcp) as client:
            return await client.list_resource_templates()

    templates = asyncio.run(listed())
    assert sorted(script.template_uri(t) for t in templates) == script.EXPECTED_TEMPLATES


def test_the_script_reads_the_old_field_name_only_inside_template_uri():
    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
    readers = set()
    for top in tree.body:
        if any(isinstance(n, ast.Attribute) and n.attr == "uriTemplate" for n in ast.walk(top)):
            readers.add(getattr(top, "name", "<module>"))
    assert readers == {"template_uri"}


def test_run_reads_the_uri_of_each_template_through_template_uri():
    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
    run = next(n for n in tree.body if isinstance(n, ast.AsyncFunctionDef) and n.name == "run")
    names_called = {n.func.id for n in ast.walk(run) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
    assert "template_uri" in names_called
