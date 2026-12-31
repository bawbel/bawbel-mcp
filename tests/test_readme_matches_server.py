"""The README and the module docstring describe the server as it is."""

import asyncio
import inspect
import re
from pathlib import Path
from urllib.parse import urlparse

from bawbel_mcp import config, server

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")


def registered_tools():
    return sorted(t.name for t in asyncio.run(server.mcp.list_tools()))


def section(text, heading):
    """The text under a '## heading', up to the next '## ' heading."""
    match = re.search(rf"^## {re.escape(heading)}\n(.*?)(?=^## |\Z)", text, re.S | re.M)
    assert match, f"no '## {heading}' section"
    return match.group(1)


# ── remote mode ────────────────────────────────────────────────────────────────


def test_main_reads_no_arguments():
    """The reason the README must not document command-line options."""
    assert list(inspect.signature(server.main).parameters) == []


def test_the_readme_documents_no_network_mode():
    for flag in ("--transport", "streamable-http", "--port", "--host"):
        assert flag not in README, flag
    assert "Remote deployment" not in README


def test_the_docstring_documents_no_network_mode():
    for flag in ("--transport", "streamable-http", "--port", "Streamable HTTP"):
        assert flag not in server.__doc__, flag


# ── tools, resources and settings ──────────────────────────────────────────────


def test_the_readme_names_exactly_the_registered_tools():
    rows = re.findall(r"^\| `([a-z_]+)` \|", section(README, "Tools"), re.M)
    assert sorted(rows) == registered_tools()


def test_the_docstring_names_exactly_the_registered_tools():
    listed = re.findall(r"^    ([a-z_]+)  +\S", server.__doc__.split("Tools:")[1], re.M)
    assert sorted(listed) == registered_tools()


def test_the_readme_documents_every_environment_variable_of_the_config():
    """The configuration section lists the server's own variables, no more and no fewer.

    Other sections may name variables of the scanner (for example for the LLM stage).
    """
    in_config = set(re.findall(r"\"(BAWBEL_[A-Z_]+)\"", Path(config.__file__).read_text("utf-8")))
    in_readme = set(re.findall(r"`(BAWBEL_[A-Z_]+)`", section(README, "AVE data and configuration")))
    assert in_config and in_config == in_readme


# ── claims that go stale ───────────────────────────────────────────────────────


def test_the_readme_has_no_hard_coded_scanner_version():
    assert not re.search(r"powered_by[^)]*scanner_v?\d", README, re.I)
    assert not re.search(r"scanner[ _-]+v\d+\.\d+", README, re.I)


def test_the_install_paragraph_does_not_promise_the_sandbox_stage():
    block = section(README, "Install")
    assert "Sandbox" not in block or "BAWBEL_SANDBOX_ENABLED" in block
    assert "all detection engines" not in block


def test_links_point_at_their_final_address():
    assert "github.com/bawbel/ave" not in README  # redirects to github.com/aveproject/ave
    urls = re.findall(r"https?://[^\s)`>\"']+", README)
    assert urls and all(u.startswith("https://") for u in urls), [
        u for u in urls if not u.startswith("https://")
    ]


# Hosts the README may link to. A new host is added here on purpose. Examples use a name that is
# reserved for documentation (example.com), never a real domain that somebody else may own.
PROJECT_HOSTS = {
    "api.aveproject.org",
    "badge.fury.io",
    "bawbel.io",
    "github.com",
    "img.shields.io",
    "modelcontextprotocol.io",
    "pypi.org",
    "raw.githubusercontent.com",
}


def test_every_link_goes_to_a_project_host_or_a_reserved_example_domain():
    urls = re.findall(r"https?://[^\s)\]>\"'`]+", README)
    hosts = {urlparse(u.rstrip(".,;:")).hostname for u in urls}
    unknown = {h for h in hosts if h not in PROJECT_HOSTS and not h.endswith("example.com")}
    assert not unknown, unknown


def test_the_readme_says_who_maintains_the_ave_project():
    """AVE is a separate project that the founder of Bawbel also maintains; it is not 'independent'."""
    assert "independent project" not in README
    assert "a separate project, also maintained by the founder of Bawbel" in README
