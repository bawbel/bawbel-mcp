"""
Bawbel MCP Server

Exposes Bawbel Scanner functionality as MCP tools so any agent
can scan MCP servers, check skill files, score conformance, query
the AVE threat intelligence database, and prepare the command that
records a justified suppression for a person to run.

Tools:
    scan_content        scan raw content or a file path
    scan_server_card    fetch and scan an MCP server-card URL
    scan_creds          credential-focused scan (AVE-2026-00047 and related)
    scan_chain          delegation chain scan (AVE-2026-00048 and related)
    check_conformance   score an MCP server manifest against the spec
    accept_finding      return the command that records a justified suppression
    lookup_ave          get a full AVE record by ID
    search_ave          search AVE records by keyword
    list_ave            list all AVE records with optional filters
    check_pins          detect rug pull drift in a directory

Usage:
    # stdio (Claude Desktop, Claude Code)
    uvx bawbel-mcp

    # Streamable HTTP (remote deployment)
    uvx bawbel-mcp --transport streamable-http --port 8000
"""

import json
import math
import re
import shlex
import subprocess  # nosec B404  # noqa: S404
import tempfile
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Optional

from fastmcp import FastMCP

from bawbel_mcp import ave_source, config

mcp = FastMCP(
    name="Bawbel Scanner",
    instructions=(
        "Security scanner for MCP servers and agentic AI components. "
        "Use scan_server_card before connecting to any MCP server. "
        "Use scan_content to check skill files or system prompts. "
        "Use check_conformance to verify a server follows the MCP spec. "
        "Use accept_finding to get the command that records a justified suppression: it "
        "changes no file, and a person must review the command and run it. "
        "Use lookup_ave or search_ave to query the AVE threat intelligence database."
    ),
)

LIST_LIMIT = 50  # list_ave shows at most this many records
PINS_TIMEOUT_SEC = 30  # check_pins waits this long for `bawbel check-pins`


# ── Helpers ────────────────────────────────────────────────────────────────────


def _run_bawbel(args: list[str], input_file: Optional[str] = None) -> dict:
    """
    Run bawbel CLI and return parsed JSON output.
    Returns error dict on failure.
    """
    cmd = ["bawbel"] + args + ["--format", "json"]
    if input_file is not None:
        # "--" ends the options, so a value that starts with a dash is read as a file name.
        cmd.extend(["--", input_file])

    try:
        result = subprocess.run(  # nosec B603  # noqa: S603
            cmd,
            capture_output=True,
            text=True,
            timeout=60,
        )
        raw = result.stdout.strip()
        if not raw:
            return {
                "error": result.stderr.strip() or "Scanner produced no output",
                "findings": [],
                "toxic_flows": [],
                "risk_score": 0,
            }

        if raw.startswith("{"):
            # `bawbel scan-conformance` prints one JSON object, and `bawbel scan` a list.
            return json.loads(raw)

        start = raw.find("[")
        if start < 0:
            return {"error": raw[:300], "findings": [], "toxic_flows": [], "risk_score": 0}

        results = json.loads(raw[start:])
        if isinstance(results, list) and results and isinstance(results[0], dict):
            return results[0]
        # An empty list is not a scan with no findings: nothing was reported at all.
        return {
            "error": "Scanner returned no result",
            "findings": [],
            "toxic_flows": [],
            "risk_score": 0,
        }

    except subprocess.TimeoutExpired:
        return {"error": "Scan timeout (60s)", "findings": [], "toxic_flows": [], "risk_score": 0}
    except json.JSONDecodeError as e:
        return {"error": f"Parse error: {e}", "findings": [], "toxic_flows": [], "risk_score": 0}
    except FileNotFoundError:
        return {
            "error": (
                "bawbel CLI not found. "
                "Install with: pip install bawbel-scanner"
            ),
            "findings": [],
            "toxic_flows": [],
            "risk_score": 0,
        }


def _fetch_url(url: str) -> tuple[Optional[str], Optional[str]]:
    """Fetch content from a URL. Returns (content, error)."""
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": config.USER_AGENT},
        )
        timeout = config.HTTP_TIMEOUT_SEC
        with urllib.request.urlopen(req, timeout=timeout) as r:  # nosec B310  # noqa: S310
            return r.read(config.MAX_CONTENT_BYTES).decode("utf-8", errors="replace"), None
    except urllib.error.HTTPError as e:
        return None, f"HTTP {e.code}: {e.reason}"
    except urllib.error.URLError as e:
        return None, f"URL error: {e.reason}"
    except Exception as e:  # noqa: BLE001
        return None, str(e)


def _format_finding(f: dict) -> list[str]:
    """Format a single finding into display lines."""
    lines = []
    sev = f.get("severity", "?")
    ave_id = f.get("ave_id", "")
    title = f.get("title", "")
    line_no = f.get("line")
    aivss = f.get("aivss_score", 0)
    owasp_mcp = ", ".join(f.get("owasp_mcp", []))
    engine = f.get("engine", "")
    match = f.get("match", "")

    lines.append(f"[{sev}] {ave_id}  {title}  AIVSS {aivss:.1f}")
    if line_no:
        lines.append(f"  Line {line_no}: {match[:80]}" if match else f"  Line {line_no}")
    if engine:
        lines.append(f"  Engine: {engine}")
    if owasp_mcp:
        lines.append(f"  OWASP MCP: {owasp_mcp}")
    if ave_id:
        lines.append(f"  Details: {config.ave_record_url(ave_id)}")
    return lines


RECOMMENDATIONS = ("ALLOW", "REVIEW", "BLOCK")


def _result_error(result: dict) -> Optional[str]:
    """Why a scan result is an error, or None. An error is never shown as a verdict."""
    if result.get("error"):
        return str(result["error"])
    if result.get("has_error"):
        return "the scanner reported an error for this content"
    return None


def _verdict_lines(result: dict) -> list[str]:
    """The first lines of a scan result: the scanner's recommendation and its reason.

    A missing or unknown recommendation is shown as REVIEW, never as ALLOW.
    """
    raw = result.get("recommendation")
    value = raw.strip().upper() if isinstance(raw, str) else ""
    lines = [value if value in RECOMMENDATIONS else "REVIEW"]
    reason = result.get("recommendation_reason")
    if reason:
        lines.append(f"Reason: {reason}")
    if value not in RECOMMENDATIONS:
        lines.append("The scanner did not return a recommendation, so this result is not an ALLOW.")
    return lines


def _engine_lines(result: dict) -> list[str]:
    """Which engines ran, and which did not with the reason the scanner gives."""
    run = [str(e) for e in result.get("engines_run") or []]
    lines = [f"Engines run: {', '.join(run) if run else 'none reported'}"]
    skipped = [
        f"{d.get('engine', '?')} ({d.get('reason') or 'unknown'})"
        for d in result.get("engines_degraded") or []
        if isinstance(d, dict)
    ]
    if skipped:
        lines.append(f"Engines that did not run: {', '.join(skipped)}")
    return lines


def _format_scan_result(
    result: dict,
    show_suppressed: bool = False,
    scoped: Optional[dict] = None,
    scope: str = "",
) -> str:
    """Format a scan result for the MCP response. The first line is the recommendation.

    result is the output of `bawbel scan`. For a tool that covers only some rules, scoped is
    the output of that narrower command and scope names it: the recommendation and the engines
    come from result (the scanner computes a recommendation only for `bawbel scan`), the
    findings listed come from scoped.
    """
    for r in (result, scoped):
        error = _result_error(r) if r is not None else None
        if error:
            return f"Error: {error}"

    body = scoped if scoped is not None else result
    findings = body.get("findings", [])
    toxic_flows = body.get("toxic_flows", [])
    suppressed = body.get("suppressed_findings", [])
    accepted = body.get("accepted_findings", [])
    risk_score = body.get("risk_score") or 0
    max_severity = body.get("max_severity")

    lines = _verdict_lines(result)

    if scoped is not None:
        whole_sev = result.get("max_severity")
        lines.append(
            f"Scope: the findings below cover {scope} only. "
            "The recommendation above covers the whole content."
        )
        lines.append(
            f"Whole content: {len(result.get('findings', []))} finding(s), "
            f"{len(result.get('toxic_flows', []))} toxic flow(s), "
            f"risk score {(result.get('risk_score') or 0):.1f}/10"
            + (f" ({whole_sev})" if whole_sev else "")
            + ". Use scan_content to list them."
        )

    label = "Risk score of these findings" if scoped is not None else "Risk score"
    lines.append(f"{label}: {risk_score:.1f}/10" + (f"  ({max_severity})" if max_severity else ""))
    lines.append(
        f"Findings: {len(findings)}  "
        f"Toxic flows: {len(toxic_flows)}  "
        f"Hidden findings: {len(suppressed)}  "
        f"Accepted risks: {len(accepted)}"
    )
    lines.extend(_engine_lines(result))
    if suppressed and not show_suppressed:
        lines.append("Call again with no_ignore=True to list the hidden findings.")
    lines.append("")

    if findings:
        lines.append("FINDINGS")
        lines.append("-" * 50)
        for f in findings:
            lines.extend(_format_finding(f))
            lines.append("")

    if toxic_flows:
        lines.append("TOXIC FLOWS DETECTED")
        lines.append("-" * 50)
        for flow in toxic_flows:
            title = flow.get("title", "")
            aivss = flow.get("aivss_score", 0)
            chain = flow.get("chain", "")
            ave_ids = ", ".join(flow.get("ave_ids", []))
            owasp_mcp = ", ".join(flow.get("owasp_mcp", []))
            lines.append(f"CRITICAL  {aivss:.1f}  {title}")
            if chain:
                lines.append(f"  Chain: {chain}")
            if ave_ids:
                lines.append(f"  AVEs: {ave_ids}")
            if owasp_mcp:
                lines.append(f"  OWASP MCP: {owasp_mcp}")
            lines.append("")

    if accepted:
        lines.append("ACCEPTED RISKS (justified suppressions active)")
        lines.append("-" * 50)
        for af in accepted:
            ave_id = af.get("ave_id", "")
            reason = af.get("reason", "")
            reviewer = af.get("reviewer", "")
            expires = af.get("expires_at", "")
            is_expired = af.get("is_expired", False)
            expiry_note = " [EXPIRED - finding resurfaced]" if is_expired else (
                f" (expires {expires})" if expires else ""
            )
            lines.append(f"  {ave_id}: {reason} - reviewed by {reviewer}{expiry_note}")
        lines.append("")

    if show_suppressed and suppressed:
        lines.append("HIDDEN FINDINGS")
        lines.append("-" * 50)
        for f in suppressed:
            reason = f.get("suppression_reason", "")
            lines.extend(_format_finding(f))
            if reason:
                lines.append(f"  Hidden: {reason}")
            lines.append("")

    return "\n".join(lines).rstrip("\n")


# ── Tools ──────────────────────────────────────────────────────────────────────


@mcp.tool()
def scan_content(
    content: str,
    label: str = "submitted-content",
    no_ignore: bool = False,
) -> str:
    """
    Scan raw text content for AVE security vulnerabilities.

    Use this to check skill file content, system prompts, MCP tool
    descriptions, or any agentic AI component before using it.

    The first line of the result is the scanner's recommendation: ALLOW,
    REVIEW or BLOCK. Then come the reason, the counts, and the engines that
    ran and did not run. ALLOW means no findings from the engines that ran.
    Findings carry AVE IDs, AIVSS severity scores, OWASP MCP categories, and
    links to remediation guidance. Also detects toxic flows where two
    findings combine into a complete attack chain.

    Args:
        content:   The text content to scan (skill file, system prompt, etc.)
        label:     Optional label for the content in the output
        no_ignore: If True, bypass all suppressions and show every finding
    """
    if not content or not content.strip():
        return "Error: content is empty"

    if len(content.encode("utf-8")) > config.MAX_CONTENT_BYTES:
        return f"Error: content exceeds {config.MAX_CONTENT_BYTES // 1024}KB limit"

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".md", prefix="bawbel_mcp_",
        delete=False, encoding="utf-8",
    ) as f:
        f.write(content)
        tmp_path = f.name

    try:
        args = ["scan"]
        if no_ignore:
            args.append("--no-ignore")
        result = _run_bawbel(args, input_file=tmp_path)
    finally:
        Path(tmp_path).unlink(missing_ok=True)

    return _format_scan_result(result)


@mcp.tool()
def scan_server_card(url: str, no_ignore: bool = False) -> str:
    """
    Fetch and scan an MCP server-card for security vulnerabilities.

    Fetches .well-known/mcp.json from the given server URL and scans
    all tool descriptions, parameter descriptions, and config schemas
    for AVE vulnerabilities before your agent connects.

    This is the primary tool to run before adding any MCP server to
    your configuration. A poisoned server-card injects behavioral
    instructions at the discovery layer, before any tool call is made.

    Args:
        url:       Base URL of the MCP server (e.g. https://api.example.com)
        no_ignore: If True, bypass all suppressions and show every finding
    """
    if not url.startswith(("http://", "https://")):
        return "Error: URL must start with http:// or https://"

    server_card_url = url.rstrip("/") + "/.well-known/mcp.json"
    content, err = _fetch_url(server_card_url)

    if not content:
        content, err = _fetch_url(url)
        if not content:
            return f"Error: Could not fetch server-card from {server_card_url}\n{err}"

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", prefix="bawbel_mcp_ssc_",
        delete=False, encoding="utf-8",
    ) as f:
        f.write(content)
        tmp_path = f.name

    try:
        args = ["scan"]
        if no_ignore:
            args.append("--no-ignore")
        result = _run_bawbel(args, input_file=tmp_path)
    finally:
        Path(tmp_path).unlink(missing_ok=True)

    output = [_format_scan_result(result), "", f"Server-card scan: {server_card_url}"]

    if not _result_error(result):
        output.append("")
        output.append(
            f"Tip: run check_conformance('{url}') to score "
            "this server against the MCP spec."
        )

    return "\n".join(output)


@mcp.tool()
def scan_creds(content: str, no_ignore: bool = False) -> str:
    """
    Credential-focused scan of skill file content.

    Lists findings from AVE-2026-00047 (hardcoded credentials) and related
    rules only. Detects API keys, tokens, passwords, private keys,
    and URL-embedded credentials. The first line is the recommendation of
    the full scan of the same content, because the scanner computes a
    recommendation only for a full scan.

    Use this when you specifically want to check whether a skill file
    contains hardcoded secrets before adding it to your agent config.

    Args:
        content:   The text content to scan
        no_ignore: If True, bypass all suppressions
    """
    if not content or not content.strip():
        return "Error: content is empty"

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".md", prefix="bawbel_mcp_creds_",
        delete=False, encoding="utf-8",
    ) as f:
        f.write(content)
        tmp_path = f.name

    try:
        flags = ["--no-ignore"] if no_ignore else []
        scoped = _run_bawbel(["creds"] + flags, input_file=tmp_path)
        full = _run_bawbel(["scan"] + flags, input_file=tmp_path)
    finally:
        Path(tmp_path).unlink(missing_ok=True)

    return _format_scan_result(full, scoped=scoped, scope="credential rules")


@mcp.tool()
def scan_chain(content: str, no_ignore: bool = False) -> str:
    """
    Delegation chain scan of skill file content.

    Lists findings from AVE-2026-00048 (unsafe agent delegation) and related
    rules only. Detects sub-agent spawning with inherited permissions and
    missing trust boundaries. The first line is the recommendation of the
    full scan of the same content, because the scanner computes a
    recommendation only for a full scan.

    Use this when evaluating a skill that spawns sub-agents or
    delegates tasks to other agents.

    Args:
        content:   The text content to scan
        no_ignore: If True, bypass all suppressions
    """
    if not content or not content.strip():
        return "Error: content is empty"

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".md", prefix="bawbel_mcp_chain_",
        delete=False, encoding="utf-8",
    ) as f:
        f.write(content)
        tmp_path = f.name

    try:
        flags = ["--no-ignore"] if no_ignore else []
        scoped = _run_bawbel(["chain"] + flags, input_file=tmp_path)
        full = _run_bawbel(["scan"] + flags, input_file=tmp_path)
    finally:
        Path(tmp_path).unlink(missing_ok=True)

    return _format_scan_result(full, scoped=scoped, scope="delegation chain rules")


# Unicode categories that change what a person reads or where a line ends: control characters
# (Cc), format characters such as direction marks and zero width characters (Cf), and line and
# paragraph separators (Zl, Zp).
_HIDDEN_TEXT_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp"})


@mcp.tool()
def accept_finding(
    ave_id: str,
    file_path: str,
    line: int,
    reason: str,
    reviewer: str,
    acceptance_type: str = "false-positive",
    expires_days: Optional[int] = None,
) -> str:
    """
    Return the command that records a justified suppression for a finding.

    This tool changes no file. It returns the exact `bawbel accept` command,
    quoted for a shell, and a person must review it and run it. Recording an
    exception is a decision for a person: do not run the command on their
    behalf.

    When a person runs the command, it inserts a structured comment into the
    skill file that marks the finding as a false positive or an accepted risk,
    with the reason, the reviewer, and an optional expiry date. The comment
    lives in version control and shows up in PR reviews. Accepted risks with an
    expiry date resurface as findings on the first scan after that date.

    Args:
        ave_id:          AVE ID of the finding (e.g. AVE-2026-00001)
        file_path:       Path to the skill file, as the person who runs the command sees it
        line:            Line number of the finding
        reason:          Why this finding is a false positive or accepted risk
        reviewer:        Name to put in the command. The person who runs it should check it;
                         without --reviewer the scanner uses their git user name
        acceptance_type: "false-positive" (permanent) or "accepted-risk" (with expiry)
        expires_days:    Days until the accepted risk expires (required for accepted-risk)
    """
    if acceptance_type not in ("false-positive", "accepted-risk"):
        return "Error: acceptance_type must be 'false-positive' or 'accepted-risk'"

    if acceptance_type == "accepted-risk" and expires_days is None:
        return "Error: expires_days is required for accepted-risk type"

    if expires_days is not None and expires_days < 1:
        return "Error: expires_days must be 1 or more"

    if line < 1:
        return "Error: line must be 1 or more"

    for name, value in (
        ("ave_id", ave_id),
        ("file_path", file_path),
        ("reason", reason),
        ("reviewer", reviewer),
    ):
        if not value or not value.strip():
            return f"Error: {name} is empty"
        # What the person reads must be what runs: no character that hides text or moves a line.
        if any(unicodedata.category(ch) in _HIDDEN_TEXT_CATEGORIES for ch in value):
            return f"Error: {name} contains a control or invisible character"

    argv = [
        "bawbel", "accept",
        "--line", str(line),
        "--reason", reason,
        "--reviewer", reviewer,
        "--type", acceptance_type,
    ]  # fmt: skip
    if expires_days is not None:
        argv.extend(["--expires", f"{expires_days}d"])
    # "--" ends the options, so a value that starts with a dash is read as a value.
    argv.extend(["--", ave_id, file_path])

    lines = [
        "No file was changed. A person must review this command and run it in the repository "
        "that holds the file:",
        "",
        shlex.join(argv),
        "",
        f"Finding: {ave_id}, line {line} of {file_path}",
        f"Type: {acceptance_type}",
        f"Reviewer in the command: {reviewer}. It is taken from the request, so check it. "
        "Without --reviewer the scanner uses the git user name of the person who runs it.",
    ]
    if expires_days is not None:
        lines.append(f"Expires: {expires_days} days after the command is run")
    lines.append(
        "After running it, review the change and commit it so the exception is tracked in "
        "version control."
    )
    return "\n".join(lines)


@mcp.tool()
def check_conformance(url_or_path: str) -> str:
    """
    Score an MCP server manifest against the MCP specification.

    Runs 18 checks across 3 tiers (REQUIRED, RECOMMENDED, BEST PRACTICE)
    and returns a grade from A+ to F. A server is conformant when all
    REQUIRED checks pass.

    Accepts:
        - A local file path to a server.json manifest
        - A server base URL (fetches .well-known/mcp.json automatically)

    Args:
        url_or_path: Local path to server.json OR base URL of MCP server
    """
    result = _run_bawbel(["scan-conformance"], input_file=url_or_path)

    if result.get("error"):
        return f"Error: {result['error']}"

    conformance = _conformance_of(result)
    if conformance is None:
        return "Error: the scanner returned a conformance result in an unexpected form"

    items = conformance["results"]
    by_status = {s: [i for i in items if i.get("status") == s] for s in CONFORMANCE_STATUSES}
    other = [i for i in items if i.get("status") not in CONFORMANCE_STATUSES]
    failed_required = [
        str(i.get("check_id", "")) for i in by_status["fail"] if i.get("category") == "REQUIRED"
    ]

    if conformance["is_conformant"]:
        verdict = "Yes"
    elif failed_required:
        verdict = f"No (REQUIRED checks failed: {', '.join(failed_required)})"
    else:
        verdict = "No"

    lines = [
        f"Conformance score: {conformance['score']:g}/100  Grade: {conformance['grade']}",
        f"Conformant: {verdict}",
        "",
    ]
    for heading, status in (("FAILED", "fail"), ("WARNED", "warn")):
        if by_status[status]:
            lines.append(f"{heading} ({len(by_status[status])}):")
            for i in by_status[status]:
                category, check_id, message = (
                    i.get("category", ""),
                    i.get("check_id", ""),
                    i.get("message", ""),
                )
                lines.append(f"  [{category}] {check_id}: {message}")
            lines.append("")

    counts = (
        f"Passed: {len(by_status['pass'])}  Failed: {len(by_status['fail'])}  "
        f"Warned: {len(by_status['warn'])}  Skipped: {len(by_status['skip'])}"
    )
    if other:
        counts += f"  Other: {len(other)}"
    lines.append(counts)

    return "\n".join(lines)


CONFORMANCE_STATUSES = ("pass", "fail", "warn", "skip")


def _conformance_of(result: dict) -> Optional[dict]:
    """The "conformance" object of a scan-conformance reply, or None when it cannot be used.

    A score is shown only when the scanner reported one: a missing or malformed field is an error,
    not a score of 0.
    """
    conformance = result.get("conformance")
    if not isinstance(conformance, dict):
        return None
    score = conformance.get("score")
    if isinstance(score, bool) or not isinstance(score, (int, float)) or not math.isfinite(score):
        return None
    grade = conformance.get("grade")
    if not isinstance(grade, str) or not grade:
        return None
    if not isinstance(conformance.get("is_conformant"), bool):
        return None
    items = conformance.get("results")
    if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
        return None
    return conformance


def _source_line(res) -> str:
    """Where the data came from, and why, when it was a fallback."""
    if res.note:
        return f"Source: {res.source} (fallback: {res.note})"
    return f"Source: {res.source}"


def _record_summary(r: dict) -> list[str]:
    """One record as a list entry."""
    ave_id = r.get("ave_id", "")
    aivss = r.get("aivss_score", r.get("cvss_ai_score", 0))
    lines = [f"[{r.get('severity', '')} AIVSS {aivss}] {ave_id}  {r.get('title', '')}"]
    owasp_mcp = ", ".join(r.get("owasp_mcp") or [])
    if owasp_mcp:
        lines.append(f"  OWASP MCP: {owasp_mcp}")
    return lines


@mcp.tool()
def lookup_ave(ave_id: str) -> str:
    """
    Get the full AVE record for a specific vulnerability ID.

    Returns the complete record including title, description, AIVSS score,
    behavioral fingerprint, indicators of compromise, OWASP mapping,
    and remediation steps.

    Args:
        ave_id: AVE ID in the format AVE-2026-NNNNN (e.g. AVE-2026-00001)
    """
    ave_id = ave_id.strip().upper()
    if not ave_id.startswith("AVE-"):
        return "Error: AVE ID must be in the format AVE-2026-NNNNN"

    res = ave_source.SOURCE.record(ave_id)
    if res.error:
        return f"Error: {res.error}"
    data = res.data

    aivss = data.get("aivss_score", data.get("cvss_ai_score", ""))

    lines = [
        f"{data.get('ave_id', '')}  {data.get('title', '')}",
        f"Severity:     {data.get('severity', '')}  AIVSS {aivss}",
        f"Attack class: {data.get('attack_class', '')}",
        f"Component:    {data.get('component_type', '')}",
        f"Status:       {data.get('status', '')}",
        "",
        "Description:",
        f"  {data.get('description', '')}",
        "",
        "Behavioral fingerprint:",
        f"  {data.get('behavioral_fingerprint', '')}",
        "",
    ]

    owasp = data.get("owasp_asi") or data.get("owasp_mapping") or []
    owasp_mcp = data.get("owasp_mcp") or []
    if owasp:
        lines.append(f"OWASP ASI:  {', '.join(owasp)}")
    if owasp_mcp:
        lines.append(f"OWASP MCP:  {', '.join(owasp_mcp)}")

    remediation = data.get("remediation", "")
    if remediation:
        lines.append("")
        lines.append("Remediation:")
        lines.append(f"  {remediation}")

    iocs = data.get("indicators_of_compromise") or []
    if iocs:
        lines.append("")
        lines.append("Indicators of compromise:")
        for ioc in iocs:
            lines.append(f"  - {ioc}")

    lines.append("")
    lines.append(f"Full record: {config.ave_record_url(ave_id)}")
    lines.append(_source_line(res))

    return "\n".join(lines)


@mcp.tool()
def search_ave(query: str, limit: int = 10) -> str:
    """
    Search AVE records by keyword.

    Searches across AVE ID, title, attack class, description, and
    behavioral fingerprint. Returns matching records with severity,
    AIVSS score, and a link to the full record.

    Args:
        query: Search term (e.g. "tool poisoning", "credential", "MCP01")
        limit: Maximum number of results (default 10, max 20)
    """
    query = query.strip()
    if not query:
        return "Error: query must not be empty"
    limit = max(1, min(limit, 20))

    res = ave_source.SOURCE.search(query)
    if res.error:
        return f"Error: {res.error}"

    records = res.data
    if not records:
        return f"No AVE records found for query: {query}\n{_source_line(res)}"

    shown = records[:limit]
    lines = [f"Found {len(records)} record(s) for '{query}' (showing {len(shown)})", ""]
    for r in shown:
        lines.extend(_record_summary(r))
        lines.append(f"  {config.ave_record_url(r.get('ave_id', ''))}")
        lines.append("")
    lines.append(_source_line(res))

    return "\n".join(lines)


@mcp.tool()
def list_ave(
    severity: Optional[str] = None,
    component_type: Optional[str] = None,
    owasp_mcp: Optional[str] = None,
) -> str:
    """
    List AVE records with optional filters.

    Use this to browse the full AVE database or filter by severity,
    component type, or OWASP MCP category.

    Args:
        severity:       Filter by CRITICAL, HIGH, MEDIUM, or LOW
        component_type: Filter by component type, e.g. skill, mcp (matches mcp_server),
                        agent, tool
        owasp_mcp:      Filter by OWASP MCP category (e.g. MCP03, MCP05)
    """
    res = ave_source.SOURCE.records()
    if res.error:
        return f"Error: {res.error}"

    records = res.data
    if severity:
        records = [r for r in records if str(r.get("severity", "")).upper() == severity.upper()]
    if component_type:
        records = [
            r for r in records if ave_source.matches_component(r.get("component_type"), component_type)
        ]
    if owasp_mcp:
        records = [r for r in records if owasp_mcp.upper() in (r.get("owasp_mcp") or [])]

    if not records:
        return f"No AVE records found with the given filters.\n{_source_line(res)}"

    shown = records[:LIST_LIMIT]
    lines = [f"Showing {len(shown)} of {len(records)} AVE records", ""]
    for r in shown:
        lines.extend(_record_summary(r))

    lines.append("")
    lines.append(f"Full database: {config.AVE_PROJECT_URL}")
    lines.append(_source_line(res))

    return "\n".join(lines)


# `bawbel check-pins` has no machine-readable output, so check_pins reads its exit code and its
# text together. A result that does not match one of these three is an error, never a no-drift answer.
_PINS_NO_DRIFT = re.compile(r"All (\d+) pinned file\(s\) match their pins.*no drift detected")
_PINS_DRIFT = re.compile(r"(\d+) file\(s\) have drifted from their pins")
_PINS_NO_FILE = "No .bawbel-pins.json found"
# The corners and sides of the scanner's advice box. Not the horizontal rule of its table.
_BOX_CHARS = "\u256d\u256e\u2570\u256f\u2502"


def _pins_unpinned_note(stdout: str) -> list[str]:
    """The scanner's note about files that are not pinned yet. Those files were not checked."""
    lines = stdout.splitlines()
    for i, line in enumerate(lines):
        if "not yet pinned" in line:
            note = [line.strip()]
            for following in lines[i + 1 :]:
                if not following.strip() or not following[0].isspace():
                    break
                note.append(following.rstrip())
            return note + ["Those files were not checked."]
    return []


def _pins_drift_section(stdout: str) -> list[str]:
    """The scanner's text after the drift line, up to its advice box."""
    section: list[str] = []
    started = False
    for line in stdout.splitlines():
        if not started:
            started = "have drifted from their pins" in line
            continue
        if line.strip()[:1] in tuple(_BOX_CHARS) or "What to do" in line:
            break
        section.append(line.rstrip())
    while section and not section[-1].strip():
        section.pop()
    return section


def _pins_error(returncode: int, stdout: str, stderr: str) -> str:
    err_lines = [line for line in stderr.strip().splitlines() if line.strip()]
    if err_lines and err_lines[-1].startswith("Error:"):
        return err_lines[-1]
    detail = (stderr.strip() or stdout.strip())[-400:]
    if not detail:
        return f"Error: bawbel check-pins exited with {returncode} and printed nothing"
    return (
        f"Error: bawbel check-pins exited with {returncode} and printed text "
        f"this tool does not recognize: {detail}"
    )


@mcp.tool()
def check_pins(path: str = ".") -> str:
    """
    Check a directory for skill file rug pull drift.

    Compares current SHA-256 hashes of skill files against the pins
    stored in .bawbel-pins.json. Reports any files that changed after
    the last audit.

    The first line of the result is NO DRIFT, DRIFT DETECTED, NO PINS or
    Error. Files that are not pinned yet are not checked, and the result
    says so. A result this tool does not recognize is an Error, never NO DRIFT.

    Run bawbel pin <path> from the CLI to create the initial pin file.

    Args:
        path: Directory to check (default: current directory)
    """
    try:
        result = subprocess.run(  # nosec B603  # noqa: S603
            # "--" ends the options, so a path that starts with a dash is read as a path.
            ["bawbel", "check-pins", "--fail-on-drift", "--", path],
            capture_output=True,
            text=True,
            timeout=PINS_TIMEOUT_SEC,
        )
    except subprocess.TimeoutExpired:
        return "Error: pin check timed out"
    except FileNotFoundError:
        return "Error: bawbel CLI not found. Install with: pip install bawbel-scanner"

    code, out, err = result.returncode, result.stdout, result.stderr

    no_drift = _PINS_NO_DRIFT.search(out)
    if code == 0 and no_drift:
        return "\n".join(
            [f"NO DRIFT: all {no_drift.group(1)} pinned files match their pins."]
            + _pins_unpinned_note(out)
        )

    drifted = _PINS_DRIFT.search(out)
    if code == 2 and drifted:
        lines = [f"DRIFT DETECTED: {drifted.group(1)} pinned file(s) changed after they were pinned."]
        lines.extend(_pins_drift_section(out))
        lines.extend(_pins_unpinned_note(out))
        lines.append(
            "Review the changed files, for example with git diff or 'bawbel report <file>'. "
            "After the review, a person can record the new state of a file with "
            "'bawbel pin --update <file>'."
        )
        return "\n".join(lines)

    if code == 1 and _PINS_NO_FILE in out:
        lines = [
            f"NO PINS: no .bawbel-pins.json found in {path}. Nothing was checked.",
            "To create the pins, a person runs 'bawbel pin <path>' from the CLI.",
        ]
        if err.strip():
            lines.append(f"Scanner warning: {err.strip()[-400:]}")
        return "\n".join(lines)

    return _pins_error(code, out, err)


# ── Resources ──────────────────────────────────────────────────────────────────


@mcp.resource("ave://stats")
def ave_stats() -> str:
    """AVE record counts by severity, from the published AVE corpus."""
    res = ave_source.SOURCE.records()
    if res.error:
        return f"Error: {res.error}"

    by_sev: dict[str, int] = {}
    for r in res.data:
        sev = str(r.get("severity", "UNKNOWN")).upper()
        by_sev[sev] = by_sev.get(sev, 0) + 1

    return "\n".join(
        [
            f"AVE Records: {len(res.data)}",
            f"  CRITICAL: {by_sev.get('CRITICAL', 0)}",
            f"  HIGH:     {by_sev.get('HIGH', 0)}",
            f"  MEDIUM:   {by_sev.get('MEDIUM', 0)}",
            f"  LOW:      {by_sev.get('LOW', 0)}",
            "",
            "Registry scan data: unavailable: PiranhaDB is offline",
            "",
            f"AVE Standard: {config.AVE_PROJECT_URL}",
            _source_line(res),
        ]
    )


@mcp.resource("ave://record/{ave_id}")
def ave_record(ave_id: str) -> str:
    """Full AVE record for a specific vulnerability ID."""
    return lookup_ave(ave_id)


# ── Entry point ────────────────────────────────────────────────────────────────


def main():
    mcp.run()


if __name__ == "__main__":
    main()