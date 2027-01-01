# Changelog

All notable changes to bawbel-mcp are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Versioning follows [Semantic Versioning](https://semver.org/).

---

## [Unreleased]

### Changed

- `accept_finding` changes no file. It returns the exact `bawbel accept` command, quoted for
  a shell, for a person to review and run. Before, it wrote the suppression comment into the
  file with the reviewer name taken from the request. The name and the arguments of the tool
  are unchanged. It no longer checks that the file exists where the server runs. A value
  with a control, format or line-separator character (for example a direction override, a
  zero width character or U+2028), a line below 1, or an expiry below 1 day is an error (#36).
- AVE lookups use the AVE API (api.aveproject.org) and fall back to the published AVE
  corpus when it is unavailable; list and stats use the cached corpus. Replies name their
  source. api.piranha.bawbel.io no longer resolves (#20).
- `search_ave` calls the API's `/search?q=` and applies the limit itself; `list_ave` filters
  locally (`component_type` `mcp` matches `mcp_server`). `ave://stats` counts records by
  severity and reports registry scan data as unavailable (#20).
- Endpoints, timeouts, and limits live in `bawbel_mcp/config.py`, overridable from the
  environment and validated. The User-Agent carries the package version (#20).
- Requires `bawbel-scanner>=1.5.1`, the version whose scan output the new result format was
  built and tested against (#34).

### Fixed

- `check_conformance` works with scanner 1.5.1. It returned `Error: Parse error: Extra data` for
  every manifest, because the scanner prints one JSON object with the result under
  `conformance`, and the tool read the output as a list of scan results. It now shows the score
  and grade the scanner reports, the checks that failed and the checks that warn, and counts of
  passed, failed, warned and skipped checks. "Conformant" is the scanner's own answer; when it is
  No, the reply names the REQUIRED checks that failed. An error from the scanner is shown as an
  error, and a reply without a usable score is an error, not a score of 0 (#44).
- A target whose name starts with a dash is read as a file name. The server put the file after
  the options without `--`, so `check_conformance("--registry")` reached the scanner as an option
  and `-manifest.json` was refused with a usage message. The file now follows `--` in every
  scanner call the server makes. The options of these commands write no file: this is a
  correctness fix, with no side effect before it (#44).
- `check_pins` works again with scanner 1.5.1. It ran `bawbel check-pins --format json`, an
  option that command does not have, so every call returned the scanner's usage message. It
  now runs `bawbel check-pins --fail-on-drift` and reads the exit code and the scanner's text
  together. The first line is `NO DRIFT`, `DRIFT DETECTED` or `NO PINS`; anything it does not
  recognize is an `Error:`, never a no-drift answer. Files that are not pinned yet are named as
  not checked. The result no longer says "Clean" (#38).
- AVE JSON responses are no longer cut at the 100 KB scan-content limit, which broke a full
  record list; oversized responses fail with a message (#20).
- The scan tools (`scan_content`, `scan_server_card`, `scan_creds`, `scan_chain`) no longer
  print "Clean: no findings detected." The first line of a result is now the scanner's
  recommendation, `ALLOW`, `REVIEW` or `BLOCK`, followed by its reason, the counts (including
  hidden findings) and the engines that ran and did not run. A scanner error, an empty scan
  result, or a result without a recommendation is never shown as `ALLOW`. `scan_creds` and
  `scan_chain` also run the full scan, because the scanner computes a recommendation only for
  that, and say which rules their findings cover. `scan_server_card` puts the result first and
  the server-card URL after it (#34).

---

## [1.1.0] - 2026-05-23

### Added

**Three new tools**

- `scan_creds`: Credential-focused scan. Delegates to `bawbel creds`, filtering
  results to AVE-2026-00047 (hardcoded credentials) and related rules. Detects API
  keys, tokens, passwords, private keys, and URL-embedded credentials in skill
  file content.

- `scan_chain`: Delegation chain scan. Delegates to `bawbel chain`, filtering
  results to AVE-2026-00048 (unsafe agent delegation) and related rules. Detects
  sub-agent spawning with inherited permissions and missing trust boundaries.

- `accept_finding`: Justified suppression via the MCP server. Calls `bawbel accept`
  to insert a structured suppression comment directly into a skill file. Supports
  `false-positive` (permanent) and `accepted-risk` (with expiry date) types. The
  suppression comment is written into the file so it lives in version control and
  shows up in PR reviews. Expired accepted risks resurface automatically on the
  next scan.

**`no_ignore` parameter**

Added `no_ignore: bool = False` to `scan_content`, `scan_server_card`,
`scan_creds`, and `scan_chain`. When `True`, bypasses all suppression layers
(FP-2, FP-3, inline, justified) and returns every finding. Equivalent to
`bawbel scan --no-ignore`.

**`accepted_findings` in scan output**

`_format_scan_result` now renders the `accepted_findings` block from scan results.
Shows AVE ID, reason, reviewer, expiry date, and a warning if the accepted risk
has expired and the finding has resurfaced.

**`suppressed_findings` count**

Suppressed finding count is now shown in the summary line of every scan result
so callers know when findings are being filtered by the FP pipeline.

### Changed

- `bawbel-scanner` dependency bumped from `>=1.1.1` to `>=1.2.2` to pick up
  the Bug 1/2/3 fixes (unknown profile threshold, `--no-ignore` audit mode repair,
  `risk_score` including toxic flows).

- **Field name correction**: all references to `cvss_ai_score` and `cvss_ai` in
  finding and toxic flow formatting updated to `aivss_score`. PiranhaDB responses
  use `.get("aivss_score", .get("cvss_ai_score"))` fallback for backward compat
  while the API migration completes.

- **Toxic flow formatting**: `aivss_score` (not `cvss_ai`) is now used for the
  AIVSS score displayed next to each toxic flow in scan output.

- `_format_finding` extracted as a standalone helper used by both active and
  suppressed finding rendering. Reduces duplication.

- User-Agent header bumped to `bawbel-mcp/1.1`.

### Fixed

- `check_pins`: missing `try/except` around `subprocess.run` meant a
  `FileNotFoundError` (bawbel not installed) produced an unhandled exception
  instead of a clean error message. Now returns a human-readable error string
  for `FileNotFoundError` and `TimeoutExpired`.

- `list_ave`: query string construction used string concatenation instead of
  `"&".join(params)`, which produced a trailing `&` when no filters were set.

---

## [1.0.1] - 2026-05-07

### Fixed

- Added `<!-- mcp-name: io.github.bawbel/bawbel-mcp -->` marker to README.md
  so the MCP official registry validator can verify PyPI package ownership.
  No functional changes.

---

## [1.0.0] - 2026-05-04

### Added

First public release.

- `scan_content`: scan raw text content for AVE vulnerabilities
- `scan_server_card`: fetch and scan an MCP server-card by URL
- `check_conformance`: score a server manifest against the MCP spec (18 checks, A+ to F)
- `lookup_ave`: get a full AVE record by ID from PiranhaDB
- `search_ave`: search AVE records by keyword
- `list_ave`: list all AVE records with optional severity/category filters
- `check_pins`: detect rug pull drift in a directory of skill files
- `ave://stats` resource: current AVE database statistics
- `ave://record/{ave_id}` resource: full AVE record for a specific ID
- stdio transport (Claude Desktop, Claude Code, Cursor)
- Streamable HTTP transport for remote deployment

---

[Unreleased]: https://github.com/bawbel/bawbel-mcp/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/bawbel/bawbel-mcp/releases/tag/v1.1.0
[1.0.1]: https://github.com/bawbel/bawbel-mcp/releases/tag/v1.0.1
[1.0.0]: https://github.com/bawbel/bawbel-mcp/releases/tag/v1.0.0