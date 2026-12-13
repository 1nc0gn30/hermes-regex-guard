# Hermes Regex Guard (`regex-guard`)

Zero-dependency regex AST structural analyzer, ReDoS catastrophic backtracking detector, safe bounded sample tester, linear-time rewrite advisor, and pre-tool search guard for [Hermes Agent](https://github.com/NousResearch/hermes-agent).

## Features

- **Pure-Python Recursive-Descent Regex AST Parser**: Portable across Python 3.10–3.14 using only the Python standard library (zero third-party pip packages and zero private stdlib internals).
- **ReDoS & Structural Risk Auditor (`regex_guard_audit`)**: Scores patterns from `0` to `100` (`safe`, `low`, `medium`, `high`, `critical`) with estimated worst-case complexity (`O(n)`, `O(n^2)`, `O(2^n)`), detecting:
  - Nested quantifiers (`(a+)+`, `(a*)*`, `([a-z]+){2,}`, `(a+b?)+`, `(a+|b+)+`, `(a{1,50}){1,50}`, `(a?){30}a{30}`)
  - Overlapping alternations inside repetition (`(a|aa)+`, `(\w|[a-z])+`, `(a|ab)*`, case-insensitive `(a|A)+` with `i` / `(?i)`)
  - Adjacent ambiguous unbounded quantifiers (`.*.*=`, `\s+\s+`, `\w+\w+`, case-insensitive `[a-z]+[A-Z]+`)
  - Quantified backreferences (`(\w+)\1+`, `(?<w>\w+)\k<w>+`)
  - Excessive single or nested fixed quantifiers (`a{50000}`, `(a{1000}){1000}`), unanchored leading/trailing wildcards, excessive length, and deep group nesting
  - Flag-aware AST parsing for `i` (ignorecase), `s` (dotall), and `x` (verbose comments/whitespace), including inline `(?i)` / `(?s)` / `(?x)` flags, while keeping real-world linear regexes (HTML5 email, SemVer, UUID, ISO-8601, URL, IPv4) false-positive free
- **AST Explainer & Dialect Portability (`regex_guard_explain`)**: Breaks patterns into structured tokens, capture groups, and compatibility checks across Python `re`, JavaScript `RegExp`, PCRE, and linear-time RE2/Rust engines.
- **Safe Bounded Tester (`regex_guard_test`)**: Evaluates positive, negative, and unlabeled sample inputs (max 50 samples, max 16 KiB per sample) and refuses to execute patterns with `risk_score >= 70`.
- **Linear-Time Rewrite Advisor (`regex_guard_rewrite`)**: Generates validated safer regex rewrites with measured before/after risk scores.
- **Search Tool Guard Hook (`pre_tool_call`)**: Inspects `pattern` / `regex` arguments on search tools (`search_files`, `grep`, `ripgrep`, `find_in_files`) in `off`, `audit` (default), `approve`, or `block` mode (automatically skipping `search_files` with `target="files"` glob searches).
- **In-Session Slash Command**: `/regex-guard [audit <pattern> | explain <pattern> | rewrite <pattern> | mode | help]`.

## Install

```bash
hermes plugins install https://github.com/1nc0gn30/hermes-regex-guard
```

Or validate and install from a local clone:

```bash
hermes plugins validate --install-deps ./hermes-regex-guard
hermes plugins install ./hermes-regex-guard
```

## Tools (`toolset: regex_guard`)

| Tool | Purpose |
| --- | --- |
| `regex_guard_audit` | Static ReDoS risk audit (`risk_score`, `risk_level`, `estimated_complexity`, `findings`). |
| `regex_guard_explain` | Token-level AST breakdown, capture groups, and Python/JS/PCRE/RE2 dialect portability. |
| `regex_guard_test` | Safe bounded matcher against positive/negative/unlabeled samples (refuses `risk_score >= 70`). |
| `regex_guard_rewrite` | Concrete linear-time rewrite candidates with measured before/after risk scores. |

## Hook & Slash Command

- **Hook (`pre_tool_call`)**: Watches `pattern`, `regex`, `regexp`, `query_regex`, and `search_pattern` parameters on search tools (`search_files`, `grep`, `ripgrep`, `find_in_files`, `grep_search`, `rg`, `search_code`, `code_search`). Skips calls explicitly marked literal/fixed-string and skips Hermes `search_files` calls where `target="files"` (glob mode). Resource-abuse payloads exceeding `max_pattern_len`, group nesting depth (`> 64`), or quantifier bounds (`> 1,000,000`) are treated as high-risk rather than bypassing enforcement.
  - `off`: No-op.
  - `audit` *(default)*: Records redacted high-risk observations (`risk_score >= risk_threshold`) to `<HERMES_HOME>/plugin-data/regex-guard/audit.jsonl` and returns `None`.
  - `approve`: Logs the observation and returns `{"action": "approve", "message": "...", "rule_key": "regex-guard:<tool>:<finding>"}` to escalate to Hermes's human approval gate with a scoped allowlist key.
  - `block`: Logs the observation and returns `{"action": "block", "message": "..."}` with the risk summary and top safer rewrite.
- **Slash command**:
  - `/regex-guard audit (a+)+$`
  - `/regex-guard explain (?P<id>[a-z0-9_-]{1,32})`
  - `/regex-guard rewrite (a+|b+)+$`
  - `/regex-guard mode`
  - `/regex-guard help`

## Configuration

Configure under `plugins.entries.regex-guard.settings`:

| Key | Type | Default | Allowed / Range | Description |
| --- | --- | --- | --- | --- |
| `guard_mode` | `str` | `"audit"` | `"off"`, `"audit"`, `"approve"`, `"block"` | Enforcement behavior for `pre_tool_call` on search tools. |
| `risk_threshold` | `int` | `80` | `1`–`100` | Minimum `risk_score` that triggers logging, approval escalation, or blocking. |
| `max_pattern_len` | `int` | `2000` | `32`–`10000` | Maximum pattern length accepted by tools and the hook. |

## Examples

### Audit a catastrophic pattern

```json
{
  "tool": "regex_guard_audit",
  "arguments": { "pattern": "(a+)+$" }
}
```

Response excerpt:

```json
{
  "ok": true,
  "risk_score": 92,
  "risk_level": "critical",
  "estimated_complexity": "O(2^n)",
  "safe_for_execution": false,
  "findings_count": 1
}
```

### Generate linear-time rewrites

```json
{
  "tool": "regex_guard_rewrite",
  "arguments": { "pattern": "([a-z]+){2,}" }
}
```

Returns `"[a-z]{2,}"` with `before_risk_score: 88` and `after_risk_score: 0`.

### Test a safe pattern with assertions

```json
{
  "tool": "regex_guard_test",
  "arguments": {
    "pattern": "^[a-z0-9_-]{1,64}$",
    "mode": "fullmatch",
    "positive_samples": ["hermes_plugin-1", "regex-guard"],
    "negative_samples": ["invalid space", "UPPERCASE"]
  }
}
```

## Error Codes

All tools return JSON strings (`{"ok": true, ...}` or `{"ok": false, "error": {"code": "...", "message": "..."}}`) and never raise uncaught exceptions.

| Code | Meaning |
| --- | --- |
| `INVALID_ARGS` | Missing/wrong-typed argument or unsupported `mode`. |
| `EMPTY_PATTERN` | Empty regex pattern provided. |
| `PATTERN_TOO_LONG` | Pattern exceeds `max_pattern_len`. |
| `MAX_DEPTH_EXCEEDED` | Group nesting depth exceeds the parser limit (`64`). |
| `QUANTIFIER_OVERFLOW` | Brace quantifier repeat count exceeds the parser cap (`1,000,000`). |
| `INVALID_REGEX` | Syntax or structural parse error in the regex. |
| `INVALID_FLAGS` | Unknown flag character (allowed: `i`, `m`, `s`, `x`, `a`). |
| `UNSAFE_PATTERN` | `regex_guard_test` refused execution because `risk_score >= 70`. |
| `INPUT_LIMIT_EXCEEDED` | More than 50 samples or any sample exceeding 16 KiB. |
| `INTERNAL_ERROR` | Unexpected runtime failure safely converted to structured JSON. |

## Disclosures (Hermes Catalog Rule 13)

- **Network access**: None. All parsing, risk scoring, rewriting, and testing run strictly locally offline.
- **Hooks registered**: Registers only `pre_tool_call` to inspect regex arguments on search tools (`search_files` in `content` mode, `grep`, `ripgrep`, `find_in_files`, `grep_search`, `rg`, `search_code`, `code_search`). Default `guard_mode` is `"audit"` (non-blocking observation); `"off"` disables inspection completely; `"approve"` escalates high-risk patterns to Hermes's approval gate with scoped `rule_key`; `"block"` refuses high-risk patterns with a rewrite hint.
- **File system writes & symlink defense**: Writes only bounded, atomically rotated JSONL audit entries (`<= 500` entries / `512 KiB`, owner-only `0o600` permissions) under `<HERMES_HOME>/plugin-data/regex-guard/audit.jsonl` when `guard_mode` is `audit`, `approve`, or `block` and a search-tool pattern meets `risk_threshold` (or triggers a resource-limit evasion error). Refuses symlinks on `plugin-data`, `regex-guard`, and `audit.jsonl` (using `O_NOFOLLOW` + path-containment verification), never creates directories on read-only `/regex-guard mode`, and never writes into the plugin installation directory.
- **Credential, secret & path handling**: Never reads `.env`, `auth.json`, or any external credential store or config file. All persisted audit records, tool outputs, error messages, and test excerpts pass through `ctx.redact_text(..., force=True)` (when available) plus built-in ReDoS-safe fallback secret patterns and Linux/macOS/Windows user home-path scrubbing.
- **Approval & unattended-run safety**: Default `guard_mode` is `"audit"` (non-blocking). In `"approve"` mode, high-risk patterns escalate to Hermes's native approval gate (which fails closed on unattended runs without hanging); this plugin never auto-approves or bypasses human approval gates.
- **Host isolation compatibility**: Uses only host-safe `PluginContext` APIs (`register_tool`, `register_hook`, `register_command`, `register_skill`, `on_unload`, `get_config`, `redact_text`) and passes `hermes plugins validate` with `host_ready: true`.

## Development

```bash
pytest -v
ruff check .
hermes plugins validate --install-deps --json .
hermes plugins doctor .
```

## Support

If this plugin helps your workflow, you can optionally support maintenance:
- [Buy Us a Coffee (Stripe)](https://buy.stripe.com/3cIfZg27PdKo2D64Ocfw40X)
- Solana tip address: `GG2eQbVh8ut1BK6j1A2tz7pSySdLpD38BgyEhGcxdXoK`

---

Engineered by Neal Frazier Tech (@1nc0gn30) • NullAI Platform — [GitHub](https://github.com/1nc0gn30/hermes-regex-guard) • [nullai.tech](https://nullai.tech)
