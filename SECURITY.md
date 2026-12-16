# Security Policy — Hermes Regex Guard (`regex-guard`)

## Security Architecture

`hermes-regex-guard` is designed to analyze untrusted and potentially catastrophic regular expressions without ever executing them during auditing, explanation, rewriting, or attack-shape derivation.

### 1. Pure-Static AST Analysis (No Untrusted Regex Execution)
- All auditing (`regex_guard_audit`), AST token explanation (`regex_guard_explain`), static `attack_shape` witness derivation, and rewrite generation (`regex_guard_rewrite`) run on a zero-dependency, pure-Python recursive-descent AST parser (`analyzer.py`).
- Catastrophic backtracking patterns (nested quantifiers, overlapping alternations, adjacent unbounded quantifiers, quantified backreferences, bounded quantifier explosions) are analyzed purely structurally and never executed against witness strings.
- Pattern execution only occurs inside `regex_guard_test` and `/regex-guard test <pattern> :: <sample>`, and **only after** `audit_pattern()` confirms the pattern compiles cleanly and stays strictly below `SAFE_TEST_RISK_LIMIT` (`risk_score < 70` and not `high` or `critical`).
- Even for patterns that pass the static risk cutoff (including subtle polynomial or multi-group backtracking patterns), user-supplied regex matching **never** executes in the Hermes host process. Instead, matching runs inside a short-lived local isolated Python worker (`python -I -B _regex_worker.py`) with a hard wall-clock timeout (`timeout_ms`, default `1000` ms, range `50`–`5000` ms). On timeout expiry, the parent immediately terminates the worker's process group (`SIGKILL` on POSIX / `kill()` on Windows), reaps the child process, closes all pipes, and returns `REGEX_TIMEOUT`. Worker startup/protocol errors fail closed with `REGEX_WORKER_ERROR` and never fall back to unbounded in-process matching.

### 2. Bounded Inputs & Resource-Exhaustion Controls
All parser, execution, and storage paths enforce strict resource limits to prevent parser DoS, memory exhaustion, and disk bloat:

| Boundary | Limit | Error / Handling |
| --- | --- | --- |
| Pattern length (`max_pattern_len`) | Default `2,000` chars (configurable `32`–`10,000`) | `PATTERN_TOO_LONG` (treated as high-risk evasion in `pre_tool_call`) |
| Group nesting depth (`MAX_PARSE_DEPTH`) | `64` nested groups | `MAX_DEPTH_EXCEEDED` (prevents `RecursionError`; treated as evasion in hook) |
| Brace quantifier value (`MAX_QUANTIFIER_VALUE`) | `1,000,000` (max `9` digits) | `QUANTIFIER_OVERFLOW` (prevents integer/NFA explosion; treated as evasion in hook) |
| Test risk cutoff (`SAFE_TEST_RISK_LIMIT`) | `risk_score < 70` (refuses `high`/`critical`) | `UNSAFE_PATTERN` (refuses execution, suggests linear-time rewrite) |
| Test sample count (`MAX_TEST_SAMPLES`) | `50` samples per call | `INPUT_LIMIT_EXCEEDED` |
| Test sample size (`MAX_TEST_INPUT_BYTES`) | `16 KiB` (`16,384` bytes UTF-8) per sample | `INPUT_LIMIT_EXCEEDED` |
| Matches per sample (`MAX_MATCHES_PER_SAMPLE`) | `50` matches (`findall`) | Truncated cleanly inside worker |
| Test execution time limit (`timeout_ms`) | Default `1000` ms (configurable `50`–`5000` ms) | Hard-kills and reaps isolated worker (`REGEX_TIMEOUT`) |
| Audit log size & entries | `<= 500` entries / `<= 512 KiB` (`_MAX_AUDIT_READ_BYTES = 2 MiB`) | Atomic temp-file + `os.replace` rotation with `0o600` mode |

### 3. Hermes Catalog Rule 11, Rule 12 & Rule 13 Disclosures

- **Rule 11 — Host Isolation & Official Plugin APIs Only**:
  - Uses strictly Python 3.10+ standard library modules (zero third-party runtime packages, zero private stdlib internals).
  - Calls only official `PluginContext` host-safe APIs (`register_tool`, `register_hook`, `register_command`, `register_skill`, `get_config`, `redact_text`, `on_unload`) with safe `getattr`/`callable` guards for minimal context stubs.
  - Never monkeypatches Hermes internals and maintains `isolation.verdict == "host"` and `host_ready == true`.
  - Runs user-supplied regex matching (`regex_guard_test` / `/regex-guard test`) exclusively in a short-lived local isolated Python worker (`python -I -B _regex_worker.py`) with a minimal scrubbed environment (`PATH`, `SYSTEMROOT`, `COMSPEC`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TMPDIR`, `TEMP`, `TMP`, `PYTHONUTF8=1`; all host secrets stripped), `close_fds=True`, zero network calls, zero file I/O, and hard process-group termination (`SIGKILL`) on timeout expiry. Static auditing, explanation, rewriting, and the `pre_tool_call` hook spawn zero subprocesses.
- **Rule 12 — Data Privacy, Redaction & Safe Storage**:
  - Never reads `.env`, `auth.json`, SSH keys, or external credential stores.
  - Passes all tool outputs, error payloads, slash command responses, test match excerpts, and persisted audit records through `ctx.redact_text(..., force=True)` (when provided by Hermes) plus built-in linear-time fallback secret and user home-path scrubbing rules.
  - Durable writes are restricted solely to `<HERMES_HOME>/plugin-data/regex-guard/audit.jsonl` (resolved dynamically per active profile via `hermes_constants.get_hermes_home()` / `HERMES_HOME`, with `mkdir_under_hermes_home` wrapped in `try ... except ImportError`).
  - Refuses symlinks on `plugin-data`, `plugin-data/regex-guard`, and `audit.jsonl` via `is_symlink()`, `O_NOFOLLOW`, regular-file `fstat` verification, and resolved path-containment checks.
  - Enforces POSIX `0o600` owner-only permissions on `audit.jsonl` across writes and atomic rotations.
  - Read-only commands (`/regex-guard mode`, `/regex-guard stats`) never create directories or files when `audit.jsonl` does not exist.
  - Never writes into the plugin installation directory.
- **Rule 13 — Operational & Hook Disclosures**:
  - **Network access**: None (100% offline local analysis and local isolated worker).
  - **Local isolated worker**: `regex_guard_test` and `/regex-guard test` spawn a short-lived `python -I -B _regex_worker.py` child process with a credential-stripped allowlisted environment and kill/reap it on hard timeout expiry (`50`–`5000` ms). No other tool or hook spawns subprocesses.
  - **Hooks**: Registers only `pre_tool_call` on search tools (`search_files` in `content` mode, `grep`, `ripgrep`, `find_in_files`, `grep_search`, `rg`, `search_code`, `code_search`). Skips literal/fixed-string calls and `search_files` calls with `target="files"` (glob mode).
  - **Enforcement default & unattended safety**: Default `guard_mode` is `"audit"` (non-blocking). `"off"` disables hook inspection. `"approve"` escalates high-risk patterns to Hermes's native approval gate with a scoped `rule_key` (failing closed in unattended runs without hanging). `"block"` blocks high-risk patterns with a rewrite hint.

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.2.x` | Yes |
| `1.1.x` | Upgrade to `1.2.x` |
| `1.0.x` | Upgrade to `1.2.x` |

## Reporting a Vulnerability

If you discover a ReDoS bypass, parser crash, symlink/path-traversal flaw, or redaction issue in `hermes-regex-guard`:

1. **Do not** open a public issue with an unpatched exploit payload against live deployments.
2. Report privately via [GitHub Security Advisories](https://github.com/1nc0gn30/hermes-regex-guard/security/advisories/new) or contact the maintainer `@1nc0gn30` (Neal Frazier Tech).
3. Include the offending regex pattern (or crafted input), Python version, Hermes Agent version, and expected vs. observed output.

---

Engineered by Neal Frazier Tech (@1nc0gn30) • NullAI Platform — [GitHub](https://github.com/1nc0gn30/hermes-regex-guard) • [nullai.tech](https://nullai.tech)
