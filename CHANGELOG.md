# Changelog

All notable changes to `hermes-regex-guard` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0] - 2026-12-16

### Added
- **Isolated regex matching worker with hard wall-clock timeout (`_regex_worker.py`)**: All user-supplied regex matching in `safe_test_pattern` / `regex_guard_test` / `/regex-guard test` (`search`, `match`, `fullmatch`, `findall` / `finditer`) now executes inside a short-lived local isolated Python worker (`python -I -B _regex_worker.py`) with zero file I/O, zero network calls, `close_fds=True`, a dedicated POSIX process group, and a minimal scrubbed environment (all host secrets stripped). On timeout expiry, the parent hard-kills (`SIGKILL` to the process group on POSIX / `kill()` on Windows) and reaps the worker cleanly, returning structured `REGEX_TIMEOUT` (`ok: false`, `timed_out: true`, `timeout_ms`) with zero lingering child processes or FD leaks.
- **Configurable `timeout_ms` parameter on `regex_guard_test` and `safe_test_pattern`**: Accepts an integer between `50` and `5000` ms (default `1000` ms) and rejects non-integer, boolean, or out-of-range values cleanly with `INVALID_ARGS`.
- **Fail-closed `REGEX_WORKER_ERROR` handling**: Worker startup failures, non-zero exits, or malformed worker responses fail closed without ever falling back to unbounded in-process matching.
- **Structured timeout output in `/regex-guard test`**: Renders `REGEX_TIMEOUT` clearly with `timeout_ms`, risk score, and termination details.
- **Timeout & isolation regression tests**: Added regression coverage proving hard termination of catastrophic (`(a+)+b`) and low-risk-score polynomial (`(a+)(a+)(a+)(a+)(a+)(a+)b`) backtracking patterns in both `findall` and `search` modes well under `1.5s`, verified child process reaping, immediate subsequent responsiveness, worker environment secret scrubbing, fail-closed worker error handling, and `timeout_ms` validation.

### Changed
- Bumped plugin version to `1.2.0` across `plugin.yaml`, `__init__.py`, `README.md`, `SECURITY.md`, `skills/regex-guard/SKILL.md`, and tests, and updated `README.md` / `SECURITY.md` Rule 11/13 disclosures to document the isolated local worker process.

## [1.1.0] - 2026-12-14

### Added
- **Static `attack_shape` explanation in `regex_guard_audit`**: Derives a non-hanging static witness shape (`prefix`, `pump`, `suffix`, `finding_code`, `complexity`, `description`, or `null` when safe) purely from AST findings without ever executing catastrophic regexes.
- **Optional `dialect` parameter in `regex_guard_audit`**: Accepts `"python"`, `"javascript"`, `"pcre"`, or `"re2"` (defaulting to `"python"` when omitted for full backward compatibility) and returns structured `dialect_compatibility` (`dialect`, `engine`, `supported`, `backtracking_vulnerable`, `notes`) and `dialect_notes` covering linear-time RE2 execution/feature limits and Python/JS/PCRE backtracking behavior.
- **`/regex-guard stats` slash subcommand**: Reads bounded `audit.jsonl` strictly read-only and prints event totals, maximum risk score, risk-level breakdown, enforcement modes, top tools, and top findings without creating any directories or files on a fresh `HERMES_HOME`.
- **`/regex-guard test <pattern> :: <sample>` slash subcommand**: Audits `<pattern>` first (refusing `high`/`critical` ReDoS patterns without execution and displaying rewrite hints), then runs a bounded match against `<sample>` when safe.
- **Security & release documentation**: Added `SECURITY.md` (static AST threat model, bounded input caps, Rule 11/12/13 disclosures, responsible disclosure), `CHANGELOG.md`, `__version__ = "1.1.0"` in `__init__.py`, and banner image embedding in `README.md`.
- **Expanded test coverage**: Added tests covering `attack_shape`, `dialect` modes, `/regex-guard stats` read-only guarantees on fresh `HERMES_HOME`, `/regex-guard test` safe execution and high-risk refusal, hot-reload lifecycle (`register` -> `on_unload` -> `register`), multi-profile `HERMES_HOME` switching, and multi-threaded concurrency.

### Fixed
- **CI plugin validation workflow**: Fixed invalid action input name `plugin-path:` -> `path:` on `NousResearch/hermes-agent/.github/actions/plugin-validate@main` in `.github/workflows/ci.yml` and upgraded `actions/checkout@v7` and `actions/setup-python@v7`.

## [1.0.0] - 2026-04-01

### Added
- Initial release of `hermes-regex-guard` (`manifest_version: 2`, stdlib-only Python 3.10+).
- Pure-Python recursive-descent regex AST parser with bounded pattern length, nesting depth, and quantifier overflow guards.
- Four Hermes tools under `toolset: regex_guard`: `regex_guard_audit`, `regex_guard_explain`, `regex_guard_test`, and `regex_guard_rewrite`.
- Flag-aware ReDoS detection (`i`, `s`, `x` external and inline flags) covering nested quantifiers, overlapping alternations, adjacent ambiguous quantifiers, quantified backreferences, excessive fixed quantifiers, and unanchored wildcards with zero false positives on common real-world linear regexes.
- `pre_tool_call` search-tool guard hook with `off`, `audit` (default), `approve`, and `block` modes, `search_files` glob skip, and resource-evasion defense.
- `/regex-guard` slash command (`audit`, `explain`, `rewrite`, `mode`, `help`) and bundled `regex-guard` skill.
- Profile-scoped, symlink-hardened, owner-only (`0o600`), atomically rotated JSONL audit storage with `ctx.redact_text` plus fallback secret and user home-path scrubbing.
