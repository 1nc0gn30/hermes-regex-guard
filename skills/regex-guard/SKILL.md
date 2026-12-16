---
name: regex-guard
description: "Audit regular expressions for ReDoS catastrophic backtracking, inspect AST structure and dialect portability (Python/JS/PCRE/RE2), run safe bounded sample tests, and generate linear-time rewrites."
---

# Regex Guard

Use the `regex_guard` toolset whenever you author, review, debug, or execute untrusted or complex regular expressions.

## Available Tools

1. **`regex_guard_audit`** — Run static structural ReDoS analysis on a regex pattern.
   - Returns `risk_score` (`0`–`100`), `risk_level` (`safe`, `low`, `medium`, `high`, `critical`), `estimated_complexity` (`O(n)`, `O(n^2)`, `O(2^n)`), a purely static non-hanging `attack_shape` explanation (`prefix`, `pump`, `suffix`, `description`, or `null` when safe), target `dialect` compatibility guidance (`python`, `javascript`, `pcre`, `re2`), and concrete findings with character spans.
   - Detects nested quantifiers (`(a+)+`, `([a-z]+){2,}`, `(a+b?)+`, `(a+|b+)+`, `(a{1,50}){1,50}`, `(a?){30}a{30}`), overlapping alternation inside repetition (`(a|aa)+`, `(\w|[a-z])+`, `(a|ab)*`, case-insensitive `(a|A)+`), adjacent ambiguous unbounded quantifiers (`.*.*=`, `\s+\s+`), quantified backreferences (`(\w+)\1+`, `(?<w>\w+)\k<w>+`), excessive quantifier bounds (`a{50000}`, `(a{1000}){1000}`), and unanchored wildcard bloat.
   - Supports flag-aware analysis for `i` (ignorecase), `s` (dotall), and `x` (verbose) via both external `flags` and inline `(?i)` / `(?s)` / `(?x)` syntax, plus optional `dialect` (`python` | `javascript` | `pcre` | `re2`).

2. **`regex_guard_rewrite`** — Generate concrete linear-time replacement patterns for high-risk or sloppy regexes, complete with before/after measured risk scores.

3. **`regex_guard_explain`** — Produce a token-by-token AST breakdown, capture group table, and cross-dialect portability report covering Python `re`, JavaScript `RegExp`, PCRE, and linear-time RE2/Rust engines.

4. **`regex_guard_test`** — Safely test a regex against positive and negative sample strings (capped at 50 samples and 16 KiB per input) inside an isolated local Python worker process with a hard wall-clock timeout (`timeout_ms`, default `1000` ms, range `50`–`5000` ms; terminated on expiry with `REGEX_TIMEOUT`). Automatically refuses patterns with `risk_score >= 70` before execution.

## Recommended Workflow

1. Call `regex_guard_audit` before embedding a regex in application code, input validators, or repository-wide searches.
2. If `risk_score >= 60`, call `regex_guard_rewrite` to obtain a linear-time equivalent.
3. Verify cross-engine compatibility with `regex_guard_explain` when patterns run in JS, Rust/RE2, or PCRE.
4. Validate expected matches and non-matches with `regex_guard_test`.

## Slash Command

Users can also run `/regex-guard audit <pattern>`, `/regex-guard explain <pattern>`, `/regex-guard rewrite <pattern>`, `/regex-guard test <pattern> :: <sample>`, `/regex-guard stats`, `/regex-guard mode`, or `/regex-guard help` directly in session.
