"""OpenAI-compatible JSON schemas for all regex-guard tools."""

from __future__ import annotations

from typing import Any

REGEX_GUARD_AUDIT_SCHEMA: dict[str, Any] = {
    "name": "regex_guard_audit",
    "description": (
        "Audit a regular expression for ReDoS catastrophic backtracking hazards, nested quantifiers, "
        "overlapping alternations, adjacent unbounded quantifiers, quantified backreferences, and "
        "structural hygiene. Returns a 0-100 risk_score, risk_level, estimated_complexity, static "
        "attack_shape explanation, optional dialect-specific guidance, and findings."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "pattern": {
                "type": "string",
                "description": "The regular expression pattern to audit.",
            },
            "flags": {
                "type": "string",
                "description": "Optional regex flags string containing any of i, m, s, x, a.",
                "default": "",
            },
            "dialect": {
                "type": "string",
                "enum": ["python", "javascript", "pcre", "re2"],
                "description": (
                    "Optional target regex engine dialect ('python', 'javascript', 'pcre', or 're2') "
                    "to tailor engine-specific backtracking and compatibility notes."
                ),
            },
        },
        "required": ["pattern"],
        "additionalProperties": False,
    },
}

REGEX_GUARD_EXPLAIN_SCHEMA: dict[str, Any] = {
    "name": "regex_guard_explain",
    "description": (
        "Parse a regular expression into a structured AST token breakdown, capture group table, "
        "and cross-dialect compatibility report (Python re, JavaScript RegExp, PCRE, and RE2/Rust)."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "pattern": {
                "type": "string",
                "description": "The regular expression pattern to explain.",
            },
            "flags": {
                "type": "string",
                "description": "Optional regex flags string containing any of i, m, s, x, a.",
                "default": "",
            },
        },
        "required": ["pattern"],
        "additionalProperties": False,
    },
}

REGEX_GUARD_TEST_SCHEMA: dict[str, Any] = {
    "name": "regex_guard_test",
    "description": (
        "Safely test a regular expression against positive, negative, or unlabeled sample strings "
        "(up to 50 samples, 16 KiB per sample) inside an isolated local worker process with a hard "
        "wall-clock timeout (default 1000 ms, range 50-5000 ms; worker terminated on expiry). "
        "Automatically refuses patterns with ReDoS risk_score >= 70."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "pattern": {
                "type": "string",
                "description": "The regular expression pattern to test.",
            },
            "positive_samples": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Sample strings expected to match the pattern.",
            },
            "negative_samples": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Sample strings expected NOT to match the pattern.",
            },
            "samples": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Unlabeled sample strings to inspect matches and spans without assertions.",
            },
            "flags": {
                "type": "string",
                "description": "Optional regex flags string containing any of i, m, s, x, a.",
                "default": "",
            },
            "mode": {
                "type": "string",
                "enum": ["search", "match", "fullmatch", "findall"],
                "description": "Matching mode to execute on each sample (default: search).",
                "default": "search",
            },
            "timeout_ms": {
                "type": "integer",
                "minimum": 50,
                "maximum": 5000,
                "default": 1000,
                "description": (
                    "Hard wall-clock execution time limit in milliseconds (50-5000, default: 1000). "
                    "Enforced by terminating an isolated local worker process on expiry."
                ),
            },
        },
        "required": ["pattern"],
        "additionalProperties": False,
    },
}

REGEX_GUARD_REWRITE_SCHEMA: dict[str, Any] = {
    "name": "regex_guard_rewrite",
    "description": (
        "Generate concrete linear-time rewrite suggestions for high-risk or backtracking-prone "
        "regular expressions, including before/after ReDoS risk scores and complexity ratings."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "pattern": {
                "type": "string",
                "description": "The regular expression pattern to rewrite safely.",
            },
            "flags": {
                "type": "string",
                "description": "Optional regex flags string containing any of i, m, s, x, a.",
                "default": "",
            },
        },
        "required": ["pattern"],
        "additionalProperties": False,
    },
}
