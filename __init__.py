"""Hermes Regex Guard plugin entry point.

Registers four static regex analysis tools, a ``pre_tool_call`` search-pattern guard hook,
the ``/regex-guard`` slash command, and the bundled ``regex-guard`` skill.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .analyzer import (
    DEFAULT_MAX_PATTERN_LEN,
    RegexParseError,
    audit_pattern,
    suggest_rewrites,
)
from .schemas import (
    REGEX_GUARD_AUDIT_SCHEMA,
    REGEX_GUARD_EXPLAIN_SCHEMA,
    REGEX_GUARD_REWRITE_SCHEMA,
    REGEX_GUARD_TEST_SCHEMA,
)
from .storage import append_audit_event, redact_text
from .tools import TOOLSET_NAME, make_slash_command_handler, make_tool_handlers

__version__ = "1.1.0"

VALID_GUARD_MODES = frozenset({"off", "audit", "approve", "block"})
DEFAULT_GUARD_MODE = "audit"
DEFAULT_RISK_THRESHOLD = 80
MIN_PATTERN_LEN = 32
MAX_PATTERN_LEN_CAP = 10000

SEARCH_TOOL_NAMES = frozenset(
    {
        "search_files",
        "grep",
        "ripgrep",
        "find_in_files",
        "grep_search",
        "rg",
        "search_code",
        "code_search",
    }
)
PATTERN_ARG_KEYS = ("pattern", "regex", "regexp", "query_regex", "search_pattern")
LITERAL_FLAG_KEYS = ("literal", "fixed_strings", "fixed", "is_literal")
_EVASION_ERROR_CODES = frozenset({"PATTERN_TOO_LONG", "MAX_DEPTH_EXCEEDED", "QUANTIFIER_OVERFLOW"})
_ALLOWED_FLAG_CHARS = frozenset({"i", "m", "s", "x", "a"})

_ACTIVE_CTX: Any = None


def _get_active_ctx() -> Any:
    return _ACTIVE_CTX


def _parse_int_setting(raw: Any, default: int, lo: int, hi: int) -> int:
    if isinstance(raw, bool) or raw is None:
        return default
    try:
        val = int(raw)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, val))


def _read_config(ctx: Any = None) -> dict[str, Any]:
    """Read and clamp plugin settings from ``ctx.get_config`` with safe defaults."""
    active = ctx if ctx is not None else _ACTIVE_CTX
    get_cfg = getattr(active, "get_config", None)

    raw_mode: Any = DEFAULT_GUARD_MODE
    raw_threshold: Any = DEFAULT_RISK_THRESHOLD
    raw_max_len: Any = DEFAULT_MAX_PATTERN_LEN

    if callable(get_cfg):
        try:
            raw_mode = get_cfg("guard_mode", DEFAULT_GUARD_MODE)
        except Exception:
            raw_mode = DEFAULT_GUARD_MODE
        try:
            raw_threshold = get_cfg("risk_threshold", DEFAULT_RISK_THRESHOLD)
        except Exception:
            raw_threshold = DEFAULT_RISK_THRESHOLD
        try:
            raw_max_len = get_cfg("max_pattern_len", DEFAULT_MAX_PATTERN_LEN)
        except Exception:
            raw_max_len = DEFAULT_MAX_PATTERN_LEN

    mode = str(raw_mode).strip().lower() if isinstance(raw_mode, str) else DEFAULT_GUARD_MODE
    if mode not in VALID_GUARD_MODES:
        mode = DEFAULT_GUARD_MODE

    threshold = _parse_int_setting(raw_threshold, DEFAULT_RISK_THRESHOLD, 1, 100)
    max_len = _parse_int_setting(raw_max_len, DEFAULT_MAX_PATTERN_LEN, MIN_PATTERN_LEN, MAX_PATTERN_LEN_CAP)

    return {
        "guard_mode": mode,
        "risk_threshold": threshold,
        "max_pattern_len": max_len,
    }


def _normalized_tool_name(tool_name: Any) -> str:
    if not isinstance(tool_name, str):
        return ""
    low = tool_name.strip().lower()
    if "__" in low:
        low = low.rsplit("__", 1)[-1]
    if ":" in low:
        low = low.rsplit(":", 1)[-1]
    return low


def _extract_search_flags(args: dict[str, Any]) -> str:
    """Derive regex flags from common search-tool arguments when provided."""
    flags: list[str] = []
    raw_flags = args.get("flags")
    if isinstance(raw_flags, str):
        for ch in raw_flags.lower():
            if ch in _ALLOWED_FLAG_CHARS and ch not in flags:
                flags.append(ch)
    if (args.get("ignore_case") is True or args.get("case_insensitive") is True) and "i" not in flags:
        flags.append("i")
    if args.get("dotall") is True and "s" not in flags:
        flags.append("s")
    if args.get("multiline") is True and "m" not in flags:
        flags.append("m")
    return "".join(flags)


def _extract_search_patterns(tool_name: Any, args: Any) -> list[tuple[str, str]]:
    if not isinstance(args, dict):
        return []
    norm_name = _normalized_tool_name(tool_name)
    if norm_name not in SEARCH_TOOL_NAMES:
        return []
    # Hermes built-in search_files uses glob syntax (not regex) when target == "files".
    if norm_name == "search_files":
        target = args.get("target")
        if isinstance(target, str) and target.strip().lower() == "files":
            return []
    for flag_key in LITERAL_FLAG_KEYS:
        if args.get(flag_key) is True:
            return []
    if args.get("use_regex") is False or args.get("is_regex") is False:
        return []
    found: list[tuple[str, str]] = []
    for key in PATTERN_ARG_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            found.append((key, val))
    return found


def _on_pre_tool_call(
    tool_name: str = "",
    args: Any = None,
    **kwargs: Any,
) -> dict[str, str] | None:
    """Inspect regex arguments passed to search tools according to ``guard_mode``."""
    del kwargs
    try:
        cfg = _read_config()
        mode = cfg["guard_mode"]
        if mode == "off":
            return None

        candidates = _extract_search_patterns(tool_name, args)
        if not candidates:
            return None

        threshold = cfg["risk_threshold"]
        max_len = cfg["max_pattern_len"]
        search_flags = _extract_search_flags(args) if isinstance(args, dict) else ""
        ctx = _ACTIVE_CTX

        highest: tuple[str, str, dict[str, Any], bool] | None = None
        for arg_key, pattern in candidates:
            is_limit_evasion = False
            try:
                result = audit_pattern(pattern, flags=search_flags, max_length=max_len)
            except RegexParseError as err:
                if err.code in _EVASION_ERROR_CODES:
                    # Treat explicit length/depth/quantifier resource abuse as high-risk so
                    # oversized or deeply nested inputs cannot bypass approve/block guards.
                    is_limit_evasion = True
                    result = {
                        "risk_score": 90,
                        "risk_level": "critical",
                        "estimated_complexity": "O(2^n)",
                        "findings": [
                            {
                                "code": err.code,
                                "severity": "critical",
                                "message": err.message,
                            }
                        ],
                    }
                else:
                    continue
            if result["risk_score"] >= threshold:
                if highest is None or result["risk_score"] > highest[2]["risk_score"]:
                    highest = (arg_key, pattern, result, is_limit_evasion)

        if highest is None:
            return None

        arg_key, pattern, audit, is_limit_evasion = highest
        finding_codes = [f["code"] for f in audit.get("findings", [])]
        primary_code = finding_codes[0] if finding_codes else "REDOS"
        safe_preview = redact_text(pattern[:120], ctx=ctx)

        append_audit_event(
            {
                "event": "high_risk_regex",
                "mode": mode,
                "tool_name": tool_name,
                "arg_key": arg_key,
                "risk_score": audit["risk_score"],
                "risk_level": audit["risk_level"],
                "estimated_complexity": audit["estimated_complexity"],
                "findings": finding_codes,
                "pattern_preview": safe_preview,
            },
            ctx=ctx,
        )

        if mode == "audit":
            return None

        rewrite_hint = ""
        if not is_limit_evasion:
            try:
                rw = suggest_rewrites(pattern, flags=search_flags, max_length=max_len)
                if rw.get("suggestions"):
                    top = rw["suggestions"][0]
                    rewrite_hint = (
                        f" Suggested safer rewrite: `{redact_text(top['rewritten_pattern'], ctx=ctx)}` "
                        f"(risk_score={top['after_risk_score']})."
                    )
            except Exception:
                rewrite_hint = ""

        summary = redact_text(
            f"regex-guard detected high-risk regex in {tool_name}({arg_key}): "
            f"risk_score={audit['risk_score']}/100 ({audit['risk_level']}, "
            f"{audit['estimated_complexity']}; findings: {', '.join(finding_codes) or 'ReDoS'})."
            f"{rewrite_hint}",
            ctx=ctx,
        )

        if mode == "approve":
            rule_key = f"regex-guard:{_normalized_tool_name(tool_name) or 'search'}:{primary_code}"
            return {"action": "approve", "message": summary, "rule_key": rule_key}
        if mode == "block":
            return {"action": "block", "message": summary}
        return None
    except Exception:
        return None


def register(ctx: Any) -> None:
    """Register Regex Guard tools, hook, slash command, and skill with Hermes."""
    global _ACTIVE_CTX
    _ACTIVE_CTX = ctx

    handlers = make_tool_handlers(_read_config, _get_active_ctx)
    tool_specs = (
        ("regex_guard_audit", REGEX_GUARD_AUDIT_SCHEMA, "Audit a regex for ReDoS and structural risks."),
        ("regex_guard_explain", REGEX_GUARD_EXPLAIN_SCHEMA, "Explain a regex AST and cross-dialect compatibility."),
        ("regex_guard_test", REGEX_GUARD_TEST_SCHEMA, "Safely test a regex against bounded sample strings."),
        ("regex_guard_rewrite", REGEX_GUARD_REWRITE_SCHEMA, "Generate linear-time safe regex rewrites."),
    )
    for name, schema, desc in tool_specs:
        ctx.register_tool(
            name=name,
            toolset=TOOLSET_NAME,
            schema=schema,
            handler=handlers[name],
            description=desc,
        )

    ctx.register_hook("pre_tool_call", _on_pre_tool_call)

    register_cmd = getattr(ctx, "register_command", None)
    if callable(register_cmd):
        cmd_handler = make_slash_command_handler(_read_config, _get_active_ctx)
        register_cmd(
            "regex-guard",
            cmd_handler,
            description="Audit, explain, rewrite, or safely test regular expressions and inspect Regex Guard stats.",
            args_hint="[audit <pattern> | explain <pattern> | rewrite <pattern> | test <pattern> :: <sample> | stats | mode | help]",
        )

    register_skill = getattr(ctx, "register_skill", None)
    skill_path = Path(__file__).resolve().parent / "skills" / "regex-guard" / "SKILL.md"
    if callable(register_skill) and skill_path.exists():
        register_skill(
            "regex-guard",
            skill_path,
            description="Static ReDoS detector, regex AST explainer, safe tester, and linear-time rewrite advisor.",
        )

    def _unload() -> None:
        global _ACTIVE_CTX
        if _ACTIVE_CTX is ctx:
            _ACTIVE_CTX = None

    on_unload = getattr(ctx, "on_unload", None)
    if callable(on_unload):
        on_unload(_unload)
