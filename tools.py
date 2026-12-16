"""Tool handlers and /regex-guard slash command for Hermes Regex Guard."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from .analyzer import (
    DEFAULT_MAX_PATTERN_LEN,
    DEFAULT_TEST_TIMEOUT_MS,
    SAFE_TEST_RISK_LIMIT,
    InvalidDialectError,
    InvalidFlagsError,
    RegexParseError,
    audit_pattern,
    explain_pattern,
    safe_test_pattern,
    suggest_rewrites,
)
from .storage import (
    AUDIT_FILENAME,
    MAX_AUDIT_ENTRIES,
    read_recent_audit_events,
    redact_payload,
    redact_text,
    summarize_audit_events,
)

TOOLSET_NAME = "regex_guard"


def _json_ok(payload: dict[str, Any], ctx: Any = None) -> str:
    data: dict[str, Any] = {"ok": True}
    data.update(redact_payload(payload, ctx=ctx))
    return json.dumps(data, ensure_ascii=False)


def _json_error(
    code: str,
    message: str,
    extra: dict[str, Any] | None = None,
    ctx: Any = None,
) -> str:
    payload: dict[str, Any] = {
        "ok": False,
        "error": {"code": code, "message": redact_text(message, ctx=ctx)},
    }
    if extra:
        payload.update(redact_payload(extra, ctx=ctx))
    return json.dumps(payload, ensure_ascii=False)


def _extract_pattern_and_flags(
    args: Any,
    max_length: int,
) -> tuple[str | None, str, str | None, str | None]:
    """Validate common (pattern, flags) arguments.

    Returns ``(pattern, flags, error_code, error_message)``.
    """
    if not isinstance(args, dict):
        return None, "", "INVALID_ARGS", "Tool arguments must be a JSON object."
    pattern = args.get("pattern")
    if not isinstance(pattern, str):
        return None, "", "INVALID_ARGS", "Parameter 'pattern' is required and must be a string."
    if not pattern:
        return None, "", "EMPTY_PATTERN", "Parameter 'pattern' must not be empty."
    if len(pattern) > max_length:
        return (
            None,
            "",
            "PATTERN_TOO_LONG",
            f"Pattern length ({len(pattern)}) exceeds max_pattern_len ({max_length}).",
        )
    flags = args.get("flags", "")
    if flags is None:
        flags = ""
    if not isinstance(flags, str):
        return None, "", "INVALID_FLAGS", "Parameter 'flags' must be a string."
    return pattern, flags, None, None


def make_tool_handlers(
    get_runtime_config: Callable[[], dict[str, Any]],
    get_ctx: Callable[[], Any],
) -> dict[str, Callable[..., str]]:
    """Build all four regex-guard tool handlers bound to live config and ctx getters."""

    def handle_audit(args: dict[str, Any], **kwargs: Any) -> str:
        del kwargs
        ctx = get_ctx()
        try:
            cfg = get_runtime_config()
            max_len = int(cfg.get("max_pattern_len", DEFAULT_MAX_PATTERN_LEN))
            pattern, flags, err_code, err_msg = _extract_pattern_and_flags(args, max_len)
            if err_code is not None or pattern is None:
                return _json_error(err_code or "INVALID_ARGS", err_msg or "Invalid arguments.", ctx=ctx)
            dialect = args.get("dialect")
            result = audit_pattern(pattern, flags=flags, max_length=max_len, dialect=dialect)
            return _json_ok(result, ctx=ctx)
        except RegexParseError as err:
            return _json_error(err.code, err.message, ctx=ctx)
        except InvalidFlagsError as err:
            return _json_error("INVALID_FLAGS", str(err), ctx=ctx)
        except InvalidDialectError as err:
            return _json_error("INVALID_ARGS", str(err), ctx=ctx)
        except Exception as err:
            return _json_error("INTERNAL_ERROR", f"Audit failed unexpectedly: {err}", ctx=ctx)

    def handle_explain(args: dict[str, Any], **kwargs: Any) -> str:
        del kwargs
        ctx = get_ctx()
        try:
            cfg = get_runtime_config()
            max_len = int(cfg.get("max_pattern_len", DEFAULT_MAX_PATTERN_LEN))
            pattern, flags, err_code, err_msg = _extract_pattern_and_flags(args, max_len)
            if err_code is not None or pattern is None:
                return _json_error(err_code or "INVALID_ARGS", err_msg or "Invalid arguments.", ctx=ctx)
            result = explain_pattern(pattern, flags=flags, max_length=max_len)
            return _json_ok(result, ctx=ctx)
        except RegexParseError as err:
            return _json_error(err.code, err.message, ctx=ctx)
        except InvalidFlagsError as err:
            return _json_error("INVALID_FLAGS", str(err), ctx=ctx)
        except Exception as err:
            return _json_error("INTERNAL_ERROR", f"Explain failed unexpectedly: {err}", ctx=ctx)

    def handle_test(args: dict[str, Any], **kwargs: Any) -> str:
        del kwargs
        ctx = get_ctx()
        try:
            cfg = get_runtime_config()
            max_len = int(cfg.get("max_pattern_len", DEFAULT_MAX_PATTERN_LEN))
            pattern, flags, err_code, err_msg = _extract_pattern_and_flags(args, max_len)
            if err_code is not None or pattern is None:
                return _json_error(err_code or "INVALID_ARGS", err_msg or "Invalid arguments.", ctx=ctx)

            mode = args.get("mode", "search")
            if not isinstance(mode, str):
                return _json_error("INVALID_ARGS", "Parameter 'mode' must be a string.", ctx=ctx)

            positive = args.get("positive_samples")
            negative = args.get("negative_samples")
            samples = args.get("samples")
            for field_name, val in (
                ("positive_samples", positive),
                ("negative_samples", negative),
                ("samples", samples),
            ):
                if val is not None and not isinstance(val, list):
                    return _json_error(
                        "INVALID_ARGS",
                        f"Parameter '{field_name}' must be an array of strings.",
                        ctx=ctx,
                    )

            raw_timeout = args.get("timeout_ms", DEFAULT_TEST_TIMEOUT_MS)
            if raw_timeout is None:
                raw_timeout = DEFAULT_TEST_TIMEOUT_MS

            result = safe_test_pattern(
                pattern,
                positive_samples=positive,
                negative_samples=negative,
                samples=samples,
                flags=flags,
                mode=mode,
                max_length=max_len,
                timeout_ms=raw_timeout,
                redact_fn=lambda text: redact_text(text, ctx=ctx),
            )
            if not result.get("ok"):
                err = result.get("error", {})
                extra = {k: v for k, v in result.items() if k not in ("ok", "error")}
                return _json_error(
                    str(err.get("code", "INTERNAL_ERROR")),
                    str(err.get("message", "Pattern test failed.")),
                    extra=extra or None,
                    ctx=ctx,
                )
            payload = {k: v for k, v in result.items() if k != "ok"}
            return _json_ok(payload, ctx=ctx)
        except Exception as err:
            return _json_error("INTERNAL_ERROR", f"Pattern test failed unexpectedly: {err}", ctx=ctx)

    def handle_rewrite(args: dict[str, Any], **kwargs: Any) -> str:
        del kwargs
        ctx = get_ctx()
        try:
            cfg = get_runtime_config()
            max_len = int(cfg.get("max_pattern_len", DEFAULT_MAX_PATTERN_LEN))
            pattern, flags, err_code, err_msg = _extract_pattern_and_flags(args, max_len)
            if err_code is not None or pattern is None:
                return _json_error(err_code or "INVALID_ARGS", err_msg or "Invalid arguments.", ctx=ctx)
            result = suggest_rewrites(pattern, flags=flags, max_length=max_len)
            return _json_ok(result, ctx=ctx)
        except RegexParseError as err:
            return _json_error(err.code, err.message, ctx=ctx)
        except InvalidFlagsError as err:
            return _json_error("INVALID_FLAGS", str(err), ctx=ctx)
        except Exception as err:
            return _json_error("INTERNAL_ERROR", f"Rewrite generation failed unexpectedly: {err}", ctx=ctx)

    return {
        "regex_guard_audit": handle_audit,
        "regex_guard_explain": handle_explain,
        "regex_guard_test": handle_test,
        "regex_guard_rewrite": handle_rewrite,
    }


def _split_test_command_args(raw_rest: str) -> tuple[str, str] | None:
    """Split ``<pattern> :: <sample>`` while preserving intentional whitespace in ``<sample>``."""
    if not raw_rest:
        return None
    if " :: " in raw_rest:
        pat_raw, sample = raw_rest.split(" :: ", 1)
        pat_clean = pat_raw.strip()
        return (pat_clean, sample) if pat_clean else None
    rstripped = raw_rest.rstrip()
    if rstripped.endswith(" ::"):
        pat_clean = rstripped[:-3].strip()
        return (pat_clean, "") if pat_clean else None
    if "::" in raw_rest:
        pat_raw, sample = raw_rest.split("::", 1)
        pat_clean = pat_raw.strip()
        sample_clean = sample[1:] if sample.startswith(" ") else sample
        return (pat_clean, sample_clean) if pat_clean else None
    return None


def make_slash_command_handler(
    get_runtime_config: Callable[[], dict[str, Any]],
    get_ctx: Callable[[], Any],
) -> Callable[..., str]:
    """Build the `/regex-guard [audit|explain|rewrite|test|stats|mode|help]` command."""

    def handle_command(raw_args: str = "", **kwargs: Any) -> str:
        del kwargs
        ctx = get_ctx()
        try:
            stripped_lead = raw_args.lstrip() if isinstance(raw_args, str) else ""
            text = stripped_lead.strip()
            if not text or text.lower() in ("help", "-h", "--help"):
                return (
                    "Regex Guard — Static ReDoS & AST Analyzer\n"
                    "Usage:\n"
                    "  /regex-guard audit <pattern>            Audit pattern for ReDoS risk & attack shape\n"
                    "  /regex-guard explain <pattern>          Inspect AST tokens & dialect portability\n"
                    "  /regex-guard rewrite <pattern>          Generate linear-time rewrite suggestions\n"
                    "  /regex-guard test <pattern> :: <sample> Audit then safely test pattern against sample\n"
                    "  /regex-guard stats                      Show read-only audit.jsonl event & risk breakdown\n"
                    "  /regex-guard mode                       Show current guard_mode, threshold & audit count\n"
                    "  /regex-guard help                       Show this help message"
                )

            parts = text.split(None, 1)
            subcmd = parts[0].lower()
            rest = parts[1].strip() if len(parts) > 1 else ""
            cfg = get_runtime_config()
            max_len = int(cfg.get("max_pattern_len", DEFAULT_MAX_PATTERN_LEN))

            if subcmd == "mode":
                recent = read_recent_audit_events(limit=50)
                return (
                    f"Regex Guard status:\n"
                    f"  guard_mode:      {cfg['guard_mode']}\n"
                    f"  risk_threshold:  {cfg['risk_threshold']}\n"
                    f"  max_pattern_len: {cfg['max_pattern_len']}\n"
                    f"  recent_audits:   {len(recent)} recorded in plugin-data/regex-guard/{AUDIT_FILENAME}"
                )

            if subcmd == "stats":
                summary = summarize_audit_events(limit=MAX_AUDIT_ENTRIES)
                rl = summary["risk_levels"]
                rl_str = ", ".join(
                    f"{k}={rl.get(k, 0)}" for k in ("critical", "high", "medium", "low", "safe")
                )
                extra_levels = [
                    f"{redact_text(k, ctx=ctx)}={v}"
                    for k, v in rl.items()
                    if k not in ("critical", "high", "medium", "low", "safe") and v > 0
                ]
                if extra_levels:
                    rl_str = f"{rl_str}, {', '.join(extra_levels)}"

                if not summary["exists"] or summary["total_events"] == 0:
                    source_note = (
                        f"plugin-data/regex-guard/{AUDIT_FILENAME}"
                        if summary["exists"]
                        else f"plugin-data/regex-guard/{AUDIT_FILENAME} (not present)"
                    )
                    return (
                        f"Regex Guard audit stats:\n"
                        f"  source:        {source_note}\n"
                        f"  total_events:  0\n"
                        f"  risk_levels:   {rl_str}\n"
                        f"  modes:         none"
                    )

                modes_str = (
                    ", ".join(f"{redact_text(k, ctx=ctx)}={v}" for k, v in sorted(summary["modes"].items()))
                    or "none"
                )
                top_tools = (
                    ", ".join(
                        f"{redact_text(k, ctx=ctx)}={v}"
                        for k, v in list(summary["tools"].items())[:5]
                    )
                    or "none"
                )
                top_findings = (
                    ", ".join(
                        f"{redact_text(k, ctx=ctx)}={v}"
                        for k, v in list(summary["findings"].items())[:5]
                    )
                    or "none"
                )
                latest_ts = redact_text(str(summary["latest_timestamp"] or "none"), ctx=ctx)
                return (
                    f"Regex Guard audit stats:\n"
                    f"  source:        plugin-data/regex-guard/{AUDIT_FILENAME}\n"
                    f"  total_events:  {summary['total_events']} (bounded max {MAX_AUDIT_ENTRIES})\n"
                    f"  max_risk:      {summary['max_risk_score']}/100\n"
                    f"  risk_levels:   {rl_str}\n"
                    f"  modes:         {modes_str}\n"
                    f"  top_tools:     {top_tools}\n"
                    f"  top_findings:  {top_findings}\n"
                    f"  latest_event:  {latest_ts}"
                )

            if subcmd == "test":
                raw_parts = stripped_lead.split(None, 1)
                raw_rest = raw_parts[1] if len(raw_parts) > 1 else ""
                parsed_args = _split_test_command_args(raw_rest)
                if parsed_args is None:
                    return "Usage: /regex-guard test <pattern> :: <sample>"
                pat_raw, sample = parsed_args
                audit = audit_pattern(pat_raw, max_length=max_len)
                safe_pat = redact_text(pat_raw, ctx=ctx)

                if audit["risk_level"] in ("high", "critical") or audit["risk_score"] >= SAFE_TEST_RISK_LIMIT:
                    lines = [
                        f"Regex Test REFUSED (UNSAFE_PATTERN): `{safe_pat}`",
                        f"  risk_score: {audit['risk_score']}/100 ({audit['risk_level']}, {audit['estimated_complexity']})",
                        f"  reason:     Refused execution due to {audit['risk_level']} ReDoS risk (limit < {SAFE_TEST_RISK_LIMIT}).",
                    ]
                    shape = audit.get("attack_shape")
                    if isinstance(shape, dict):
                        lines.append(
                            f"  attack:     {redact_text(str(shape.get('description', '')), ctx=ctx)}"
                        )
                    try:
                        rw = suggest_rewrites(pat_raw, max_length=max_len)
                        if rw.get("suggestions"):
                            top = rw["suggestions"][0]
                            lines.append(
                                f"  rewrite:    `{redact_text(str(top['rewritten_pattern']), ctx=ctx)}` "
                                f"-> {top['after_risk_score']}/100 ({top['after_complexity']})"
                            )
                    except Exception:
                        pass
                    return "\n".join(lines)

                test_res = safe_test_pattern(
                    pat_raw,
                    samples=[sample],
                    max_length=max_len,
                    redact_fn=lambda s: redact_text(s, ctx=ctx),
                )
                if not test_res.get("ok"):
                    err = test_res.get("error", {})
                    err_code = str(err.get("code", "ERROR"))
                    err_msg = redact_text(str(err.get("message", "Test failed.")), ctx=ctx)
                    if err_code == "REGEX_TIMEOUT" or test_res.get("timed_out"):
                        t_ms = test_res.get("timeout_ms", DEFAULT_TEST_TIMEOUT_MS)
                        lines = [
                            f"Regex Test TIMED OUT (REGEX_TIMEOUT): `{safe_pat}`",
                            f"  timeout_ms: {t_ms} ms (isolated worker terminated)",
                            f"  risk_score: {test_res.get('risk_score', audit['risk_score'])}/100 "
                            f"({test_res.get('risk_level', audit['risk_level'])})",
                            f"  reason:     {err_msg}",
                        ]
                        return "\n".join(lines)
                    safe_code = redact_text(err_code, ctx=ctx)
                    return f"Regex Test error ({safe_code}): {err_msg}"

                entry = test_res["results"][0]
                matched = bool(entry["matched"])
                lines = [
                    f"Regex Test: `{safe_pat}`",
                    f"  risk_score: {test_res['risk_score']}/100 ({test_res['risk_level']})",
                    f"  sample:     {entry['input_preview']!r} ({entry['input_length']} chars)",
                    f"  matched:    {'yes' if matched else 'no'}",
                ]
                if matched and entry["matches"]:
                    first = entry["matches"][0]
                    lines.append(f"  match:      {first['match']!r} span={first['span']}")
                    if first.get("named_groups"):
                        lines.append(f"  named:      {json.dumps(first['named_groups'], ensure_ascii=False)}")
                    elif first.get("groups"):
                        lines.append(f"  groups:     {json.dumps(first['groups'], ensure_ascii=False)}")
                return "\n".join(lines)

            if subcmd == "audit":
                if not rest:
                    return "Usage: /regex-guard audit <pattern>"
                result = audit_pattern(rest, max_length=max_len)
                safe_pat = redact_text(rest, ctx=ctx)
                lines = [
                    f"Regex Audit: `{safe_pat}`",
                    f"  risk_score: {result['risk_score']}/100 ({result['risk_level']})",
                    f"  complexity: {result['estimated_complexity']}",
                    f"  python_re:  {'valid' if result['valid_python_regex'] else redact_text(str(result['python_compile_error']), ctx=ctx)}",
                ]
                shape = result.get("attack_shape")
                if isinstance(shape, dict):
                    lines.append(
                        f"  attack_shape: prefix={redact_text(repr(shape['prefix']), ctx=ctx)} "
                        f"pump={redact_text(repr(shape['pump']), ctx=ctx)} "
                        f"suffix={redact_text(repr(shape['suffix']), ctx=ctx)}"
                    )
                if result["findings"]:
                    lines.append("  findings:")
                    for f in result["findings"][:6]:
                        lines.append(
                            f"    - [{f['severity']}] {f['code']}: {redact_text(str(f['message']), ctx=ctx)}"
                        )
                else:
                    lines.append("  findings: none (linear-time safe)")
                return "\n".join(lines)

            if subcmd == "explain":
                if not rest:
                    return "Usage: /regex-guard explain <pattern>"
                result = explain_pattern(rest, max_length=max_len)
                safe_pat = redact_text(rest, ctx=ctx)
                dialects = ", ".join(
                    f"{k}={'ok' if v['supported'] else 'unsupported'}"
                    for k, v in result["dialect_compatibility"].items()
                )
                lines = [
                    f"Regex Explain: `{safe_pat}`",
                    f"  summary:  {redact_text(str(result['summary']), ctx=ctx)}",
                    f"  dialects: {dialects}",
                ]
                for tok in result["tokens"][:12]:
                    safe_raw = redact_text(str(tok["raw"]), ctx=ctx)
                    safe_desc = redact_text(str(tok["description"]), ctx=ctx)
                    lines.append(f"    - [{tok['type']}] {safe_raw!r}: {safe_desc}")
                if len(result["tokens"]) > 12:
                    lines.append(f"    ... ({len(result['tokens']) - 12} more tokens)")
                return "\n".join(lines)

            if subcmd == "rewrite":
                if not rest:
                    return "Usage: /regex-guard rewrite <pattern>"
                result = suggest_rewrites(rest, max_length=max_len)
                safe_pat = redact_text(rest, ctx=ctx)
                lines = [
                    f"Regex Rewrite: `{safe_pat}`",
                    f"  before: {result['original_risk_score']}/100 ({result['original_risk_level']}, {result['original_complexity']})",
                ]
                if result["suggestions"]:
                    for item in result["suggestions"][:5]:
                        safe_rw = redact_text(str(item["rewritten_pattern"]), ctx=ctx)
                        safe_rat = redact_text(str(item["rationale"]), ctx=ctx)
                        lines.append(
                            f"  - `{safe_rw}` -> {item['after_risk_score']}/100 "
                            f"({item['after_risk_level']}, {item['after_complexity']}): {safe_rat}"
                        )
                else:
                    lines.append(f"  guidance: {result['guidance']}")
                return "\n".join(lines)

            return (
                f"Unknown subcommand {redact_text(subcmd, ctx=ctx)!r}. "
                "Use `/regex-guard audit <pattern>`, `/regex-guard explain <pattern>`, "
                "`/regex-guard rewrite <pattern>`, `/regex-guard test <pattern> :: <sample>`, "
                "`/regex-guard stats`, `/regex-guard mode`, or `/regex-guard help`."
            )
        except RegexParseError as err:
            return f"Regex parse error ({err.code}): {redact_text(err.message, ctx=ctx)}"
        except Exception as err:
            return f"Regex Guard command error: {redact_text(str(err), ctx=ctx)}"

    return handle_command
