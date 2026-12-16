"""Comprehensive tests for Hermes Regex Guard (analyzer, tools, hooks, command, security, manifest)."""

from __future__ import annotations

import concurrent.futures
import importlib.util
import json
import os
import stat
import subprocess
import sys
import time
import types
from pathlib import Path
from typing import Any

import pytest

PLUGIN_ROOT = Path(__file__).resolve().parent.parent


def _load_plugin_package():
    """Import the plugin directory as a proper package without relying on sys.path hacks."""
    pkg_name = "hermes_regex_guard_pkg"
    if pkg_name in sys.modules:
        return sys.modules[pkg_name]
    spec = importlib.util.spec_from_file_location(
        pkg_name,
        PLUGIN_ROOT / "__init__.py",
        submodule_search_locations=[str(PLUGIN_ROOT)],
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[pkg_name] = module
    spec.loader.exec_module(module)
    return module


plugin = _load_plugin_package()
analyzer = sys.modules[f"{plugin.__name__}.analyzer"]
storage = sys.modules[f"{plugin.__name__}.storage"]
schemas = sys.modules[f"{plugin.__name__}.schemas"]


class StubContext:
    """Minimal PluginContext stub capturing registrations, config, and redaction calls."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self._config = dict(config or {})
        self.tools: dict[str, dict[str, Any]] = {}
        self.hooks: dict[str, list[Any]] = {}
        self.commands: dict[str, dict[str, Any]] = {}
        self.skills: dict[str, dict[str, Any]] = {}
        self.unload_callbacks: list[Any] = []
        self.redact_calls: int = 0

    def register_tool(
        self,
        name: str,
        toolset: str,
        schema: dict[str, Any],
        handler: Any,
        description: str = "",
        **kwargs: Any,
    ) -> None:
        self.tools[name] = {
            "toolset": toolset,
            "schema": schema,
            "handler": handler,
            "description": description,
            "kwargs": kwargs,
        }

    def register_hook(self, hook_name: str, callback: Any, **kwargs: Any) -> None:
        self.hooks.setdefault(hook_name, []).append(callback)

    def get_config(self, key: str, default: Any = None) -> Any:
        return self._config.get(key, default)

    def redact_text(self, text: str, *, force: bool = False) -> str:
        self.redact_calls += 1
        marker = "sk-" + "live_secret1234567890abcdef"
        return text.replace(marker, "<ctx-redacted>")

    def register_command(self, name: str, handler: Any, description: str = "", args_hint: str = "", **kwargs: Any) -> None:
        self.commands[name] = {
            "handler": handler,
            "description": description,
            "args_hint": args_hint,
        }

    def register_skill(self, name: str, path: Path, description: str = "", **kwargs: Any) -> None:
        self.skills[name] = {"path": Path(path), "description": description}

    def on_unload(self, callback: Any) -> None:
        self.unload_callbacks.append(callback)


class MinimalContext:
    """Bare-minimum context stub lacking optional register_command/register_skill/on_unload/redact_text."""

    def __init__(self) -> None:
        self.tools: dict[str, Any] = {}
        self.hooks: dict[str, list[Any]] = {}

    def register_tool(self, name: str, toolset: str, schema: dict[str, Any], handler: Any, **kwargs: Any) -> None:
        self.tools[name] = handler

    def register_hook(self, hook_name: str, callback: Any, **kwargs: Any) -> None:
        self.hooks.setdefault(hook_name, []).append(callback)


@pytest.fixture
def isolated_hermes_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "hermes-home"
    home.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HERMES_HOME", str(home))
    monkeypatch.setattr(storage, "_resolve_hermes_home", lambda: home)
    return home


def _register_with_config(config: dict[str, Any] | None = None) -> StubContext:
    ctx = StubContext(config=config)
    plugin.register(ctx)
    return ctx


# ── 1. Catastrophic & Structural ReDoS Detection Tests ─────────────────────


def test_audit_nested_quantifier_plus_plus():
    res = analyzer.audit_pattern("(a+)+$")
    assert res["risk_score"] >= 85
    assert res["risk_level"] == "critical"
    assert res["estimated_complexity"] == "O(2^n)"
    assert res["safe_for_execution"] is False
    assert any(f["code"] == "NESTED_QUANTIFIER" for f in res["findings"])


def test_audit_nested_quantifier_star_star():
    res = analyzer.audit_pattern("(a*)*")
    assert res["risk_score"] >= 85
    assert res["risk_level"] == "critical"
    assert res["estimated_complexity"] == "O(2^n)"
    assert any(f["code"] == "NESTED_QUANTIFIER" for f in res["findings"])


def test_audit_nested_quantifier_braces():
    res = analyzer.audit_pattern("([a-z]+){2,}")
    assert res["risk_score"] >= 85
    assert res["risk_level"] == "critical"
    assert res["estimated_complexity"] == "O(2^n)"
    assert any(f["code"] == "NESTED_QUANTIFIER" for f in res["findings"])


def test_audit_nested_quantifier_with_optional_separator():
    res = analyzer.audit_pattern("(a+b?)+")
    assert res["risk_score"] >= 85
    assert res["risk_level"] == "critical"
    assert res["estimated_complexity"] == "O(2^n)"
    assert any(f["code"] == "NESTED_QUANTIFIER" for f in res["findings"])


def test_audit_overlapping_alternation_a_aa():
    res = analyzer.audit_pattern("(a|aa)+$")
    assert res["risk_score"] >= 85
    assert res["risk_level"] == "critical"
    assert res["estimated_complexity"] == "O(2^n)"
    assert any(f["code"] == "OVERLAPPING_ALTERNATION" for f in res["findings"])


def test_audit_overlapping_alternation_word_subset():
    res = analyzer.audit_pattern(r"(\w|[a-z])+")
    assert res["risk_score"] >= 85
    assert res["risk_level"] == "critical"
    assert res["estimated_complexity"] == "O(2^n)"
    assert any(f["code"] == "OVERLAPPING_ALTERNATION" for f in res["findings"])


def test_audit_overlapping_alternation_prefix():
    res = analyzer.audit_pattern("(a|ab)*")
    assert res["risk_score"] >= 85
    assert res["risk_level"] == "critical"
    assert res["estimated_complexity"] == "O(2^n)"
    assert any(f["code"] == "OVERLAPPING_ALTERNATION" for f in res["findings"])


def test_audit_adjacent_ambiguous_wildcards():
    res = analyzer.audit_pattern(".*.*=")
    assert 70 <= res["risk_score"] < 80
    assert res["risk_level"] == "high"
    assert res["estimated_complexity"] == "O(n^2)"
    assert res["safe_for_execution"] is False
    assert any(f["code"] == "ADJACENT_AMBIGUOUS_QUANTIFIERS" for f in res["findings"])


def test_audit_adjacent_ambiguous_shorthands():
    for pat in (r"\s+\s+", r"\w+\w+"):
        res = analyzer.audit_pattern(pat)
        assert res["risk_score"] >= 70
        assert res["risk_level"] == "high"
        assert res["estimated_complexity"] == "O(n^2)"
        assert any(f["code"] == "ADJACENT_AMBIGUOUS_QUANTIFIERS" for f in res["findings"])


def test_audit_quantified_backreference():
    res = analyzer.audit_pattern(r"(\w+)\1+")
    assert res["risk_score"] >= 80
    assert res["risk_level"] == "critical"
    assert any(f["code"] == "QUANTIFIED_BACKREFERENCE" for f in res["findings"])


def test_audit_unanchored_leading_trailing_wildcards():
    res = analyzer.audit_pattern(".*error.*")
    assert 1 <= res["risk_score"] < 60
    assert res["risk_level"] in ("low", "medium")
    assert any(f["code"] == "UNANCHORED_WILDCARD" for f in res["findings"])


def test_audit_safe_linear_patterns():
    safe_patterns = [
        r"^[a-z0-9_-]{1,64}$",
        r"^(?:[a-z0-9-]+\.)+[a-z]{2,}$",
        r"^(cat|car)+$",
        r"^\d{4}-\d{2}-\d{2}$",
    ]
    for pat in safe_patterns:
        res = analyzer.audit_pattern(pat)
        assert res["risk_score"] == 0, f"Expected safe score for {pat}, got {res}"
        assert res["risk_level"] == "safe"
        assert res["estimated_complexity"] == "O(n)"
        assert res["safe_for_execution"] is True


def test_audit_excessive_pattern_length_warning():
    long_pat = "^" + ("a" * 520) + "$"
    res = analyzer.audit_pattern(long_pat)
    assert any(f["code"] == "EXCESSIVE_LENGTH" for f in res["findings"])
    assert res["risk_level"] == "low"


# ── 2. AST Explainer & Dialect Portability Tests ───────────────────────────


def test_explain_captures_and_dialects_python_named():
    res = analyzer.explain_pattern(r"^(?P<env>prod|dev)-(?P<id>\d{1,6})$")
    assert res["valid_python_regex"] is True
    assert len(res["capture_groups"]) == 2
    assert res["capture_groups"][0]["name"] == "env"
    assert res["capture_groups"][1]["name"] == "id"
    assert res["dialect_compatibility"]["python_re"]["supported"] is True
    assert res["dialect_compatibility"]["js_regexp"]["supported"] is False
    assert res["dialect_compatibility"]["re2_rust"]["supported"] is True


def test_explain_flags_re2_incompatible_lookaround_and_backref():
    res = analyzer.explain_pattern(r"(?=\w+)(\w+)=\1")
    re2 = res["dialect_compatibility"]["re2_rust"]
    assert re2["supported"] is False
    notes_joined = " ".join(re2["notes"]).lower()
    assert "backreference" in notes_joined
    assert "lookaround" in notes_joined


# ── 3. Safe Rewrite Advisor Tests ──────────────────────────────────────────


def test_rewrite_nested_and_overlapping_patterns():
    cases = [
        ("(a+)+$", "a+$"),
        ("([a-z]+){2,}", "[a-z]{2,}"),
        ("(a|aa)+$", "a+$"),
        (r"(\w|[a-z])+", r"\w+"),
        ("(a|ab)*", "(?:ab?)*"),
        (".*.*=", "[^=]*="),
        (r"\s+\s+", r"\s{2,}"),
        ("(a+b?)+", "a+(?:ba+)*b?"),
    ]
    for bad_pat, expected_rewrite in cases:
        res = analyzer.suggest_rewrites(bad_pat)
        assert res["needs_rewrite"] is True
        assert res["suggestions"], f"No rewrite suggested for {bad_pat}"
        rewritten_list = [s["rewritten_pattern"] for s in res["suggestions"]]
        assert expected_rewrite in rewritten_list, f"{bad_pat} -> {rewritten_list}"
        best = res["suggestions"][0]
        assert best["after_risk_score"] < res["original_risk_score"]
        assert best["after_complexity"] == "O(n)"


def test_rewrite_safe_pattern_needs_no_change():
    res = analyzer.suggest_rewrites(r"^[a-z0-9_-]{1,64}$")
    assert res["needs_rewrite"] is False
    assert res["original_risk_score"] == 0
    assert res["suggestions"] == []


# ── 4. Safe Bounded Pattern Tester Tests ───────────────────────────────────


def test_safe_test_executes_safe_pattern_with_assertions():
    res = analyzer.safe_test_pattern(
        r"^(?P<prefix>[a-z]+)-(?P<num>\d+)$",
        positive_samples=["abc-123", "xyz-42"],
        negative_samples=["ABC-123", "abc_123"],
        mode="fullmatch",
    )
    assert res["ok"] is True
    assert res["summary"]["all_assertions_passed"] is True
    assert res["summary"]["passed"] == 4
    assert res["summary"]["failed"] == 0
    first_match = res["results"][0]["matches"][0]
    assert first_match["named_groups"] == {"prefix": "abc", "num": "123"}
    assert first_match["span"] == [0, 7]


def test_safe_test_refuses_catastrophic_patterns():
    for bad in ("(a+)+$", "(a|aa)+$", ".*.*="):
        res = analyzer.safe_test_pattern(bad, positive_samples=["a" * 30 + "!"])
        assert res["ok"] is False
        assert res["error"]["code"] == "UNSAFE_PATTERN"
        assert "audit" in res


def test_safe_test_enforces_sample_count_and_size_bounds():
    too_many = analyzer.safe_test_pattern(r"^[a-z]+$", samples=["abc"] * 51)
    assert too_many["ok"] is False
    assert too_many["error"]["code"] == "INPUT_LIMIT_EXCEEDED"

    too_big = analyzer.safe_test_pattern(r"^[a-z]+$", samples=["a" * (16 * 1024 + 1)])
    assert too_big["ok"] is False
    assert too_big["error"]["code"] == "INPUT_LIMIT_EXCEEDED"


# ── 5. Tool Handler Contract & Error Handling Tests ────────────────────────


def test_tool_handlers_return_valid_json_and_never_raise(isolated_hermes_home: Path):
    ctx = _register_with_config({"max_pattern_len": 120})
    audit_fn = ctx.tools["regex_guard_audit"]["handler"]
    explain_fn = ctx.tools["regex_guard_explain"]["handler"]
    test_fn = ctx.tools["regex_guard_test"]["handler"]
    rewrite_fn = ctx.tools["regex_guard_rewrite"]["handler"]

    # Valid calls
    audit_out = json.loads(audit_fn({"pattern": "(a+)+$"}))
    assert audit_out["ok"] is True
    assert audit_out["risk_level"] == "critical"

    explain_out = json.loads(explain_fn({"pattern": r"^\d+$"}))
    assert explain_out["ok"] is True
    assert explain_out["valid_python_regex"] is True

    rewrite_out = json.loads(rewrite_fn({"pattern": "(a|aa)+$"}))
    assert rewrite_out["ok"] is True
    assert rewrite_out["suggestions"][0]["rewritten_pattern"] == "a+$"

    # Malformed inputs never raise
    bad_args = json.loads(audit_fn("not-a-dict"))  # type: ignore[arg-type]
    assert bad_args["ok"] is False
    assert bad_args["error"]["code"] == "INVALID_ARGS"

    empty_pat = json.loads(audit_fn({"pattern": ""}))
    assert empty_pat["ok"] is False
    assert empty_pat["error"]["code"] == "EMPTY_PATTERN"

    too_long = json.loads(audit_fn({"pattern": "a" * 121}))
    assert too_long["ok"] is False
    assert too_long["error"]["code"] == "PATTERN_TOO_LONG"

    bad_regex = json.loads(explain_fn({"pattern": "([unclosed"}))
    assert bad_regex["ok"] is False
    assert bad_regex["error"]["code"] == "INVALID_REGEX"

    bad_flags = json.loads(test_fn({"pattern": "^a$", "flags": "z"}))
    assert bad_flags["ok"] is False
    assert bad_flags["error"]["code"] == "INVALID_FLAGS"


def test_secret_redaction_in_test_output_and_audit_log(isolated_hermes_home: Path):
    ctx = _register_with_config({"guard_mode": "audit", "risk_threshold": 80})
    test_fn = ctx.tools["regex_guard_test"]["handler"]

    synthetic_token = "sk-" + "live_secret1234567890abcdef"
    sample_with_secret = f"token={synthetic_token} url=https://alice:supersecret99@example.com/api"
    out = json.loads(test_fn({"pattern": r"token=\S+", "samples": [sample_with_secret]}))
    assert out["ok"] is True
    serialized = json.dumps(out)
    assert synthetic_token not in serialized
    assert "supersecret99" not in serialized
    assert ctx.redact_calls >= 1


# ── 6. pre_tool_call Hook Mode Tests (off / audit / approve / block) ───────


def test_hook_mode_off_is_noop(isolated_hermes_home: Path):
    ctx = _register_with_config({"guard_mode": "off", "risk_threshold": 80})
    hook = ctx.hooks["pre_tool_call"][0]
    decision = hook(tool_name="search_files", args={"pattern": "(a+)+$"})
    assert decision is None
    assert not (isolated_hermes_home / "plugin-data" / "regex-guard" / "audit.jsonl").exists()


def test_hook_mode_audit_logs_without_blocking(isolated_hermes_home: Path):
    ctx = _register_with_config({"guard_mode": "audit", "risk_threshold": 80})
    hook = ctx.hooks["pre_tool_call"][0]
    decision = hook(tool_name="search_files", args={"pattern": "(a+)+$"}, extra_future_field=True)
    assert decision is None
    log_path = isolated_hermes_home / "plugin-data" / "regex-guard" / "audit.jsonl"
    assert log_path.exists()
    events = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line]
    assert len(events) == 1
    assert events[0]["mode"] == "audit"
    assert events[0]["tool_name"] == "search_files"
    assert events[0]["risk_score"] >= 85


def test_hook_mode_approve_escalates_high_risk(isolated_hermes_home: Path):
    ctx = _register_with_config({"guard_mode": "approve", "risk_threshold": 80})
    hook = ctx.hooks["pre_tool_call"][0]
    decision = hook(tool_name="grep", args={"regex": "(a|aa)+$"})
    assert isinstance(decision, dict)
    assert decision["action"] == "approve"
    assert decision["rule_key"] == "regex-guard:grep:OVERLAPPING_ALTERNATION"
    assert "risk_score" in decision["message"]
    assert "a+$" in decision["message"]


def test_hook_mode_block_refuses_high_risk(isolated_hermes_home: Path):
    ctx = _register_with_config({"guard_mode": "block", "risk_threshold": 70})
    hook = ctx.hooks["pre_tool_call"][0]
    decision = hook(tool_name="ripgrep", args={"pattern": ".*.*="})
    assert isinstance(decision, dict)
    assert decision["action"] == "block"
    assert "ripgrep" in decision["message"]


def test_hook_ignores_safe_patterns_non_search_tools_and_literal_flags(isolated_hermes_home: Path):
    ctx = _register_with_config({"guard_mode": "block", "risk_threshold": 80})
    hook = ctx.hooks["pre_tool_call"][0]

    # Safe regex on search tool
    assert hook(tool_name="search_files", args={"pattern": r"^[a-z0-9_-]{1,64}$"}) is None
    # Non-search tool with catastrophic string
    assert hook(tool_name="write_file", args={"pattern": "(a+)+$"}) is None
    # Explicit literal search mode
    assert hook(tool_name="grep", args={"pattern": "(a+)+$", "fixed_strings": True}) is None
    assert hook(tool_name="find_in_files", args={"pattern": "(a+)+$", "literal": True}) is None
    # Non-dict args never crash
    assert hook(tool_name="grep", args=None) is None


# ── 7. Slash Command, Lifecycle & Minimal Context Stub Tests ───────────────


def test_slash_command_subcommands(isolated_hermes_home: Path):
    ctx = _register_with_config({"guard_mode": "audit", "risk_threshold": 80})
    cmd = ctx.commands["regex-guard"]["handler"]

    help_text = cmd("help")
    assert "/regex-guard audit" in help_text

    mode_text = cmd("mode")
    assert "guard_mode:" in mode_text
    assert "audit" in mode_text

    audit_text = cmd("audit (a+)+$")
    assert "critical" in audit_text
    assert "NESTED_QUANTIFIER" in audit_text

    explain_text = cmd(r"explain ^(?P<id>\d+)$")
    assert "dialects:" in explain_text
    assert "python_re=ok" in explain_text

    unknown_text = cmd("bogus")
    assert "Unknown subcommand" in unknown_text


def test_minimal_ctx_stub_and_unload_cleanup():
    minimal = MinimalContext()
    plugin.register(minimal)
    assert set(minimal.tools.keys()) == {
        "regex_guard_audit",
        "regex_guard_explain",
        "regex_guard_test",
        "regex_guard_rewrite",
    }
    assert "pre_tool_call" in minimal.hooks

    full = _register_with_config()
    assert len(full.unload_callbacks) == 1
    assert "regex-guard" in full.skills
    assert full.skills["regex-guard"]["path"].exists()
    full.unload_callbacks[0]()
    assert plugin._get_active_ctx() is None


def test_audit_log_rotation_bounds_file(isolated_hermes_home: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(storage, "MAX_AUDIT_ENTRIES", 10)
    for i in range(16):
        storage.append_audit_event({"event": "test", "seq": i})
    events = storage.read_recent_audit_events(limit=50)
    assert len(events) <= 10
    assert events[-1]["seq"] == 15


# ── 8. Manifest & Schema Parity Contract Tests ─────────────────────────────


def test_manifest_v2_parity_with_registrations():
    yaml_mod = pytest.importorskip("yaml")
    manifest = yaml_mod.safe_load((PLUGIN_ROOT / "plugin.yaml").read_text(encoding="utf-8"))

    assert manifest["name"] == "regex-guard"
    assert manifest["version"] == "1.2.0"
    assert plugin.__version__ == "1.2.0"
    assert manifest["manifest_version"] == 2
    assert manifest["api_version"] == 1
    assert manifest["license"] == "MIT"
    assert "provides_middleware" not in manifest

    ctx = _register_with_config()
    assert sorted(manifest["provides_tools"]) == sorted(ctx.tools.keys())
    assert sorted(manifest["provides_hooks"]) == sorted(ctx.hooks.keys())
    expected_schemas = {
        "regex_guard_audit": schemas.REGEX_GUARD_AUDIT_SCHEMA,
        "regex_guard_explain": schemas.REGEX_GUARD_EXPLAIN_SCHEMA,
        "regex_guard_test": schemas.REGEX_GUARD_TEST_SCHEMA,
        "regex_guard_rewrite": schemas.REGEX_GUARD_REWRITE_SCHEMA,
    }
    for tool_name, entry in ctx.tools.items():
        assert entry["toolset"] == "regex_guard"
        assert entry["schema"] == expected_schemas[tool_name]
        assert entry["schema"]["name"] == tool_name
    assert set(manifest["config_schema"].keys()) == {"guard_mode", "risk_threshold", "max_pattern_len"}


# ── 9. Real-World Benign Regexes (Zero False Positives) ────────────────────


def test_audit_benign_real_world_patterns_zero_false_positives():
    benign_patterns = {
        "email_simple": r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$",
        "email_html5": (
            r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@"
            r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
            r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$"
        ),
        "uuid": r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$",
        "semver": (
            r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
            r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
            r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$"
        ),
        "iso8601": r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$",
        "url": r"^https?://(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?::\d{1,5})?(?:/[^\s?#]*)?(?:\?[^\s#]*)?(?:#[^\s]*)?$",
        "ipv4": r"^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$",
        "slug": r"^[a-z0-9]+(?:-[a-z0-9]+)*$",
        "small_bounded": r"^([a-z]{1,2}){1,3}$",
    }
    for name, pat in benign_patterns.items():
        res = analyzer.audit_pattern(pat)
        assert res["risk_score"] == 0, f"False positive on {name}: {res}"
        assert res["risk_level"] == "safe"
        assert res["estimated_complexity"] == "O(n)"
        assert res["safe_for_execution"] is True


# ── 10. Adversarial Parser DoS, Edge Cases & ReDoS Bypass Hardening ────────


def test_adversarial_deep_nesting_and_quantifier_overflow_never_crash():
    ctx = _register_with_config({"max_pattern_len": 10000})
    audit_fn = ctx.tools["regex_guard_audit"]["handler"]

    # Deep nesting: 500 parens must raise MAX_DEPTH_EXCEEDED, never RecursionError
    deep = "(" * 500 + "a" + ")" * 500
    out_deep = json.loads(audit_fn({"pattern": deep}))
    assert out_deep["ok"] is False
    assert out_deep["error"]["code"] == "MAX_DEPTH_EXCEEDED"

    # Massive quantifier: {999999999} and 5000-digit int must return QUANTIFIER_OVERFLOW
    for pat in ("a{999999999}", "a{" + "9" * 5000 + "}"):
        out_q = json.loads(audit_fn({"pattern": pat}))
        assert out_q["ok"] is False
        assert out_q["error"]["code"] == "QUANTIFIER_OVERFLOW"

    # Large valid quantifiers trigger EXCESSIVE_QUANTIFIER and are refused by safe_test_pattern
    for pat in ("a{50000}", "(a{1000}){1000}"):
        res = analyzer.audit_pattern(pat)
        assert res["risk_score"] >= 70
        assert any(f["code"] == "EXCESSIVE_QUANTIFIER" for f in res["findings"])
        test_res = analyzer.safe_test_pattern(pat, samples=["a" * 20])
        assert test_res["ok"] is False
        assert test_res["error"]["code"] == "UNSAFE_PATTERN"


def test_parser_strictness_char_classes_escapes_and_multiple_repeats():
    # Escaped ] and - and \b and \0 inside character class parse cleanly
    res = analyzer.audit_pattern(r"^[a\]b\-c\b\0]+$")
    assert res["risk_score"] == 0
    assert res["valid_python_regex"] is True

    # Raw NUL byte handled without crash and flagged in dialect notes
    exp = analyzer.explain_pattern("a\x00b")
    assert exp["valid_python_regex"] is True
    assert any("NUL" in n for n in exp["dialect_compatibility"]["pcre"]["notes"])

    # Malformed constructs raise RegexParseError cleanly
    for bad in ("((abc", "[a-z", "abc)", "[z-a]+", "a{1}{2}", "a+{2}", "a\\"):
        with pytest.raises(analyzer.RegexParseError):
            analyzer.parse_regex(bad)


def test_redos_bypasses_bounded_nested_alt_verbose_and_ignorecase():
    # (a+|b+)+ detected and rewritten to linear (?:a|b)+
    res_alt = analyzer.audit_pattern("(a+|b+)+$")
    assert res_alt["risk_score"] >= 85
    assert res_alt["estimated_complexity"] == "O(2^n)"
    rw_alt = analyzer.suggest_rewrites("(a+|b+)+$")
    assert rw_alt["suggestions"]
    assert rw_alt["suggestions"][0]["rewritten_pattern"] == "(?:a|b)+$"
    assert rw_alt["suggestions"][0]["after_risk_score"] == 0

    # Bounded nested quantifiers must be detected & refused by safe_test_pattern
    for pat in ("(a{1,50}){1,50}$", "(a?){30}a{30}"):
        res = analyzer.audit_pattern(pat)
        assert res["risk_score"] >= 80
        assert res["estimated_complexity"] == "O(2^n)"
        test_res = analyzer.safe_test_pattern(pat, positive_samples=["a" * 35 + "!"])
        assert test_res["ok"] is False
        assert test_res["error"]["code"] == "UNSAFE_PATTERN"

    # Disjoint delimiter does NOT excuse ambiguous interior
    for pat in (r"^(?:\.(?:a+|a+))*$", r"^(?:\.[a-z]+[a-z]+)*$"):
        res = analyzer.audit_pattern(pat)
        assert res["risk_score"] >= 85
        assert res["estimated_complexity"] == "O(2^n)"

    # Verbose mode (external flags="x" and inline (?x)) cannot bypass nested quantifier detection
    res_vx = analyzer.audit_pattern("(\n  a+  # inner\n)+$", flags="x")
    assert res_vx["risk_score"] >= 85
    res_ix = analyzer.audit_pattern("(?x)(\n  a+\n)+$")
    assert res_ix["risk_score"] >= 85
    # Verbose comment after quantifier does not leak into quantifier token raw text
    exp_vx = analyzer.explain_pattern("a+ # trailing comment\n", flags="x")
    quant_tokens = [t for t in exp_vx["tokens"] if t["type"] == "quantifier"]
    assert quant_tokens and quant_tokens[0]["raw"] == "+"

    # Case-insensitive (flags="i" and inline (?i)) catches overlapping alternation & adjacent quantifiers
    assert analyzer.audit_pattern("(a|A)+$", flags="i")["risk_score"] >= 85
    assert analyzer.audit_pattern("(?i)(a|A)+$")["risk_score"] >= 85
    assert analyzer.audit_pattern("[a-z]+[A-Z]+$", flags="i")["risk_score"] >= 70

    # JS/PCRE named backreference quantified
    res_k = analyzer.audit_pattern(r"(?<w>\w+)\k<w>+")
    assert res_k["risk_score"] >= 80
    assert any(f["code"] == "QUANTIFIED_BACKREFERENCE" for f in res_k["findings"])


# ── 11. Hermes Hook Contract, Glob Skip, Evasion Defense & Config Safety ───


def test_hook_skips_search_files_glob_mode_and_blocks_evasion_payloads(isolated_hermes_home: Path):
    ctx = _register_with_config({"guard_mode": "block", "risk_threshold": 80, "max_pattern_len": 200})
    hook = ctx.hooks["pre_tool_call"][0]

    # Hermes built-in search_files target="files" is glob mode -> skipped
    assert hook(tool_name="search_files", args={"pattern": "(a+)+*", "target": "files"}) is None
    # search_files target="content" (and default omitted target) -> enforced
    blocked = hook(tool_name="search_files", args={"pattern": "(a+)+$", "target": "content"})
    assert isinstance(blocked, dict) and blocked["action"] == "block"

    # Evasion payloads exceeding max_pattern_len / depth / quantifier cap cannot bypass block mode
    for evasion_pat, expected_code in (
        ("(a+)+$" + "b" * 220, "PATTERN_TOO_LONG"),
        ("(" * 70 + "a" + ")" * 70, "MAX_DEPTH_EXCEEDED"),
        ("a{999999999}", "QUANTIFIER_OVERFLOW"),
    ):
        dec = hook(tool_name="search_files", args={"pattern": evasion_pat})
        assert isinstance(dec, dict) and dec["action"] == "block"
        assert expected_code in dec["message"]

    # Ordinary syntax typo is not false-blocked
    assert hook(tool_name="search_files", args={"pattern": "([unclosed"}) is None

    # Case-insensitive search flag catches (a|A)+$
    ci_dec = hook(tool_name="grep", args={"pattern": "(a|A)+$", "ignore_case": True})
    assert isinstance(ci_dec, dict) and ci_dec["action"] == "block"

    # Non-string tool_name never crashes
    assert hook(tool_name=12345, args={"pattern": "(a+)+$"}) is None  # type: ignore[arg-type]


def test_config_rejects_booleans_and_unload_is_identity_scoped():
    ctx1 = _register_with_config({"risk_threshold": True, "max_pattern_len": False})
    cfg = plugin._read_config(ctx1)
    assert cfg["risk_threshold"] == plugin.DEFAULT_RISK_THRESHOLD
    assert cfg["max_pattern_len"] == analyzer.DEFAULT_MAX_PATTERN_LEN

    # Registering a newer ctx2 and firing old ctx1's unload must not clear ctx2
    ctx2 = _register_with_config({"guard_mode": "block"})
    ctx1.unload_callbacks[0]()
    assert plugin._get_active_ctx() is ctx2
    ctx2.unload_callbacks[0]()
    assert plugin._get_active_ctx() is None


# ── 12. Storage Symlink Defense, Permissions, ImportError Safety & Scrubbing ─


def test_storage_refuses_symlinks_on_dirs_and_audit_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    outside = tmp_path / "outside.txt"
    outside.write_text("do-not-touch\n", encoding="utf-8")

    # 1. Symlinked audit.jsonl
    home1 = tmp_path / "home1"
    pdir1 = home1 / "plugin-data" / "regex-guard"
    pdir1.mkdir(parents=True)
    (pdir1 / "audit.jsonl").symlink_to(outside)
    monkeypatch.setattr(storage, "_resolve_hermes_home", lambda: home1)
    assert storage.append_audit_event({"event": "test"}) is None
    assert storage.read_recent_audit_events(limit=10) == []
    assert outside.read_text(encoding="utf-8") == "do-not-touch\n"

    # 2. Symlinked plugin-data/regex-guard directory
    outside_dir = tmp_path / "outside-dir"
    outside_dir.mkdir()
    home2 = tmp_path / "home2"
    (home2 / "plugin-data").mkdir(parents=True)
    (home2 / "plugin-data" / "regex-guard").symlink_to(outside_dir)
    monkeypatch.setattr(storage, "_resolve_hermes_home", lambda: home2)
    assert storage.append_audit_event({"event": "test"}) is None
    assert storage.read_recent_audit_events(limit=10) == []
    assert not (outside_dir / "audit.jsonl").exists()

    # 3. Symlinked plugin-data parent directory
    home3 = tmp_path / "home3"
    home3.mkdir()
    (home3 / "plugin-data").symlink_to(outside_dir)
    monkeypatch.setattr(storage, "_resolve_hermes_home", lambda: home3)
    assert storage.append_audit_event({"event": "test"}) is None
    assert storage.read_recent_audit_events(limit=10) == []


def test_storage_mkdir_under_hermes_home_calltime_importerror_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    home = tmp_path / "partial-hermes-home"
    home.mkdir()

    fake_hc = types.ModuleType("hermes_constants")
    fake_hc.get_hermes_home = lambda: home  # type: ignore[attr-defined]

    def _boom(_path: Path) -> Path:
        raise ImportError("No module named 'hermes_dir_acl'")

    fake_hc.mkdir_under_hermes_home = _boom  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "hermes_constants", fake_hc)

    resolved = storage.get_plugin_data_dir(create=True)
    assert resolved == home / "plugin-data" / "regex-guard"
    assert resolved.is_dir()


def test_storage_readonly_mode_does_not_create_dirs_and_audit_is_0600(
    isolated_hermes_home: Path, monkeypatch: pytest.MonkeyPatch
):
    # Read on fresh home creates nothing
    assert storage.read_recent_audit_events(limit=10) == []
    assert not (isolated_hermes_home / "plugin-data").exists()

    ctx = _register_with_config({"guard_mode": "audit"})
    cmd = ctx.commands["regex-guard"]["handler"]
    assert "recent_audits:   0" in cmd("mode")
    assert not (isolated_hermes_home / "plugin-data").exists()

    # Writing creates 0o600 file and preserves 0o600 after atomic rotation
    monkeypatch.setattr(storage, "MAX_AUDIT_ENTRIES", 4)
    for i in range(7):
        p = storage.append_audit_event({"event": "perm_test", "seq": i})
        assert p is not None
    log_path = isolated_hermes_home / "plugin-data" / "regex-guard" / "audit.jsonl"
    if os.name == "posix":
        mode = stat.S_IMODE(log_path.stat().st_mode)
        assert mode == 0o600


def test_redaction_scrubs_home_paths_and_unsafe_error_payloads_without_clobbering_identifiers(
    isolated_hermes_home: Path,
):
    ctx = _register_with_config({"guard_mode": "audit"})
    test_fn = ctx.tools["regex_guard_test"]["handler"]
    explain_fn = ctx.tools["regex_guard_explain"]["handler"]
    cmd = ctx.commands["regex-guard"]["handler"]

    # Home paths scrubbed across Linux, macOS, Windows (assembled dynamically for scanner hygiene)
    linux_path = "/" + "home/" + "alice/key"
    macos_path = "/" + "Users/" + "bob/secret"
    win_path = "C:\\" + "Users\\" + "carol\\AppData"
    scrubbed = storage.redact_text(
        f"paths: {linux_path} {macos_path} {win_path}",
        ctx=ctx,
    )
    assert "alice" not in scrubbed
    assert "bob" not in scrubbed
    assert "carol" not in scrubbed
    assert ("/" + "home/[USER]/key") in scrubbed
    assert ("/" + "Users/[USER]/secret") in scrubbed
    assert ("C:\\" + "Users\\[USER]\\AppData") in scrubbed

    # Benign long snake_case named capture group is NOT corrupted into [REDACTED_TOKEN]
    exp_out = json.loads(explain_fn({"pattern": r"^(?P<user_authentication_token_id>\d+)$"}))
    assert exp_out["ok"] is True
    assert exp_out["capture_groups"][0]["name"] == "user_authentication_token_id"

    # UNSAFE_PATTERN error payload redacts embedded secrets everywhere (audit + rewrites)
    synthetic = "sk-" + "live_secret1234567890abcdef"
    unsafe_out = json.loads(test_fn({"pattern": f"{synthetic}(a+)+$", "samples": ["x"]}))
    assert unsafe_out["ok"] is False
    assert unsafe_out["error"]["code"] == "UNSAFE_PATTERN"
    assert synthetic not in json.dumps(unsafe_out)

    # /regex-guard rewrite subcommand works and redacts
    rw_txt = cmd("rewrite (a+|b+)+$")
    assert "(?:a|b)+$" in rw_txt
    assert "0/100" in rw_txt


# ── 13. v1.1.0 Enhancements: attack_shape, dialect, stats, test, lifecycle ─


def test_audit_attack_shape_vulnerable_vs_safe():
    t0 = time.monotonic()
    cases = [
        ("(a+)+$", "", "a", "NESTED_QUANTIFIER", "O(2^n)"),
        ("^key=(a+)+$", "key=", "a", "NESTED_QUANTIFIER", "O(2^n)"),
        ("(a|aa)+$", "", "a", "OVERLAPPING_ALTERNATION", "O(2^n)"),
        (r"(\w|[a-z])+", "", "a", "OVERLAPPING_ALTERNATION", "O(2^n)"),
        (".*.*=", "", "a", "ADJACENT_AMBIGUOUS_QUANTIFIERS", "O(n^2)"),
        (r"(\w+)\1+", "a", "a", "QUANTIFIED_BACKREFERENCE", "O(2^n)"),
        (".*foo.*bar", "", "foo", "MULTIPLE_UNBOUNDED_WILDCARDS", "O(n^2)"),
        ("a{50000}", "", "a", "EXCESSIVE_QUANTIFIER", "O(n^2)"),
        ("(a{1,50}){1,50}$", "", "a", "NESTED_QUANTIFIER", "O(2^n)"),
    ]
    for pat, exp_prefix, exp_pump, exp_code, exp_comp in cases:
        res = analyzer.audit_pattern(pat)
        shape = res["attack_shape"]
        assert isinstance(shape, dict), f"Expected attack_shape for {pat}, got {shape!r}"
        assert shape["prefix"] == exp_prefix
        assert shape["pump"] == exp_pump
        assert isinstance(shape["suffix"], str) and len(shape["suffix"]) >= 1
        assert shape["finding_code"] == exp_code
        assert shape["complexity"] == exp_comp
        assert isinstance(shape["description"], str) and exp_comp in shape["description"]

    # Purely static AST computation completes almost instantaneously
    assert (time.monotonic() - t0) < 1.0

    # Safe linear patterns and O(n)-only hygiene warnings return attack_shape=None
    for safe_pat in (r"^[a-z0-9_-]{1,64}$", r"^\d{4}-\d{2}-\d{2}$", ".*error", "^" + ("a" * 520) + "$"):
        res = analyzer.audit_pattern(safe_pat)
        assert res["attack_shape"] is None, f"Expected None attack_shape for {safe_pat}, got {res['attack_shape']}"


def test_audit_dialect_parameter_and_backward_compat(isolated_hermes_home: Path):
    ctx = _register_with_config()
    audit_fn = ctx.tools["regex_guard_audit"]["handler"]

    # Backward compatibility when dialect is omitted -> defaults to python
    default_out = json.loads(audit_fn({"pattern": "(a+)+$"}))
    assert default_out["ok"] is True
    assert default_out["dialect"] == "python"
    assert default_out["dialect_compatibility"]["engine"] == "backtracking"
    assert default_out["dialect_compatibility"]["backtracking_vulnerable"] is True
    assert default_out["risk_level"] == "critical"
    assert isinstance(default_out["attack_shape"], dict)

    # RE2 dialect: linear-time DFA engine, not backtracking-vulnerable, flags backrefs/lookarounds
    re2_cat = json.loads(audit_fn({"pattern": "(a+)+$", "dialect": "re2"}))
    assert re2_cat["ok"] is True
    assert re2_cat["dialect"] == "re2"
    assert re2_cat["dialect_compatibility"]["engine"] == "linear_time_dfa"
    assert re2_cat["dialect_compatibility"]["supported"] is True
    assert re2_cat["dialect_compatibility"]["backtracking_vulnerable"] is False
    assert any("linear-time" in n.lower() for n in re2_cat["dialect_notes"])

    re2_unsup = json.loads(audit_fn({"pattern": r"(?=\w+)(\w+)\1", "dialect": "RE2"}))
    assert re2_unsup["ok"] is True
    assert re2_unsup["dialect"] == "re2"
    assert re2_unsup["dialect_compatibility"]["supported"] is False
    re2_notes = " ".join(re2_unsup["dialect_notes"]).lower()
    assert "backreference" in re2_notes
    assert "lookaround" in re2_notes

    # JavaScript dialect: flags Python (?P<name>...) and notes event loop backtracking risk
    js_out = json.loads(audit_fn({"pattern": r"(?P<id>a+)+$", "dialect": "javascript"}))
    assert js_out["ok"] is True
    assert js_out["dialect"] == "javascript"
    assert js_out["dialect_compatibility"]["supported"] is False
    assert js_out["dialect_compatibility"]["backtracking_vulnerable"] is True
    js_notes = " ".join(js_out["dialect_notes"]).lower()
    assert "event loop" in js_notes
    assert "(?<name>" in js_notes

    # PCRE dialect: notes backtracking + atomic/possessive mitigation and NUL guidance
    pcre_out = json.loads(audit_fn({"pattern": "(a+)+$\x00", "dialect": "pcre"}))
    assert pcre_out["ok"] is True
    assert pcre_out["dialect"] == "pcre"
    assert pcre_out["dialect_compatibility"]["engine"] == "backtracking"
    assert pcre_out["dialect_compatibility"]["backtracking_vulnerable"] is True
    pcre_notes = " ".join(pcre_out["dialect_notes"]).lower()
    assert "pcre" in pcre_notes
    assert "nul" in pcre_notes

    # Python dialect: flags JS (?<name>...) named group syntax
    py_out = json.loads(audit_fn({"pattern": r"^(?<id>\d+)$", "dialect": "python"}))
    assert py_out["ok"] is True
    assert py_out["dialect"] == "python"
    assert py_out["dialect_compatibility"]["supported"] is False
    assert py_out["dialect_compatibility"]["backtracking_vulnerable"] is False
    assert any("(?P<name>" in n for n in py_out["dialect_notes"])

    # Invalid dialect returns INVALID_ARGS cleanly without raising
    bad_dialect = json.loads(audit_fn({"pattern": "^a+$", "dialect": "perl"}))
    assert bad_dialect["ok"] is False
    assert bad_dialect["error"]["code"] == "INVALID_ARGS"

    non_str_dialect = json.loads(audit_fn({"pattern": "^a+$", "dialect": 42}))
    assert non_str_dialect["ok"] is False
    assert non_str_dialect["error"]["code"] == "INVALID_ARGS"


def test_slash_command_stats_fresh_home_creates_nothing_and_aggregates(isolated_hermes_home: Path):
    ctx = _register_with_config({"guard_mode": "audit", "risk_threshold": 70})
    cmd = ctx.commands["regex-guard"]["handler"]

    # Fresh HERMES_HOME: stats must report 0 events and create ZERO directories/files
    assert list(isolated_hermes_home.iterdir()) == []
    empty_stats = cmd("stats")
    assert "total_events:  0" in empty_stats
    assert "critical=0, high=0, medium=0, low=0, safe=0" in empty_stats
    assert not (isolated_hermes_home / "plugin-data").exists()
    assert list(isolated_hermes_home.iterdir()) == []

    # Record a mix of events through the pre_tool_call hook
    hook = ctx.hooks["pre_tool_call"][0]
    hook(tool_name="search_files", args={"pattern": "(a+)+$"})
    hook(tool_name="grep", args={"pattern": "(a|aa)+$"})
    hook(tool_name="ripgrep", args={"pattern": ".*.*="})

    populated = cmd("stats")
    assert "total_events:  3" in populated
    assert "critical=2, high=1, medium=0, low=0, safe=0" in populated
    assert "audit=3" in populated
    assert "search_files=1" in populated
    assert "NESTED_QUANTIFIER=1" in populated
    assert "OVERLAPPING_ALTERNATION=1" in populated
    assert "ADJACENT_AMBIGUOUS_QUANTIFIERS=1" in populated


def test_slash_command_test_safe_match_and_high_risk_refusal(isolated_hermes_home: Path):
    ctx = _register_with_config({"guard_mode": "audit", "risk_threshold": 80})
    cmd = ctx.commands["regex-guard"]["handler"]

    # Safe pattern matching sample
    match_out = cmd(r"test ^(?P<env>prod|dev)-(?P<id>\d+)$ :: prod-42")
    assert "matched:    yes" in match_out
    assert "risk_score: 0/100 (safe)" in match_out
    assert "'prod-42'" in match_out
    assert '"env": "prod"' in match_out

    # Safe pattern non-matching sample
    nomatch_out = cmd(r"test ^[a-z]+-\d+$ :: NOPE")
    assert "matched:    no" in nomatch_out
    assert "risk_score: 0/100 (safe)" in nomatch_out

    # Empty sample after delimiter
    empty_sample_out = cmd(r"test ^[a-z]*$ :: ")
    assert "matched:    yes" in empty_sample_out

    # High and critical ReDoS patterns MUST be refused without hanging!
    t0 = time.monotonic()
    evil_sample = "a" * 35 + "!"
    crit_refusal = cmd(f"test (a+)+$ :: {evil_sample}")
    high_refusal = cmd(f"test .*.*= :: {evil_sample}")
    assert (time.monotonic() - t0) < 1.0

    assert "REFUSED (UNSAFE_PATTERN)" in crit_refusal
    assert "critical" in crit_refusal
    assert "rewrite:" in crit_refusal
    assert "a+$" in crit_refusal

    assert "REFUSED (UNSAFE_PATTERN)" in high_refusal
    assert "high" in high_refusal
    assert "[^=]*=" in high_refusal

    # Secret redaction in /regex-guard test output
    synthetic = "sk-" + "live_secret1234567890abcdef"
    redacted_out = cmd(f"test token=\\S+ :: token={synthetic}")
    assert synthetic not in redacted_out
    assert "<ctx-redacted>" in redacted_out

    # Oversized sample (> 16 KiB) rejected cleanly
    big_out = cmd(f"test ^[a-z]+$ :: {'a' * (16 * 1024 + 5)}")
    assert "INPUT_LIMIT_EXCEEDED" in big_out

    # Missing delimiter returns usage hint
    usage_out = cmd("test ^[a-z]+$")
    assert "Usage: /regex-guard test <pattern> :: <sample>" in usage_out

    # Help output lists stats and test
    help_out = cmd("help")
    assert "/regex-guard stats" in help_out
    assert "/regex-guard test <pattern> :: <sample>" in help_out


def test_hot_reload_lifecycle_register_unload_register(isolated_hermes_home: Path):
    # First load in audit mode
    ctx1 = _register_with_config({"guard_mode": "audit", "risk_threshold": 80})
    hook1 = ctx1.hooks["pre_tool_call"][0]
    cmd1 = ctx1.commands["regex-guard"]["handler"]
    assert hook1(tool_name="grep", args={"pattern": "(a+)+$"}) is None
    assert "guard_mode:      audit" in cmd1("mode")

    # Unload ctx1
    assert len(ctx1.unload_callbacks) == 1
    ctx1.unload_callbacks[0]()
    assert plugin._get_active_ctx() is None

    # Re-register with block mode
    ctx2 = _register_with_config({"guard_mode": "block", "risk_threshold": 70})
    assert plugin._get_active_ctx() is ctx2
    hook2 = ctx2.hooks["pre_tool_call"][0]
    cmd2 = ctx2.commands["regex-guard"]["handler"]
    audit_fn2 = ctx2.tools["regex_guard_audit"]["handler"]

    dec = hook2(tool_name="grep", args={"pattern": ".*.*="})
    assert isinstance(dec, dict) and dec["action"] == "block"
    assert "guard_mode:      block" in cmd2("mode")
    assert json.loads(audit_fn2({"pattern": "^[a-z]+$"}))["ok"] is True

    # Calling stale ctx1 unload must NOT clear ctx2
    ctx1.unload_callbacks[0]()
    assert plugin._get_active_ctx() is ctx2

    # Calling ctx2 unload cleanly releases active ctx
    ctx2.unload_callbacks[0]()
    assert plugin._get_active_ctx() is None


def test_multi_profile_hermes_home_switching(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    profile_a = tmp_path / "profile-alpha"
    profile_b = tmp_path / "profile-beta"
    profile_a.mkdir()
    profile_b.mkdir()

    # Dynamic profile resolver via fake hermes_constants module
    active_profile = {"home": profile_a}
    fake_hc = types.ModuleType("hermes_constants")
    fake_hc.get_hermes_home = lambda: active_profile["home"]  # type: ignore[attr-defined]

    def _mkdir_under(path: Path) -> Path:
        path.mkdir(parents=True, exist_ok=True)
        return path

    fake_hc.mkdir_under_hermes_home = _mkdir_under  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "hermes_constants", fake_hc)

    ctx = _register_with_config({"guard_mode": "audit", "risk_threshold": 70})
    hook = ctx.hooks["pre_tool_call"][0]
    cmd = ctx.commands["regex-guard"]["handler"]

    # Profile A: write 2 critical events
    hook(tool_name="search_files", args={"pattern": "(a+)+$"})
    hook(tool_name="grep", args={"pattern": "(a|aa)+$"})
    stats_a = cmd("stats")
    assert "total_events:  2" in stats_a
    assert "critical=2, high=0" in stats_a

    # Switch to fresh Profile B: stats must show 0 and create nothing in Profile B
    active_profile["home"] = profile_b
    stats_b_empty = cmd("stats")
    assert "total_events:  0" in stats_b_empty
    assert not (profile_b / "plugin-data").exists()

    # Write 1 high event to Profile B
    hook(tool_name="ripgrep", args={"pattern": ".*.*="})
    stats_b = cmd("stats")
    assert "total_events:  1" in stats_b
    assert "critical=0, high=1" in stats_b
    assert "ripgrep=1" in stats_b

    # Switch back to Profile A: Profile A data is untouched
    active_profile["home"] = profile_a
    stats_a_again = cmd("stats")
    assert "total_events:  2" in stats_a_again
    assert "critical=2, high=0" in stats_a_again
    assert "ripgrep=" not in stats_a_again


def test_thread_concurrency_audit_tools_and_storage(
    isolated_hermes_home: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(storage, "MAX_AUDIT_ENTRIES", 40)
    ctx = _register_with_config({"guard_mode": "audit", "risk_threshold": 70})
    audit_fn = ctx.tools["regex_guard_audit"]["handler"]
    test_fn = ctx.tools["regex_guard_test"]["handler"]
    cmd = ctx.commands["regex-guard"]["handler"]
    dialects = ("python", "javascript", "pcre", "re2")

    def worker(worker_id: int) -> int:
        completed = 0
        for step in range(10):
            dialect = dialects[(worker_id + step) % len(dialects)]
            out_bad = json.loads(audit_fn({"pattern": "(a+)+$", "dialect": dialect}))
            assert out_bad["ok"] is True
            assert out_bad["dialect"] == dialect
            assert isinstance(out_bad["attack_shape"], dict)

            out_ok = json.loads(
                test_fn(
                    {
                        "pattern": r"^[a-z]+-\d+$",
                        "positive_samples": [f"item-{worker_id}{step}"],
                        "mode": "fullmatch",
                    }
                )
            )
            assert out_ok["ok"] is True
            assert out_ok["summary"]["all_assertions_passed"] is True

            storage.append_audit_event(
                {
                    "event": "concurrent_test",
                    "mode": "audit",
                    "tool_name": f"worker_{worker_id}",
                    "risk_score": 92,
                    "risk_level": "critical",
                    "findings": ["NESTED_QUANTIFIER"],
                },
                ctx=ctx,
            )
            stats_txt = cmd("stats")
            assert "Regex Guard audit stats:" in stats_txt
            completed += 1
        return completed

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(worker, wid) for wid in range(8)]
        counts = [f.result() for f in futures]

    assert sum(counts) == 80
    log_path = isolated_hermes_home / "plugin-data" / "regex-guard" / "audit.jsonl"
    assert log_path.exists()
    lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert 1 <= len(lines) <= 40
    for ln in lines:
        rec = json.loads(ln)
        assert rec["event"] == "concurrent_test"


# ── 14. v1.2.0 Hard Timeout, Isolated Worker & Regression Tests ───────────


def test_timeout_regression_catastrophic_backtracking_findall_and_search(
    monkeypatch: pytest.MonkeyPatch,
):
    """Catastrophic backtracking must be hard-killed on timeout expiry in findall and search modes."""
    spawned_pids: list[int] = []
    real_popen = subprocess.Popen

    def tracking_popen(*args: Any, **kwargs: Any) -> subprocess.Popen[Any]:
        proc = real_popen(*args, **kwargs)
        spawned_pids.append(proc.pid)
        return proc

    monkeypatch.setattr(analyzer.subprocess, "Popen", tracking_popen)
    monkeypatch.setattr(analyzer, "SAFE_TEST_RISK_LIMIT", 101)

    evil_pattern = "(a+)+b"
    evil_sample = "a" * 35 + "!"

    # 1. Through safe_test_pattern in BOTH findall (finditer) and search modes
    for mode in ("findall", "search"):
        t0 = time.monotonic()
        res = analyzer.safe_test_pattern(
            evil_pattern,
            samples=[evil_sample],
            mode=mode,
            timeout_ms=150,
        )
        elapsed = time.monotonic() - t0

        assert res["ok"] is False
        assert res["timed_out"] is True
        assert res["timeout_ms"] == 150
        assert res["error"]["code"] == "REGEX_TIMEOUT"
        assert res["pattern"] == evil_pattern
        assert res["mode"] == mode
        assert isinstance(res["risk_score"], int)
        assert res["risk_level"] == "critical"
        assert elapsed < 1.5, f"safe_test_pattern({mode}) took too long: {elapsed:.3f}s"

    # 2. Directly through _run_regex_worker in BOTH findall and search modes
    for mode in ("findall", "search"):
        t0 = time.monotonic()
        w_res = analyzer._run_regex_worker(
            evil_pattern,
            0,
            mode,
            [evil_sample],
            timeout_ms=150,
        )
        elapsed = time.monotonic() - t0

        assert w_res["ok"] is False
        assert w_res["timed_out"] is True
        assert w_res["error"]["code"] == "REGEX_TIMEOUT"
        assert elapsed < 1.5, f"_run_regex_worker({mode}) took too long: {elapsed:.3f}s"

    # 3. Verify every spawned worker child was killed and reaped (no lingering process / zombie)
    assert len(spawned_pids) == 4
    if os.name == "posix":
        for pid in spawned_pids:
            with pytest.raises(ProcessLookupError):
                os.kill(pid, 0)

    # 4. Immediate subsequent safe test succeeds promptly (Hermes remains responsive)
    t_after = time.monotonic()
    followup = analyzer.safe_test_pattern(r"\d+", samples=["id-42"])
    followup_elapsed = time.monotonic() - t_after
    assert followup["ok"] is True
    assert followup["timed_out"] is False
    assert followup["timeout_ms"] == analyzer.DEFAULT_TEST_TIMEOUT_MS
    assert followup["results"][0]["matched"] is True
    assert followup["results"][0]["matches"][0]["match"] == "42"
    assert followup_elapsed < 1.0


def test_timeout_regression_subtle_low_risk_backtracking_and_slash_command(
    isolated_hermes_home: Path,
):
    """A polynomial backtracking pattern scoring below SAFE_TEST_RISK_LIMIT still hits hard timeout."""
    ctx = _register_with_config({"guard_mode": "audit", "risk_threshold": 80})
    test_fn = ctx.tools["regex_guard_test"]["handler"]
    cmd = ctx.commands["regex-guard"]["handler"]

    # 6-way polynomial partition (O(n^6)) slips under static SAFE_TEST_RISK_LIMIT
    subtle_pattern = "(a+)(a+)(a+)(a+)(a+)(a+)b"
    subtle_sample = "a" * 140 + "!"
    audit = analyzer.audit_pattern(subtle_pattern)
    assert audit["risk_score"] < analyzer.SAFE_TEST_RISK_LIMIT

    for mode in ("findall", "search"):
        t0 = time.monotonic()
        out = json.loads(
            test_fn(
                {
                    "pattern": subtle_pattern,
                    "samples": [subtle_sample],
                    "mode": mode,
                    "timeout_ms": 150,
                }
            )
        )
        elapsed = time.monotonic() - t0
        assert out["ok"] is False
        assert out["timed_out"] is True
        assert out["timeout_ms"] == 150
        assert out["error"]["code"] == "REGEX_TIMEOUT"
        assert elapsed < 1.5

    # /regex-guard test renders REGEX_TIMEOUT cleanly using real default timeout (1000 ms)
    t_cmd = time.monotonic()
    cmd_out = cmd(f"test {subtle_pattern} :: {subtle_sample}")
    cmd_elapsed = time.monotonic() - t_cmd
    assert "REGEX_TIMEOUT" in cmd_out
    assert "TIMED OUT" in cmd_out
    assert "isolated worker terminated" in cmd_out
    assert cmd_elapsed < 2.5


def test_worker_env_scrubbing_strips_host_secrets(monkeypatch: pytest.MonkeyPatch):
    """Worker environment allowlist must strip arbitrary host secrets/canaries."""
    monkeypatch.setenv("HERMES_SECRET_CANARY", "canary-val")
    monkeypatch.setenv("CUSTOM_API_TOKEN_CANARY", "other-secret")

    env = analyzer._minimal_worker_env()
    assert "HERMES_SECRET_CANARY" not in env
    assert "CUSTOM_API_TOKEN_CANARY" not in env
    assert env["PYTHONUTF8"] == "1"
    allowed = set(analyzer._WORKER_ENV_ALLOWLIST) | {"PYTHONUTF8"}
    assert set(env.keys()).issubset(allowed)


def test_timeout_ms_validation_findall_cap_and_worker_fail_closed(
    isolated_hermes_home: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    ctx = _register_with_config()
    test_fn = ctx.tools["regex_guard_test"]["handler"]

    # Out-of-range and non-integer timeout_ms rejected cleanly
    for bad_timeout in (49, 0, -10, 5001, 99999, "150", 150.5, True, False):
        direct = analyzer.safe_test_pattern(r"\d+", samples=["42"], timeout_ms=bad_timeout)  # type: ignore[arg-type]
        assert direct["ok"] is False
        assert direct["error"]["code"] == "INVALID_ARGS"

        via_tool = json.loads(
            test_fn({"pattern": r"\d+", "samples": ["42"], "timeout_ms": bad_timeout})
        )
        assert via_tool["ok"] is False
        assert via_tool["error"]["code"] == "INVALID_ARGS"

    # Boundary values (50 and 5000) pass validation (never INVALID_ARGS)
    lo = analyzer.safe_test_pattern(r"\d+", samples=["42"], timeout_ms=50)
    assert lo["ok"] is True or lo["error"]["code"] == "REGEX_TIMEOUT"
    hi = analyzer.safe_test_pattern(r"\d+", samples=["42"], timeout_ms=5000)
    assert hi["ok"] is True
    assert hi["timeout_ms"] == 5000
    assert hi["timed_out"] is False

    # findall mode works through worker, caps at MAX_MATCHES_PER_SAMPLE, and supports UTF-8
    many = analyzer.safe_test_pattern(r"a", samples=["a" * 80], mode="findall")
    assert many["ok"] is True
    assert len(many["results"][0]["matches"]) == analyzer.MAX_MATCHES_PER_SAMPLE

    uni = analyzer.safe_test_pattern(r"café-\d+", samples=["order café-99 ready"], mode="search")
    assert uni["ok"] is True
    assert uni["results"][0]["matches"][0]["match"] == "café-99"

    # Fail-closed worker error paths never fall back to in-process matching
    missing_worker = tmp_path / "missing_worker.py"
    monkeypatch.setattr(analyzer, "_WORKER_PATH", missing_worker)
    res_missing = analyzer.safe_test_pattern(r"\d+", samples=["42"])
    assert res_missing["ok"] is False
    assert res_missing["timed_out"] is False
    assert res_missing["error"]["code"] == "REGEX_WORKER_ERROR"

    bad_json_worker = tmp_path / "bad_json_worker.py"
    bad_json_worker.write_text("print('not-json')\n", encoding="utf-8")
    monkeypatch.setattr(analyzer, "_WORKER_PATH", bad_json_worker)
    res_bad_json = analyzer.safe_test_pattern(r"\d+", samples=["42"])
    assert res_bad_json["ok"] is False
    assert res_bad_json["error"]["code"] == "REGEX_WORKER_ERROR"

    crash_worker = tmp_path / "crash_worker.py"
    crash_worker.write_text("import sys; sys.stderr.write('boom\\n'); sys.exit(2)\n", encoding="utf-8")
    monkeypatch.setattr(analyzer, "_WORKER_PATH", crash_worker)
    res_crash = analyzer.safe_test_pattern(r"\d+", samples=["42"])
    assert res_crash["ok"] is False
    assert res_crash["error"]["code"] == "REGEX_WORKER_ERROR"
