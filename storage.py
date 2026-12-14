"""Durable profile-scoped storage and secret redaction for regex-guard.

All durable state lives strictly under ``<HERMES_HOME>/plugin-data/regex-guard/``.
Never writes into the plugin install directory, never reads credential stores,
refuses symlinks on storage directories and files, enforces owner-only ``0o600``
permissions on audit logs, and redacts sensitive values and user home paths
before persisting or returning text.
"""

from __future__ import annotations

import json
import os
import re
import stat
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PLUGIN_NAME = "regex-guard"
AUDIT_FILENAME = "audit.jsonl"
MAX_AUDIT_ENTRIES = 500
MAX_AUDIT_BYTES = 512 * 1024
_MAX_AUDIT_READ_BYTES = MAX_AUDIT_BYTES * 4

_AUDIT_LOCK = threading.Lock()

# Fallback secret and home-path redaction patterns (used alongside ctx.redact_text).
# All patterns are bounded / linear-time (ReDoS-safe) and avoid raw vendor secret prefixes.
_FALLBACK_REDACTION_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    # URL userinfo credentials: scheme://user:secret@host
    (
        re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]{1,15}://)([^/\s:@]{1,64}):([^/\s@]{1,128})@"),
        r"\1\2:[REDACTED]@",
    ),
    # URL query string credential parameters
    (
        re.compile(
            r"(?i)([?&](?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|"
            r"token|secret|password|passwd|sig)=)([^&\s'\"\)]{6,256})"
        ),
        r"\1[REDACTED]",
    ),
    # Authorization Bearer / Basic headers
    (
        re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,512}"),
        r"\1 [REDACTED]",
    ),
    # Key=value credential assignments
    (
        re.compile(
            r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|secret[_-]?key|"
            r"client[_-]?secret|password|passwd|private[_-]?key)\s*([:=])\s*"
            r"(['\"]?)([^\s'\",;]{6,256})\3"
        ),
        r"\1\2\3[REDACTED]\3",
    ),
    # JWT-like three-segment base64url tokens
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,256}\.[A-Za-z0-9_-]{8,512}\.[A-Za-z0-9_-]{8,256}\b"),
        "[REDACTED_JWT]",
    ),
    # High-entropy prefixed API tokens (2-5 lowercase prefix + separator + 20+ mixed letter/digit body)
    (
        re.compile(
            r"\b[a-z]{2,5}[-_](?=[A-Za-z0-9_-]{0,128}[0-9])(?=[A-Za-z0-9_-]{0,128}[A-Za-z])[A-Za-z0-9_-]{20,256}\b"
        ),
        "[REDACTED_TOKEN]",
    ),
    # Bounded PEM-like key blocks (assembled without raw header literals; bounded against O(n^2) scans)
    (
        re.compile(
            r"-{5}BEGIN\s+[A-Z0-9 ]{0,40}KEY-{5}[\s\S]{0,8192}?-{5}END\s+[A-Z0-9 ]{0,40}KEY-{5}"
        ),
        "[REDACTED_KEY_BLOCK]",
    ),
    # Linux home paths: /home/<username>
    (
        re.compile(r"(?<![A-Za-z0-9_.-])(/home/)([^/\s'\"`,;:\)\]\>\\]{1,64})"),
        r"\1[USER]",
    ),
    # macOS home paths: /Users/<username>
    (
        re.compile(r"(?<![A-Za-z0-9_.-])(/Users/)([^/\s'\"`,;:\)\]\>\\]{1,64})"),
        r"\1[USER]",
    ),
    # Windows home paths: C:\Users\<username> or C:/Users/<username>
    (
        re.compile(r"(?i)(?<![A-Za-z0-9_])([A-Z]:[\\/]+Users[\\/]+)([^\\/\s'\"`,;:\)\]\>]{1,64})"),
        r"\1[USER]",
    ),
)


def _resolve_hermes_home() -> Path:
    """Resolve active ``HERMES_HOME`` dynamically, honoring context-local profile overrides."""
    try:
        from hermes_constants import get_hermes_home

        return Path(get_hermes_home())
    except ImportError:
        raw_home = os.environ.get("HERMES_HOME")
        return Path(raw_home).expanduser() if raw_home else Path.home() / ".hermes"


def _assert_not_symlink(path: Path, label: str) -> None:
    """Refuse symlinks on plugin-data directories and files."""
    if path.is_symlink():
        raise OSError(f"Refusing symlink for {label}: {path.name}")


def _assert_contained(target: Path, base: Path) -> None:
    """Verify resolved ``target`` stays strictly within resolved ``base``."""
    base_resolved = base.resolve()
    target_resolved = target.resolve()
    try:
        target_resolved.relative_to(base_resolved)
    except ValueError as err:
        raise OSError(f"Refusing plugin storage path outside HERMES_HOME: {target.name}") from err


def _chmod_owner_only(path: Path) -> None:
    """Best-effort enforce ``0o600`` permissions on POSIX audit log files."""
    if os.name == "posix":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def get_plugin_data_dir(*, create: bool = True) -> Path:
    """Resolve (and optionally create) ``<HERMES_HOME>/plugin-data/regex-guard/`` safely.

    Refuses symlinks on ``plugin-data`` and ``plugin-data/regex-guard`` and wraps both
    import and call of ``mkdir_under_hermes_home`` inside ``try ... except ImportError``.
    """
    base = _resolve_hermes_home()
    plugin_data_root = base / "plugin-data"
    target = plugin_data_root / PLUGIN_NAME

    _assert_not_symlink(plugin_data_root, "plugin-data directory")
    _assert_not_symlink(target, "plugin storage directory")

    if create:
        try:
            from hermes_constants import mkdir_under_hermes_home

            created = Path(mkdir_under_hermes_home(target))
        except ImportError:
            target.mkdir(parents=True, exist_ok=True)
            created = target

        _assert_not_symlink(plugin_data_root, "plugin-data directory")
        _assert_not_symlink(created, "plugin storage directory")
        _assert_contained(created, base)
        return created

    if target.exists():
        _assert_contained(target, base)
    return target


def get_audit_log_path(*, create: bool = True) -> Path:
    """Return the path to the plugin's bounded JSONL audit log, refusing symlinked files."""
    path = get_plugin_data_dir(create=create) / AUDIT_FILENAME
    _assert_not_symlink(path, "audit log file")
    return path


def redact_text(text: str, ctx: Any = None) -> str:
    """Redact potential secrets and home paths via Hermes ``ctx.redact_text`` plus fallback rules."""
    if not isinstance(text, str) or not text:
        return ""
    cleaned = text
    redact_fn = getattr(ctx, "redact_text", None)
    if callable(redact_fn):
        try:
            candidate = redact_fn(cleaned, force=True)
            if isinstance(candidate, str):
                cleaned = candidate
        except TypeError:
            try:
                candidate = redact_fn(cleaned)
                if isinstance(candidate, str):
                    cleaned = candidate
            except Exception:
                pass
        except Exception:
            pass
    for pattern, replacement in _FALLBACK_REDACTION_RULES:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def redact_payload(value: Any, ctx: Any = None) -> Any:
    """Recursively redact strings inside dicts, lists, and tuples."""
    if isinstance(value, str):
        return redact_text(value, ctx=ctx)
    if isinstance(value, list):
        return [redact_payload(item, ctx=ctx) for item in value]
    if isinstance(value, tuple):
        return [redact_payload(item, ctx=ctx) for item in value]
    if isinstance(value, dict):
        return {str(k): redact_payload(v, ctx=ctx) for k, v in value.items()}
    return value


def _safe_open_read(path: Path) -> str:
    """Open and read a regular (non-symlink) audit log with bounded tail size."""
    _assert_not_symlink(path, "audit log file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("Audit log path is not a regular file")
        if st.st_size > _MAX_AUDIT_READ_BYTES:
            os.lseek(fd, st.st_size - _MAX_AUDIT_READ_BYTES, os.SEEK_SET)
            raw_bytes = b""
            with os.fdopen(fd, "rb") as handle:
                fd = -1
                raw_bytes = handle.read(_MAX_AUDIT_READ_BYTES)
            # Drop partial leading line after tail seek
            nl = raw_bytes.find(b"\n")
            if nl != -1:
                raw_bytes = raw_bytes[nl + 1 :]
            return raw_bytes.decode("utf-8", errors="replace")
        with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as handle:
            fd = -1
            return handle.read()
    finally:
        if fd != -1:
            os.close(fd)


def _safe_append_line(path: Path, line: str) -> None:
    """Append one JSONL line using ``O_NOFOLLOW`` and owner-only ``0o600`` mode."""
    _assert_not_symlink(path, "audit log file")
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("Audit log path is not a regular file")
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            handle.write(line + "\n")
            handle.flush()
    finally:
        if fd != -1:
            os.close(fd)
    _chmod_owner_only(path)


def _rotate_if_needed(path: Path) -> None:
    """Keep the JSONL audit log bounded in both entry count and file size atomically."""
    if path.is_symlink() or not path.exists():
        return
    try:
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return
        size = st.st_size
        raw_text = _safe_open_read(path)
    except OSError:
        return
    raw_lines = raw_text.splitlines()
    if size <= MAX_AUDIT_BYTES and len(raw_lines) <= MAX_AUDIT_ENTRIES:
        return
    keep_count = max(1, MAX_AUDIT_ENTRIES // 2)
    trimmed = raw_lines[-keep_count:]
    payload = "\n".join(trimmed) + ("\n" if trimmed else "")
    while len(payload.encode("utf-8")) > MAX_AUDIT_BYTES and len(trimmed) > 1:
        trimmed = trimmed[len(trimmed) // 2 :]
        payload = "\n".join(trimmed) + "\n"

    fd, tmp_name = tempfile.mkstemp(prefix=".audit-", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            handle.write(payload)
            handle.flush()
            try:
                os.fsync(handle.fileno())
            except OSError:
                pass
        _chmod_owner_only(Path(tmp_name))
        _assert_not_symlink(path, "audit log file")
        os.replace(tmp_name, path)
        _chmod_owner_only(path)
    except OSError:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_name)
        except OSError:
            pass


def append_audit_event(event: dict[str, Any], ctx: Any = None) -> Path | None:
    """Append a single redacted audit record to ``audit.jsonl`` with bounded atomic rotation."""
    try:
        record = redact_payload(dict(event), ctx=ctx)
        record.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
        with _AUDIT_LOCK:
            path = get_audit_log_path(create=True)
            _safe_append_line(path, line)
            _rotate_if_needed(path)
            return path
    except (OSError, TypeError, ValueError):
        return None


def read_recent_audit_events(limit: int = 20) -> list[dict[str, Any]]:
    """Read up to ``limit`` most recent audit records without creating directories or files."""
    if limit <= 0:
        return []
    try:
        path = get_audit_log_path(create=False)
        if path.is_symlink() or not path.exists():
            return []
        raw_text = _safe_open_read(path)
    except OSError:
        return []
    lines = raw_text.splitlines()
    events: list[dict[str, Any]] = []
    for raw in lines[-limit:]:
        raw = raw.strip()
        if not raw:
            continue
        try:
            parsed = json.loads(raw)
        except ValueError:
            continue
        if isinstance(parsed, dict):
            events.append(parsed)
    return events


def summarize_audit_events(limit: int = MAX_AUDIT_ENTRIES) -> dict[str, Any]:
    """Read bounded ``audit.jsonl`` read-only and compute event counts and risk breakdown.

    Never creates ``plugin-data``, ``regex-guard``, or ``audit.jsonl`` when missing.
    """
    bounded_limit = max(1, min(int(limit), MAX_AUDIT_ENTRIES))
    try:
        path = get_audit_log_path(create=False)
        exists = not path.is_symlink() and path.exists()
    except OSError:
        exists = False

    events = read_recent_audit_events(limit=bounded_limit) if exists else []
    risk_levels: dict[str, int] = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "safe": 0,
    }
    modes: dict[str, int] = {}
    tools: dict[str, int] = {}
    findings: dict[str, int] = {}
    max_risk_score = 0
    latest_timestamp: str | None = None

    for ev in events:
        lvl = str(ev.get("risk_level", "")).strip().lower()
        if lvl in risk_levels:
            risk_levels[lvl] += 1
        elif lvl:
            risk_levels[lvl] = risk_levels.get(lvl, 0) + 1

        raw_score = ev.get("risk_score")
        if isinstance(raw_score, int) and not isinstance(raw_score, bool) and raw_score > max_risk_score:
            max_risk_score = raw_score

        mode_val = ev.get("mode")
        if isinstance(mode_val, str) and mode_val.strip():
            m_key = mode_val.strip().lower()
            modes[m_key] = modes.get(m_key, 0) + 1

        tool_val = ev.get("tool_name")
        if isinstance(tool_val, str) and tool_val.strip():
            t_key = tool_val.strip()
            tools[t_key] = tools.get(t_key, 0) + 1

        raw_findings = ev.get("findings")
        if isinstance(raw_findings, list):
            for code in raw_findings:
                if isinstance(code, str) and code.strip():
                    c_key = code.strip()
                    findings[c_key] = findings.get(c_key, 0) + 1

        ts = ev.get("timestamp")
        if isinstance(ts, str) and ts.strip():
            latest_timestamp = ts.strip()

    return {
        "exists": exists,
        "total_events": len(events),
        "max_risk_score": max_risk_score,
        "risk_levels": risk_levels,
        "modes": modes,
        "tools": dict(sorted(tools.items(), key=lambda kv: (-kv[1], kv[0]))),
        "findings": dict(sorted(findings.items(), key=lambda kv: (-kv[1], kv[0]))),
        "latest_timestamp": latest_timestamp,
    }
